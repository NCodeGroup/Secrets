// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Xunit;

namespace NCode.Secrets.KeyRing.Tests;

public sealed class KeyRingGateTests : IDisposable
{
    private const string KeyName = "k";

    private static KeyRingKeyPart Part { get; } = new(KeyName, PublicKeyOnly: false);

    // A call that the gate lets in needs only a thread of the pool to start its work, so a second call whose work hasn't
    // started in this time was held back.
    private static TimeSpan SecondCallTimeout { get; } = TimeSpan.FromMilliseconds(250);

    // A call that the gate lets in, or whose wait for a permit is canceled, finishes well within this time, so one that
    // hasn't finished was never let in or ignored its token.
    private static TimeSpan CallTimeout { get; } = TimeSpan.FromSeconds(30);

    private ManualResetEventSlim Release { get; } = new();

    private TaskCompletionSource Started { get; } =
        new(TaskCreationOptions.RunContinuationsAsynchronously);

    private TaskCompletionSource SecondRan { get; } =
        new(TaskCreationOptions.RunContinuationsAsynchronously);

    public void Dispose()
    {
        // A test that fails while a call holds the permit still lets that call return.
        Release.Set();
        Release.Dispose();
    }

    private ValueTask<int> HoldPermitAsync(KeyRingGate gate, CancellationToken cancellationToken) =>
        gate.RunAsync<HeldKey, int>(
            Part,
            static () => new HeldKey(),
            _ =>
            {
                Started.SetResult();
                Release.Wait(cancellationToken);
                return 1;
            },
            cancellationToken
        );

    #region RunAsync Tests

    [Fact]
    public async Task RunAsync_OnlyPermitHeld_KeepsASecondCallWaitingUntilTheFirstReturns()
    {
        using var gate = new KeyRingGate(maxConcurrency: 1);
        var first = HoldPermitAsync(gate, CancellationToken.None).AsTask();
        await Started.Task;

        var second = gate.RunAsync<HeldKey, int>(
                Part,
                static () => new HeldKey(),
                _ =>
                {
                    SecondRan.SetResult();
                    return 2;
                },
                CancellationToken.None
            )
            .AsTask();
        await Assert.ThrowsAsync<TimeoutException>(() =>
            SecondRan.Task.WaitAsync(SecondCallTimeout, CancellationToken.None)
        );
        Release.Set();

        Assert.Equal(1, await first);
        Assert.Equal(2, await second);
    }

    [Fact]
    public async Task RunAsync_CanceledWhileWaitingForAPermit_ThrowsAndNeverRuns()
    {
        using var gate = new KeyRingGate(maxConcurrency: 1);
        using var source = new CancellationTokenSource();
        var runs = 0;
        var first = HoldPermitAsync(gate, CancellationToken.None).AsTask();
        await Started.Task;

        var second = gate.RunAsync<HeldKey, int>(
                Part,
                static () => new HeldKey(),
                _ => Interlocked.Increment(ref runs),
                source.Token
            )
            .AsTask();
        await Assert.ThrowsAsync<TimeoutException>(() =>
            second.WaitAsync(SecondCallTimeout, CancellationToken.None)
        );
        await source.CancelAsync();
        var exception = await Record.ExceptionAsync(() =>
            second.WaitAsync(CallTimeout, CancellationToken.None)
        );
        Release.Set();

        Assert.IsAssignableFrom<OperationCanceledException>(exception);
        Assert.Equal(1, await first);
        Assert.Equal(0, Volatile.Read(ref runs));
    }

    [Fact]
    public async Task RunAsync_WorkThrows_ReturnsThePermitToTheNextCall()
    {
        using var gate = new KeyRingGate(maxConcurrency: 1);
        var failed = gate.RunAsync<HeldKey, int>(
                Part,
                static () => new HeldKey(),
                static _ => throw new InvalidOperationException(),
                CancellationToken.None
            )
            .AsTask();
        await Assert.ThrowsAsync<InvalidOperationException>(() => failed);

        var next = gate.RunAsync<HeldKey, int>(
                Part,
                static () => new HeldKey(),
                static _ => 2,
                CancellationToken.None
            )
            .AsTask();
        var result = await next.WaitAsync(CallTimeout, CancellationToken.None);

        Assert.Equal(2, result);
    }

    [Fact]
    public async Task RunAsync_WorkThrows_KeepsTheObjectForTheNextCall()
    {
        using var gate = new KeyRingGate(maxConcurrency: 1);
        HeldKey? failedCallKey = null;
        var failed = gate.RunAsync<HeldKey, int>(
                Part,
                static () => new HeldKey(),
                key =>
                {
                    failedCallKey = key;
                    throw new InvalidOperationException();
                },
                CancellationToken.None
            )
            .AsTask();
        await Assert.ThrowsAsync<InvalidOperationException>(() => failed);

        var next = gate.RunAsync<HeldKey, HeldKey>(
                Part,
                static () => new HeldKey(),
                static key => key,
                CancellationToken.None
            )
            .AsTask();
        var nextCallKey = await next.WaitAsync(CallTimeout, CancellationToken.None);

        Assert.NotNull(failedCallKey);
        Assert.Same(failedCallKey, nextCallKey);
    }

    [Fact]
    public async Task RunAsync_OpenThrows_KeepsNoSlotForTheKey()
    {
        using var gate = new KeyRingGate(maxConcurrency: 1);
        var refused = gate.RunAsync<HeldKey, int>(
                Part,
                static () => throw new InvalidOperationException(),
                static _ => 1,
                CancellationToken.None
            )
            .AsTask();
        await Assert.ThrowsAsync<InvalidOperationException>(() => refused);

        Assert.Empty(gate.Idle);
    }

    #endregion

    private sealed class HeldKey : IDisposable
    {
        public void Dispose() { }
    }
}
