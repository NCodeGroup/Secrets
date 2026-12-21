// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Xunit;

namespace NCode.Secrets.KeyRing.Tests;

public sealed class KeyRingGateTests : IDisposable
{
    private const string KeyName = "k";

    // A call that the gate lets in needs only a thread of the pool to start its work, so a second call whose work hasn't
    // started in this time was held back.
    private static TimeSpan SecondCallTimeout { get; } = TimeSpan.FromMilliseconds(250);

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
            KeyName,
            publicKeyOnly: false,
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
                KeyName,
                publicKeyOnly: false,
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
                KeyName,
                publicKeyOnly: false,
                static () => new HeldKey(),
                _ => Interlocked.Increment(ref runs),
                source.Token
            )
            .AsTask();
        await Assert.ThrowsAsync<TimeoutException>(() =>
            second.WaitAsync(SecondCallTimeout, CancellationToken.None)
        );
        await source.CancelAsync();
        var exception = await Record.ExceptionAsync(() => second);
        Release.Set();

        Assert.IsAssignableFrom<OperationCanceledException>(exception);
        Assert.Equal(1, await first);
        Assert.Equal(0, Volatile.Read(ref runs));
    }

    #endregion

    private sealed class HeldKey : IDisposable
    {
        public void Dispose() { }
    }
}
