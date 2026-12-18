// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Concurrent;
using NCode.Secrets.Keys;

namespace NCode.Secrets.Tests.Keys;

// See ADR-1702 decisions 2 and 3.
public class PublicKeyPoolTests
{
    #region Rent Tests

    [Fact]
    public void Rent_WhenThePoolKeepsNone_CreatesAnObject()
    {
        List<TrackedObject> created = [];
        var pool = new PublicKeyPool<TrackedObject>(() => Track(created), maxRetained: 2);

        var item = pool.Rent();

        Assert.Same(Assert.Single(created), item);
    }

    [Fact]
    public void Rent_AfterAReturn_HandsOutTheSameObject()
    {
        List<TrackedObject> created = [];
        var pool = new PublicKeyPool<TrackedObject>(() => Track(created), maxRetained: 2);
        var first = pool.Rent();
        pool.Return(first);

        var second = pool.Rent();

        Assert.Same(first, second);
        Assert.Single(created);
        Assert.Equal(0, pool.RetainedCount);
    }

    [Fact]
    public void Rent_WhileAnotherCallerHoldsTheObject_CreatesAnother()
    {
        List<TrackedObject> created = [];
        var pool = new PublicKeyPool<TrackedObject>(() => Track(created), maxRetained: 2);
        var first = pool.Rent();

        var second = pool.Rent();

        Assert.NotSame(first, second);
        Assert.Equal(2, created.Count);
    }

    [Fact]
    public void Rent_WhenCreateThrows_KeepsNothingAndStaysUsable()
    {
        List<TrackedObject> created = [];
        var fails = true;
        var pool = new PublicKeyPool<TrackedObject>(
            () =>
                fails ? throw new InvalidOperationException("The import failed.") : Track(created),
            maxRetained: 2
        );

        Assert.Throws<InvalidOperationException>(() => pool.Rent());
        fails = false;
        var item = pool.Rent();

        Assert.Equal(0, pool.RetainedCount);
        Assert.Same(Assert.Single(created), item);
    }

    [Fact]
    public async Task Rent_WhenCallersRentTogether_HandsEachCallerADifferentObject()
    {
        const int callers = 8;
        const int maxRetained = 4;
        ConcurrentBag<TrackedObject> created = [];
        var pool = new PublicKeyPool<TrackedObject>(() => Track(created), maxRetained);
        Fill(pool, maxRetained);
        Assert.Equal(maxRetained, pool.RetainedCount);

        var rented = await RentAndReturnTogetherAsync(
            pool,
            callers,
            TestContext.Current.CancellationToken
        );

        Assert.Equal(callers, rented.Distinct(ReferenceEqualityComparer.Instance).Count());
        Assert.Equal(callers, created.Count);
    }

    #endregion

    #region Return Tests

    [Fact]
    public void Return_WhenThePoolHasRoom_KeepsTheObject()
    {
        List<TrackedObject> created = [];
        var pool = new PublicKeyPool<TrackedObject>(() => Track(created), maxRetained: 1);
        var item = pool.Rent();

        pool.Return(item);

        Assert.Equal(1, pool.RetainedCount);
        Assert.False(item.IsDisposed);
    }

    [Fact]
    public void Return_WhenThePoolIsFull_DisposesTheObject()
    {
        List<TrackedObject> created = [];
        var pool = new PublicKeyPool<TrackedObject>(() => Track(created), maxRetained: 1);
        var first = pool.Rent();
        var second = pool.Rent();
        pool.Return(first);

        pool.Return(second);

        Assert.Equal(1, pool.RetainedCount);
        Assert.False(first.IsDisposed);
        Assert.True(second.IsDisposed);
    }

    [Fact]
    public async Task Return_WhenCallersReturnTogether_KeepsTheLimitAndDisposesTheRest()
    {
        const int callers = 8;
        const int maxRetained = 3;
        ConcurrentBag<TrackedObject> created = [];
        var pool = new PublicKeyPool<TrackedObject>(() => Track(created), maxRetained);

        var returned = await RentAndReturnTogetherAsync(
            pool,
            callers,
            TestContext.Current.CancellationToken
        );

        Assert.Equal(maxRetained, pool.RetainedCount);
        Assert.Equal(callers - maxRetained, returned.Count(item => item.IsDisposed));
        TrackedObject[] kept = [.. Enumerable.Range(0, maxRetained).Select(_ => pool.Rent())];
        Assert.All(kept, item => Assert.False(item.IsDisposed));
        Assert.Equal(callers, created.Count);
    }

    #endregion

    #region Lease Tests

    [Fact]
    public void Lease_WhenDisposed_ReturnsTheObjectToThePool()
    {
        List<TrackedObject> created = [];
        var pool = new PublicKeyPool<TrackedObject>(() => Track(created), maxRetained: 1);

        TrackedObject leased;
        using (var lease = pool.Lease())
        {
            leased = lease.Value;
            Assert.Equal(0, pool.RetainedCount);
        }

        Assert.Equal(1, pool.RetainedCount);
        var next = pool.Rent();
        Assert.Same(leased, next);
        Assert.Single(created);
    }

    [Fact]
    public void Lease_WhenTheCallerThrows_ReturnsTheObjectToThePool()
    {
        List<TrackedObject> created = [];
        var pool = new PublicKeyPool<TrackedObject>(() => Track(created), maxRetained: 1);

        Assert.Throws<InvalidOperationException>(() => UseLeaseAndThrow(pool));

        Assert.Equal(1, pool.RetainedCount);
        var item = Assert.Single(created);
        Assert.False(item.IsDisposed);
    }

    [Fact]
    public void Lease_WhenDefault_ReturnsNothing()
    {
        var lease = default(PublicKeyPoolLease<TrackedObject>);

        lease.Dispose();

        Assert.Null(lease.Value);
    }

    #endregion

    #region Scaffolding

    private static void UseLeaseAndThrow(PublicKeyPool<TrackedObject> pool)
    {
        using var lease = pool.Lease();
        Assert.False(lease.Value.IsDisposed);
        throw new InvalidOperationException("The verification failed.");
    }

    private static TimeSpan GateTimeout { get; } = TimeSpan.FromSeconds(10);

    private static void Fill(PublicKeyPool<TrackedObject> pool, int count)
    {
        TrackedObject[] items = [.. Enumerable.Range(0, count).Select(_ => pool.Rent())];
        foreach (var item in items)
            pool.Return(item);
    }

    // Each caller runs on a thread of its own and waits at a gate before it rents and again before it returns, so every
    // caller holds its object at once and the rents, then the returns, run together. Every wait has a timeout.
    private static async ValueTask<TrackedObject[]> RentAndReturnTogetherAsync(
        PublicKeyPool<TrackedObject> pool,
        int callers,
        CancellationToken cancellationToken
    )
    {
        using var gate = new Barrier(callers);
        var calls = new Task<TrackedObject>[callers];
        for (var i = 0; i < callers; i++)
        {
            calls[i] = Task.Factory.StartNew(
                () =>
                {
                    Wait(gate, cancellationToken);
                    var item = pool.Rent();
                    Wait(gate, cancellationToken);
                    pool.Return(item);
                    return item;
                },
                cancellationToken,
                TaskCreationOptions.LongRunning,
                TaskScheduler.Default
            );
        }

        return await Task.WhenAll(calls).WaitAsync(GateTimeout * 3, cancellationToken);
    }

    private static void Wait(Barrier gate, CancellationToken cancellationToken)
    {
        if (!gate.SignalAndWait(GateTimeout, cancellationToken))
            throw new TimeoutException("The other callers didn't reach the gate.");
    }

    private static TrackedObject Track(ConcurrentBag<TrackedObject> created)
    {
        var item = new TrackedObject();
        created.Add(item);
        return item;
    }

    private static TrackedObject Track(List<TrackedObject> created)
    {
        var item = new TrackedObject();
        created.Add(item);
        return item;
    }

    private sealed class TrackedObject : IDisposable
    {
        public bool IsDisposed { get; private set; }

        public void Dispose() => IsDisposed = true;
    }

    #endregion
}
