// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Secrets.Keys;

namespace NCode.Secrets.Tests.Keys;

// See ADR-1701 decisions 2 and 3.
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

    #endregion

    #region Scaffolding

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
