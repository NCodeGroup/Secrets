// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Concurrent;

namespace NCode.Secrets.Keys;

/// <summary>
/// Keeps the .NET objects that a key holding only its public half verifies with, and an RSA key encrypts with, so an
/// operation reuses one instead of importing the key again. Each object serves one caller at a time:
/// <see cref="Rent"/> hands out a kept object, or a new one when none is free, and <see cref="Return"/> keeps it for
/// the next caller, up to a limit, and disposes it beyond that limit. An operation takes its object through
/// <see cref="Lease"/>, whose disposal returns it.
/// </summary>
/// <typeparam name="T">The type of the .NET object, such as <see cref="System.Security.Cryptography.ECDsa"/>.</typeparam>
/// <param name="create">The function that imports the public key into a new object.</param>
/// <param name="maxRetained">The most objects the pool keeps between verifications.</param>
// See ADR-1702 decisions 2 and 3. The .NET objects aren't thread safe, so no two callers share one, and the pool never
// disposes the objects it keeps: they hold only public material, and the finalizers of their safe handles release them
// with the key.
internal sealed class PublicKeyPool<T>(Func<T> create, int maxRetained)
    where T : class, IDisposable
{
    private int _retainedCount;

    /// <summary>
    /// Gets the function that imports the public key into a new object.
    /// </summary>
    private Func<T> Create { get; } = create;

    /// <summary>
    /// Gets the most objects the pool keeps between verifications.
    /// </summary>
    private int MaxRetained { get; } = maxRetained;

    /// <summary>
    /// Gets the objects the pool keeps, which no caller holds.
    /// </summary>
    private ConcurrentQueue<T> Retained { get; } = new();

    /// <summary>
    /// Gets the number of objects the pool keeps, which no caller holds.
    /// </summary>
    /// <remarks>
    /// While callers rent and return at once, the count can exceed the objects the pool holds by the number of calls in
    /// flight, since <see cref="Return"/> counts an object before it keeps it and <see cref="Rent"/> counts it out after
    /// it takes it. The count is exact when no call is in flight.
    /// </remarks>
    public int RetainedCount => Volatile.Read(ref _retainedCount);

    /// <summary>
    /// Hands out an object as <see cref="Rent"/> does, in a lease whose disposal hands it back through
    /// <see cref="Return"/>.
    /// </summary>
    /// <returns>The lease, which the caller disposes once, with a <see langword="using"/> declaration.</returns>
    public PublicKeyPoolLease<T> Lease()
    {
        var item = Rent();
        return new PublicKeyPoolLease<T>(this, item);
    }

    /// <summary>
    /// Hands out an object the pool keeps, or imports a new one when the pool keeps none.
    /// </summary>
    /// <returns>The object, which the caller hands back through <see cref="Return"/>.</returns>
    public T Rent()
    {
        if (!Retained.TryDequeue(out var item))
            return Create();

        Interlocked.Decrement(ref _retainedCount);
        return item;
    }

    /// <summary>
    /// Keeps an object that <see cref="Rent"/> handed out for the next caller, or disposes it when the pool keeps as many
    /// objects as it may.
    /// </summary>
    /// <param name="item">The object to hand back.</param>
    public void Return(T item)
    {
        if (Interlocked.Increment(ref _retainedCount) <= MaxRetained)
        {
            Retained.Enqueue(item);
            return;
        }

        Interlocked.Decrement(ref _retainedCount);
        item.Dispose();
    }
}
