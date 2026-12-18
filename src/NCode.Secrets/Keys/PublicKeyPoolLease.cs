// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Secrets.Keys;

/// <summary>
/// Holds an object that <see cref="PublicKeyPool{T}.Lease"/> rented and hands it back to the pool when disposed, so a
/// verification that takes the lease in a <see langword="using"/> declaration returns the object also when it throws.
/// </summary>
/// <typeparam name="T">The type of the .NET object, such as <see cref="System.Security.Cryptography.ECDsa"/>.</typeparam>
/// <param name="pool">The pool the object came from.</param>
/// <param name="value">The rented object.</param>
// See ADR-1702 decision 2. A ref struct can't be boxed, kept in a field or captured by a lambda, and a using
// declaration disposes the one lease it holds once, so that lease returns its object once. A copy of the lease in a
// local that is disposed as well would return the object a second time, which no struct can prevent without state
// shared between copies, a cost per verification that the pool exists to avoid. So the caller takes the lease in a
// using declaration and never copies it or disposes it again. A default lease holds no pool and returns nothing.
internal readonly ref struct PublicKeyPoolLease<T>(PublicKeyPool<T> pool, T value) : IDisposable
    where T : class, IDisposable
{
    /// <summary>
    /// Gets the pool the object came from, or <see langword="null"/> for a default lease.
    /// </summary>
    private PublicKeyPool<T>? Pool { get; } = pool;

    /// <summary>
    /// Gets the rented object, which the caller uses until it disposes the lease.
    /// </summary>
    public T Value { get; } = value;

    /// <summary>
    /// Hands the object back to the pool it came from, and does nothing for a default lease.
    /// </summary>
    /// <remarks>
    /// Call it once: a second call, such as one on a copy of the lease, hands the object back again, and the pool would
    /// then hand it to two callers at once.
    /// </remarks>
    public void Dispose() => Pool?.Return(Value);
}
