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
// See ADR-1702 decision 2. A ref struct can't be boxed, kept in a field or captured by a lambda, so the lease that a
// using declaration disposes is the only one that returns the object; a default lease holds no pool and returns
// nothing.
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
    /// Hands the object back to the pool it came from.
    /// </summary>
    public void Dispose() => Pool?.Return(Value);
}
