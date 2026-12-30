// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Records each call to a key management service as a span, a count and a duration tagged with the service's name,
/// the operation, the outcome and, when the call has one, the algorithm. The catalog gives each contract's
/// <see cref="RemoteKeyContract{TContract}.Recording"/> a recorder bound to the service's name and the operations the
/// contract declares, which refuses any other operation.
/// </summary>
/// <remarks>
/// The recorder tags each call with the algorithm it is given, as given, so a caller passes the algorithm of a row that
/// an <see cref="IRemoteKeyDescriptorSource"/> declares for the service, or <see langword="null"/>, and never a value
/// that a request carries, such as a key identifier, a tenant or an access.
/// </remarks>
/// <seealso href="/guides/trace-remote-key-calls/"/>
// See ADR-1750 decision 5: no tag carries a key identifier, an access, key material or an exception's message.
[PublicAPI]
public interface IRemoteKeyCallRecorder
{
    /// <summary>
    /// Makes a call and records it: with the <c>success</c> outcome when the call returns, and otherwise with the
    /// outcome of the exception that ends it, which it then rethrows.
    /// </summary>
    /// <typeparam name="T">The type of the call's result.</typeparam>
    /// <param name="operation">The operation, one of the operations the contract declares.</param>
    /// <param name="algorithm">The algorithm of the row the call acts for, or <see langword="null"/> when the call
    /// names its key by its identifier alone.</param>
    /// <param name="callAsync">The call to the key management service, which receives
    /// <paramref name="cancellationToken"/>.</param>
    /// <param name="cancellationToken">The caller's token to monitor for cancellation requests.</param>
    /// <returns>The call's result.</returns>
    /// <exception cref="InvalidOperationException">The contract doesn't declare
    /// <paramref name="operation"/>.</exception>
    ValueTask<T> RecordAsync<T>(
        string operation,
        string? algorithm,
        Func<CancellationToken, ValueTask<T>> callAsync,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Makes a call that returns no result and records it: with the <c>success</c> outcome when the call returns, and
    /// otherwise with the outcome of the exception that ends it, which it then rethrows.
    /// </summary>
    /// <param name="operation">The operation, one of the operations the contract declares.</param>
    /// <param name="algorithm">The algorithm of the row the call acts for, or <see langword="null"/> when the call
    /// names its key by its identifier alone.</param>
    /// <param name="callAsync">The call to the key management service, which receives
    /// <paramref name="cancellationToken"/>.</param>
    /// <param name="cancellationToken">The caller's token to monitor for cancellation requests.</param>
    /// <returns>A task that completes when the call completes.</returns>
    /// <exception cref="InvalidOperationException">The contract doesn't declare
    /// <paramref name="operation"/>.</exception>
    ValueTask RecordAsync(
        string operation,
        string? algorithm,
        Func<CancellationToken, ValueTask> callAsync,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Makes a call that returns a stream of results, such as a listing, and records the whole stream as one call:
    /// from the request for its first result to its end, with the outcome of the exception that ends it, or
    /// <c>success</c> when it ends or its caller stops reading it.
    /// </summary>
    /// <typeparam name="T">The type of the stream's results.</typeparam>
    /// <param name="operation">The operation, one of the operations the contract declares.</param>
    /// <param name="algorithm">The algorithm of the row the call acts for, or <see langword="null"/> when the call
    /// names its key by its identifier alone.</param>
    /// <param name="callAsync">The call to the key management service, which receives
    /// <paramref name="cancellationToken"/>.</param>
    /// <param name="cancellationToken">The caller's token to monitor for cancellation requests.</param>
    /// <returns>The call's results, in its order.</returns>
    /// <exception cref="InvalidOperationException">The contract doesn't declare
    /// <paramref name="operation"/>.</exception>
    IAsyncEnumerable<T> RecordStreamAsync<T>(
        string operation,
        string? algorithm,
        Func<CancellationToken, IAsyncEnumerable<T>> callAsync,
        CancellationToken cancellationToken
    );
}
