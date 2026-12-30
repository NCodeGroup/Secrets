// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Collections.Immutable;
using System.Runtime.CompilerServices;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Records the calls of one contract of one service, which the catalog gives to the contract's
/// <see cref="RemoteKeyContract{TContract}.Recording"/>, as a span, a count and a duration tagged with the service's
/// name, the operation, the outcome and, when the call has one, the algorithm.
/// </summary>
/// <param name="service">The name of the service, which tags each call.</param>
/// <param name="operations">The operations the contract declares, the only ones this recorder records.</param>
// See ADR-1750 decision 5 and ADR-1599.
internal sealed class RemoteKeyCallRecorder(string service, ImmutableArray<string> operations)
    : IRemoteKeyCallRecorder
{
    /// <summary>
    /// Gets the name of the service, which tags each call.
    /// </summary>
    public string Service { get; } = service;

    /// <summary>
    /// Gets the operations the contract declares, which each call is checked against.
    /// </summary>
    public FrozenSet<string> Operations { get; } = operations.ToFrozenSet(StringComparer.Ordinal);

    /// <inheritdoc />
    public ValueTask<T> RecordAsync<T>(
        string operation,
        string? algorithm,
        Func<CancellationToken, ValueTask<T>> callAsync,
        CancellationToken cancellationToken
    )
    {
        CheckOperation(operation);
        ArgumentNullException.ThrowIfNull(callAsync);

        return RemoteKeyOperation.RunAsync(
            operation,
            Service,
            algorithm,
            callAsync,
            cancellationToken
        );
    }

    /// <inheritdoc />
    public ValueTask RecordAsync(
        string operation,
        string? algorithm,
        Func<CancellationToken, ValueTask> callAsync,
        CancellationToken cancellationToken
    )
    {
        CheckOperation(operation);
        ArgumentNullException.ThrowIfNull(callAsync);

        return RemoteKeyOperation.RunAsync(
            operation,
            Service,
            algorithm,
            callAsync,
            cancellationToken
        );
    }

    /// <inheritdoc />
    public IAsyncEnumerable<T> RecordStreamAsync<T>(
        string operation,
        string? algorithm,
        Func<CancellationToken, IAsyncEnumerable<T>> callAsync,
        CancellationToken cancellationToken
    )
    {
        CheckOperation(operation);
        ArgumentNullException.ThrowIfNull(callAsync);

        return RecordStreamCoreAsync(operation, algorithm, callAsync, cancellationToken);
    }

    /// <summary>
    /// Fails for an operation that the contract doesn't declare, so that no call is recorded under an operation that
    /// the metrics catalog doesn't list.
    /// </summary>
    /// <param name="operation">The operation of the call.</param>
    /// <exception cref="InvalidOperationException">The contract doesn't declare
    /// <paramref name="operation"/>.</exception>
    // The metrics catalog is docs/metrics.md.
    private void CheckOperation(string operation)
    {
        ArgumentNullException.ThrowIfNull(operation);

        if (!Operations.Contains(operation))
        {
            throw new InvalidOperationException(
                $"The operation '{operation}' is not declared by the contract that records calls of the remote key service '{Service}'."
            );
        }
    }

    /// <summary>
    /// Makes the call and records the whole stream as one call: from the request for its first result to its end,
    /// with the outcome of the exception that ends it, or <c>success</c> when it ends or its caller stops reading it.
    /// </summary>
    /// <typeparam name="T">The type of the stream's results.</typeparam>
    /// <param name="operation">The operation of the call.</param>
    /// <param name="algorithm">The algorithm of the row the call acts for, or <see langword="null"/>.</param>
    /// <param name="callAsync">The call to the key management service.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The call's results, in its order.</returns>
    // See ADR-1669: a listing is one call, from its first request to its end.
    private async IAsyncEnumerable<T> RecordStreamCoreAsync<T>(
        string operation,
        string? algorithm,
        Func<CancellationToken, IAsyncEnumerable<T>> callAsync,
        [EnumeratorCancellation] CancellationToken cancellationToken
    )
    {
        var remoteKeyOperation = RemoteKeyOperation.Start(operation, Service, algorithm);
        IAsyncEnumerator<T>? enumerator = null;
        var failed = false;
        try
        {
            while (true)
            {
                T current;
                try
                {
                    if (enumerator is null)
                    {
                        var results = callAsync(cancellationToken);
                        enumerator = results.GetAsyncEnumerator(cancellationToken);
                    }

                    if (!await enumerator.MoveNextAsync().ConfigureAwait(false))
                        break;

                    current = enumerator.Current;
                }
                catch (Exception exception)
                {
                    failed = true;
                    remoteKeyOperation.Fail(exception, cancellationToken);
                    throw;
                }

                yield return current;
            }
        }
        finally
        {
            // A stream that ends, or that its caller stops reading, succeeded; one that threw is recorded already.
            if (!failed)
                remoteKeyOperation.Complete();

            if (enumerator is not null)
                await enumerator.DisposeAsync().ConfigureAwait(false);
        }
    }
}
