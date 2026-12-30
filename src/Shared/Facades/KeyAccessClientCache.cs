// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Concurrent;

namespace NCode.Secrets.Facades;

/// <summary>
/// Caches the clients that reach a key through the identity of an access, and runs each operation with such a client.
/// </summary>
/// <typeparam name="TClient">The type of the client; only a client that is <see cref="IDisposable"/> is
/// disposed.</typeparam>
/// <remarks>
/// <para>
/// The identities come from the requests of the owners of the keys, so the cache keeps a client only while it works.
/// An entry is confirmed by its first successful operation and is then kept until it is idle or the cache is disposed.
/// An operation that fails on an entry that is not confirmed removes the entry, so an identity that does not work
/// leaves nothing cached. A failure of a confirmed entry, such as a throttle, and a cancellation of the caller's own
/// token, remove nothing; any other cancellation, such as a timeout of the client, is a failure.
/// </para>
/// <para>
/// An entry creates its client once, and callers that race share the creation. A creation that fails is not cached. A
/// removed entry disposes its client when the last operation in flight with it ends, so an operation never runs with a
/// disposed client. A client whose creation failed or never completed is not disposed. An entry that is not used for
/// longer than the idle timeout, with nothing in flight, is removed by the next sweep. A use of the cache runs a sweep
/// when a tenth of the idle timeout has passed since the previous sweep, so sweeps recur for as long as the cache is
/// used, and the uses in between only look up their entry.
/// </para>
/// <para>
/// The provider packages share no internal assembly, so each compiles this one source as an internal class of its
/// own, in its own <c>Facades</c> namespace, as <c>src/Shared/KeyAccessClientCache.targets</c> writes it.
/// </para>
/// </remarks>
/// <param name="timeProvider">The provider of the timestamps that measure how long an entry is idle.</param>
/// <param name="idleTimeout">The time after which an entry that is not used is removed.</param>
// See ADR-1745 decision 4.
internal sealed class KeyAccessClientCache<TClient>(TimeProvider timeProvider, TimeSpan idleTimeout)
    : IDisposable
    where TClient : class
{
    /// <summary>
    /// The timestamp of the last sweep for idle entries, or of the creation of the cache before the first sweep.
    /// </summary>
    private long _lastSweep = timeProvider.GetTimestamp();

    /// <summary>
    /// Gets the entries, keyed by the ordinal key that identifies each client, such as one derived from an access.
    /// </summary>
    private ConcurrentDictionary<string, KeyAccessClientEntry<TClient>> Entries { get; } =
        new(StringComparer.Ordinal);

    /// <summary>
    /// Gets the time that passes between two sweeps for idle entries, a tenth of the idle timeout.
    /// </summary>
    private TimeSpan SweepInterval { get; } = idleTimeout / 10;

    /// <summary>
    /// Runs an operation with the client for a key, creating and caching the client on its first use.
    /// </summary>
    /// <typeparam name="TResult">The type of the result of the operation.</typeparam>
    /// <param name="key">The key that identifies the client, such as one derived from an access.</param>
    /// <param name="create">Creates the client; it is called at most once for a cached entry.</param>
    /// <param name="operation">The operation to run with the client.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The result of the operation.</returns>
    public async ValueTask<TResult> UseAsync<TResult>(
        string key,
        Func<CancellationToken, ValueTask<TClient>> create,
        Func<TClient, CancellationToken, ValueTask<TResult>> operation,
        CancellationToken cancellationToken
    )
    {
        RemoveIdleEntriesWhenDue();

        var (entry, hasEntered) = EnterEntry(key, create);
        while (!hasEntered)
        {
            var staleEntry = new KeyValuePair<string, KeyAccessClientEntry<TClient>>(key, entry);
            Entries.TryRemove(staleEntry);
            (entry, hasEntered) = EnterEntry(key, create);
        }

        try
        {
            var clientTask = entry.Creation;

            TClient client;
            try
            {
                client = await clientTask.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception) when (clientTask.IsCompleted && !clientTask.IsCompletedSuccessfully)
            {
                RemoveAndRelease(key, entry);
                throw;
            }

            TResult result;
            try
            {
                result = await operation(client, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception exception)
                when (!entry.IsConfirmed
                    && !(
                        exception is OperationCanceledException
                        && cancellationToken.IsCancellationRequested
                    )
                )
            {
                RemoveAndRelease(key, entry);
                throw;
            }

            entry.Confirm();
            return result;
        }
        finally
        {
            entry.Exit();
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        foreach (var pair in Entries)
        {
            if (Entries.TryRemove(pair))
                pair.Value.Release();
        }
    }

    /// <summary>
    /// Gets or adds the entry for a key and registers a use of it.
    /// </summary>
    /// <param name="key">The key that identifies the entry.</param>
    /// <param name="create">Creates the client of a new entry.</param>
    /// <returns>The entry, and whether the use is registered; a released entry does not register the use.</returns>
    private (KeyAccessClientEntry<TClient> Entry, bool HasEntered) EnterEntry(
        string key,
        Func<CancellationToken, ValueTask<TClient>> create
    )
    {
        var entry = Entries.GetOrAdd(
            key,
            static (_, state) =>
                new KeyAccessClientEntry<TClient>(state.TimeProvider, state.Create),
            (TimeProvider: timeProvider, Create: create)
        );

        return (entry, entry.Enter());
    }

    /// <summary>
    /// Removes exactly the given entry and releases it.
    /// </summary>
    /// <param name="key">The key that identifies the entry.</param>
    /// <param name="entry">The entry to remove and release.</param>
    private void RemoveAndRelease(string key, KeyAccessClientEntry<TClient> entry)
    {
        var removedEntry = new KeyValuePair<string, KeyAccessClientEntry<TClient>>(key, entry);
        Entries.TryRemove(removedEntry);
        entry.Release();
    }

    /// <summary>
    /// Sweeps for idle entries when the sweep interval has passed since the last sweep, and lets only one of the uses
    /// that race run the sweep.
    /// </summary>
    private void RemoveIdleEntriesWhenDue()
    {
        var lastSweep = Volatile.Read(ref _lastSweep);
        if (timeProvider.GetElapsedTime(lastSweep) < SweepInterval)
            return;

        var now = timeProvider.GetTimestamp();
        if (Interlocked.CompareExchange(ref _lastSweep, now, lastSweep) != lastSweep)
            return;

        RemoveIdleEntries();
    }

    /// <summary>
    /// Removes and releases every entry that is not used for longer than the idle timeout and has nothing in flight.
    /// </summary>
    private void RemoveIdleEntries()
    {
        foreach (var pair in Entries)
        {
            var entry = pair.Value;
            if (entry.IsInFlight || timeProvider.GetElapsedTime(entry.LastUse) <= idleTimeout)
                continue;

            if (Entries.TryRemove(pair))
                entry.Release();
        }
    }
}
