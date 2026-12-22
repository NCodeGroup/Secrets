// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Concurrent;

namespace NCode.Secrets.KeyRing;

/// <summary>
/// Bounds the calls that one key store serves at once, and keeps the .NET objects that its calls open so that each
/// call uses one object at a time and no call opens a key again while an object of that key is idle.
/// </summary>
/// <remarks>
/// A TPM runs one command at a time and a hardware security module limits its sessions, so a call waits for one of the
/// store's permits before it runs. An object holds a handle to a key that the device never gives up, so it holds no
/// private material, and the gate keeps every object until it is disposed itself.
/// </remarks>
/// <param name="maxConcurrency">The number of calls that may run at once.</param>
// See ADR-1710 decision 6 and ADR-1702.
internal sealed class KeyRingGate(int maxConcurrency) : IDisposable
{
    /// <summary>
    /// Gets the permits that bound the calls running at once.
    /// </summary>
    private SemaphoreSlim Permits { get; } = new(maxConcurrency, maxConcurrency);

    /// <summary>
    /// Gets the idle objects, by the .NET type and the part of the key that was opened.
    /// </summary>
    internal ConcurrentDictionary<
        (Type Type, KeyRingKeyPart Part),
        ConcurrentBag<IDisposable>
    > Idle { get; } = new();

    /// <summary>
    /// Waits for a permit, then runs the blocking work on the thread pool with an object of the key.
    /// </summary>
    /// <typeparam name="TKey">The .NET type of the key.</typeparam>
    /// <typeparam name="TResult">The type that the work returns.</typeparam>
    /// <param name="part">The key's own name in the store, and whether only its public half is asked for.</param>
    /// <param name="open">Opens the key when no idle object of it exists.</param>
    /// <param name="work">The call that uses the object, which no other call uses until it returns.</param>
    /// <param name="cancellationToken">
    /// The token that ends the wait for a permit and a call that has not started.
    /// </param>
    /// <returns>The result of the work.</returns>
    /// <remarks>
    /// The object goes back to the idle objects after a failed call too, because disposing one key of an OpenSSL
    /// provider can end the provider's module under every other key of the process. A started call is not interrupted.
    /// </remarks>
    public async ValueTask<TResult> RunAsync<TKey, TResult>(
        KeyRingKeyPart part,
        Func<TKey> open,
        Func<TKey, TResult> work,
        CancellationToken cancellationToken
    )
        where TKey : class, IDisposable
    {
        await Permits.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await Task.Run(
                    () =>
                    {
                        var slot = (typeof(TKey), part);
                        var key =
                            Idle.TryGetValue(slot, out var bag) && bag.TryTake(out var idle)
                                ? (TKey)idle
                                : open();
                        try
                        {
                            return work(key);
                        }
                        finally
                        {
                            // The slot is made only once a key has opened, so a name that the store refuses leaves
                            // none behind.
                            Idle.GetOrAdd(slot, static _ => []).Add(key);
                        }
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        finally
        {
            Permits.Release();
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        foreach (var bag in Idle.Values)
        {
            foreach (var key in bag)
            {
                key.Dispose();
            }
        }

        Permits.Dispose();
    }
}
