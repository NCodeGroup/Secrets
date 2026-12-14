// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Runtime.CompilerServices;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Forwards every member to a registered <see cref="IRemoteKeyProvider"/> and records each call that creates, destroys
/// or retags a key, and each listing of keys, as a span, a count and a duration tagged with the provider's name, the
/// operation and the outcome.
/// </summary>
/// <param name="inner">The registered provider that every member forwards to.</param>
// See ADR-1656: no tag carries a key identifier, a deployment, a group, an owner or a secret identifier.
// See ADR-1669: a listing is one call, from its first request to its end, and carries no algorithm tag.
internal sealed class RecordingRemoteKeyProvider(IRemoteKeyProvider inner) : IRemoteKeyProvider
{
    /// <summary>
    /// Gets the registered provider that every member forwards to.
    /// </summary>
    public IRemoteKeyProvider Inner { get; } = inner;

    /// <inheritdoc />
    public string Name => Inner.Name;

    /// <inheritdoc />
    public ValueTask<RemoteKeyCreationResult> CreateKeyAsync(
        RemoteKeyCreationRequest request,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);

        return RemoteKeyOperation.RunAsync(
            RemoteKeyTelemetry.CreateKeyOperation,
            Inner.Name,
            request.Algorithm.Algorithm,
            token => Inner.CreateKeyAsync(request, token),
            cancellationToken
        );
    }

    /// <inheritdoc />
    public ValueTask GetPublicKeyAsync(
        RemotePublicKeyRequest request,
        IBufferWriter<byte> subjectPublicKeyInfo,
        CancellationToken cancellationToken
    ) => Inner.GetPublicKeyAsync(request, subjectPublicKeyInfo, cancellationToken);

    /// <inheritdoc />
    public ValueTask<int> SignAsync(
        RemoteSignatureRequest request,
        Memory<byte> signature,
        CancellationToken cancellationToken
    ) => Inner.SignAsync(request, signature, cancellationToken);

    /// <inheritdoc />
    public ValueTask<int> DecryptAsync(
        RemoteDecryptionRequest request,
        Memory<byte> plaintext,
        CancellationToken cancellationToken
    ) => Inner.DecryptAsync(request, plaintext, cancellationToken);

    /// <inheritdoc />
    public ValueTask<int> DeriveSharedSecretAsync(
        RemoteKeyAgreementRequest request,
        Memory<byte> sharedSecret,
        CancellationToken cancellationToken
    ) => Inner.DeriveSharedSecretAsync(request, sharedSecret, cancellationToken);

    /// <inheritdoc />
    public ValueTask<int> DecapsulateAsync(
        RemoteDecapsulationRequest request,
        Memory<byte> sharedSecret,
        CancellationToken cancellationToken
    ) => Inner.DecapsulateAsync(request, sharedSecret, cancellationToken);

    /// <inheritdoc />
    public ValueTask DestroyKeyAsync(string keyId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(keyId);

        return RemoteKeyOperation.RunAsync(
            RemoteKeyTelemetry.DestroyKeyOperation,
            Inner.Name,
            algorithm: null,
            token => Inner.DestroyKeyAsync(keyId, token),
            cancellationToken
        );
    }

    /// <inheritdoc />
    public ValueTask RetagKeyAsync(
        string keyId,
        string deployment,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(keyId);
        ArgumentNullException.ThrowIfNull(deployment);

        return RemoteKeyOperation.RunAsync(
            RemoteKeyTelemetry.RetagKeyOperation,
            Inner.Name,
            algorithm: null,
            token => Inner.RetagKeyAsync(keyId, deployment, token),
            cancellationToken
        );
    }

    /// <inheritdoc />
    public bool IsInLocation(string keyId) => Inner.IsInLocation(keyId);

    /// <inheritdoc />
    public IAsyncEnumerable<RemoteKeyListing> ListKeysAsync(
        RemoteKeyListRequest request,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);

        return ListAndRecordAsync(request, cancellationToken);
    }

    /// <summary>
    /// Lists the keys through the registered provider and records the whole listing as one call: from the request for
    /// its first listing to its end, with the outcome of the exception that ends it, or <c>success</c> when it ends or
    /// its caller stops reading it.
    /// </summary>
    /// <param name="request">The request that selects the keys to list.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The listings of the registered provider, in its order.</returns>
    private async IAsyncEnumerable<RemoteKeyListing> ListAndRecordAsync(
        RemoteKeyListRequest request,
        [EnumeratorCancellation] CancellationToken cancellationToken
    )
    {
        var operation = RemoteKeyOperation.Start(
            RemoteKeyTelemetry.ListKeysOperation,
            Inner.Name,
            algorithm: null
        );
        IAsyncEnumerator<RemoteKeyListing>? enumerator = null;
        var failed = false;
        try
        {
            while (true)
            {
                RemoteKeyListing listing;
                try
                {
                    if (enumerator is null)
                    {
                        var listings = Inner.ListKeysAsync(request, cancellationToken);
                        enumerator = listings.GetAsyncEnumerator(cancellationToken);
                    }

                    if (!await enumerator.MoveNextAsync().ConfigureAwait(false))
                        break;

                    listing = enumerator.Current;
                }
                catch (Exception exception)
                {
                    failed = true;
                    operation.Fail(exception, cancellationToken);
                    throw;
                }

                yield return listing;
            }
        }
        finally
        {
            // A listing that ends, or that its caller stops reading, succeeded; one that threw is recorded already.
            if (!failed)
                operation.Complete();

            if (enumerator is not null)
                await enumerator.DisposeAsync().ConfigureAwait(false);
        }
    }
}
