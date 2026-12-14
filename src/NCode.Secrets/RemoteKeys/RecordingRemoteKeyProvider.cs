// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Forwards every member to a registered <see cref="IRemoteKeyProvider"/> and records each call that creates, destroys
/// or retags a key as a span, a count and a duration tagged with the provider's name, the operation and the outcome.
/// </summary>
/// <param name="inner">The registered provider that every member forwards to.</param>
// See ADR-1656: no tag carries a key identifier, a deployment, a group, an owner or a secret identifier.
internal sealed class RecordingRemoteKeyProvider(IRemoteKeyProvider inner) : IRemoteKeyProvider
{
    /// <summary>
    /// Gets the registered provider that every member forwards to.
    /// </summary>
    public IRemoteKeyProvider Inner { get; } = inner;

    /// <inheritdoc />
    public string Name => Inner.Name;

    /// <inheritdoc />
    public async ValueTask<RemoteKeyCreationResult> CreateKeyAsync(
        RemoteKeyCreationRequest request,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);

        var algorithm = request.Algorithm.Algorithm;
        var operation = RemoteKeyOperation.Start(
            RemoteKeyTelemetry.CreateKeyOperation,
            Inner.Name,
            algorithm
        );
        try
        {
            var result = await Inner
                .CreateKeyAsync(request, cancellationToken)
                .ConfigureAwait(false);
            operation.Complete();
            return result;
        }
        catch (Exception exception)
        {
            operation.Fail(exception, cancellationToken);
            throw;
        }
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

        return RecordAsync(
            RemoteKeyTelemetry.DestroyKeyOperation,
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

        return RecordAsync(
            RemoteKeyTelemetry.RetagKeyOperation,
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
    ) => Inner.ListKeysAsync(request, cancellationToken);

    /// <summary>
    /// Makes a call that names its key by its identifier alone and records it: with the <c>success</c> outcome when the
    /// call returns, and otherwise with the outcome of the exception that ends it, which it then rethrows.
    /// </summary>
    /// <param name="operation">The operation, one of the operation names of <see cref="RemoteKeyTelemetry"/>.</param>
    /// <param name="call">The call to the registered provider, which receives <paramref name="cancellationToken"/>.</param>
    /// <param name="cancellationToken">The caller's token to monitor for cancellation requests.</param>
    /// <returns>A task that completes when the call completes.</returns>
    private async ValueTask RecordAsync(
        string operation,
        Func<CancellationToken, ValueTask> call,
        CancellationToken cancellationToken
    )
    {
        var remoteKeyOperation = RemoteKeyOperation.Start(operation, Inner.Name, algorithm: null);
        try
        {
            await call(cancellationToken).ConfigureAwait(false);
            remoteKeyOperation.Complete();
        }
        catch (Exception exception)
        {
            remoteKeyOperation.Fail(exception, cancellationToken);
            throw;
        }
    }
}
