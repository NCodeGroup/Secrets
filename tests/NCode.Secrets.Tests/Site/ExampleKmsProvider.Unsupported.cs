// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.Site;

// The members of the sample provider that its service doesn't offer.
public sealed partial class ExampleKmsProvider
{
    public bool IsInLocation(string keyId) => false;

    public ValueTask<RemoteKeyCreationResult> CreateKeyAsync(
        RemoteKeyCreationRequest request,
        CancellationToken cancellationToken
    ) => throw new InvalidOperationException("The example-kms provider creates no keys.");

    public IAsyncEnumerable<RemoteKeyListing> ListKeysAsync(
        RemoteKeyListRequest request,
        CancellationToken cancellationToken
    ) => throw new InvalidOperationException("The example-kms provider creates no keys to list.");

    public ValueTask RetagKeyAsync(
        string keyId,
        string deployment,
        CancellationToken cancellationToken
    ) => throw new InvalidOperationException("The example-kms provider tags no keys.");

    public ValueTask DestroyKeyAsync(string keyId, CancellationToken cancellationToken) =>
        throw new InvalidOperationException("The example-kms provider destroys no keys.");

    public ValueTask<int> DecryptAsync(
        RemoteDecryptionRequest request,
        Memory<byte> plaintext,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException("The example-kms service does not decrypt.");

    public ValueTask<int> DeriveSharedSecretAsync(
        RemoteKeyAgreementRequest request,
        Memory<byte> sharedSecret,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException("The example-kms service does not agree keys.");

    public ValueTask<int> DecapsulateAsync(
        RemoteDecapsulationRequest request,
        Memory<byte> sharedSecret,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException("The example-kms service does not decapsulate.");
}
