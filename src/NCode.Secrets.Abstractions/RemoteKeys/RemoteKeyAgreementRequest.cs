// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Describes one key agreement for a <see cref="IRemoteKeyAgreement"/> to perform.
/// </summary>
/// <seealso href="/guides/write-a-remote-key-provider/"/>
// See ADR-1576.
[PublicAPI]
public sealed class RemoteKeyAgreementRequest
{
    /// <summary>
    /// Gets the key management service's identifier for the key to agree with.
    /// </summary>
    public required string KeyId { get; init; }

    /// <summary>
    /// Gets the access through which the service reaches the key, or <see langword="null"/> for the host's own
    /// credentials.
    /// </summary>
    public RemoteKeyAccess? Access { get; init; }

    /// <summary>
    /// Gets the row of the mapping vocabulary that selects the key management service's key agreement algorithm.
    /// </summary>
    public required RemoteKeyAgreementAlgorithm Algorithm { get; init; }

    /// <summary>
    /// Gets the DER-encoded <c>SubjectPublicKeyInfo</c> of the peer's public key on the key's curve. The memory is
    /// valid until the call to <see cref="IRemoteKeyAgreement.DeriveSharedSecretAsync"/> completes.
    /// </summary>
    public required ReadOnlyMemory<byte> PeerSubjectPublicKeyInfo { get; init; }
}
