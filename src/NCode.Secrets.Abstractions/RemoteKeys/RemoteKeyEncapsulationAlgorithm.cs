// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Describes one row of the mapping from a key encapsulation mechanism's parameter set, such as <c>ML-KEM-768</c>, to
/// the way a key management service creates a key and decapsulates a shared secret with it.
/// </summary>
/// <seealso href="/guides/write-a-remote-key-provider/"/>
// See ADR-1604 decision 6.
[PublicAPI]
public sealed record RemoteKeyEncapsulationAlgorithm : RemoteKeyAlgorithm
{
    /// <summary>
    /// Gets the key management service's name for the key encapsulation mechanism, such as <c>ML_KEM</c>, used when
    /// the service decapsulates a shared secret.
    /// </summary>
    public required string KeyEncapsulationAlgorithm { get; init; }

    /// <inheritdoc />
    public override string Use => SecretKeyUses.Encryption;
}
