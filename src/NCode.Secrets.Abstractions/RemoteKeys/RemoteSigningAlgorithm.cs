// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Describes one row of the mapping from a JOSE signature algorithm, or for an ML-DSA or SLH-DSA key its parameter set,
/// to the way a key management service creates a key and signs for it.
/// </summary>
/// <seealso href="/guides/write-a-remote-key-provider/"/>
// See ADR-1576.
[PublicAPI]
public sealed record RemoteSigningAlgorithm : RemoteKeyAlgorithm
{
    /// <summary>
    /// Gets the key management service's name for the signing algorithm, used when the service signs.
    /// </summary>
    public required string SigningAlgorithm { get; init; }

    /// <summary>
    /// Gets the digest algorithm that the service signs, or <see langword="null"/> when the service receives the whole
    /// signing input or, for a row whose <see cref="IsExternalMu"/> is set, the message representative μ.
    /// </summary>
    public HashAlgorithmName? DigestAlgorithm { get; init; }

    /// <summary>
    /// Gets a value indicating whether the service returns an ECDSA signature as a DER <c>SEQUENCE</c>.
    /// </summary>
    public bool IsDerEncodedSignature { get; init; }

    /// <summary>
    /// Gets a value indicating whether the service signs the 64-byte message representative μ of FIPS 204 that the key
    /// computes from the signing input, as an ML-DSA row does, rather than the signing input or its digest.
    /// </summary>
    // See ADR-1604 decision 4.
    public bool IsExternalMu { get; init; }

    /// <inheritdoc />
    public override string Use => SecretKeyUses.Signature;
}
