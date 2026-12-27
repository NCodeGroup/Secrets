// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Fuzz;

/// <summary>
/// Describes <see cref="ConfigurationRemoteKeyProvider"/> and its rows: <c>RS256</c> for a 2048-bit RSA key,
/// <c>ES256</c> for a P-256 key, and <c>ES384</c> for a P-384 key, which the provider answers with its P-256 key, so the
/// resolver refuses the key it returns.
/// </summary>
// See ADR-1667 decision 2.
internal sealed class ConfigurationRemoteKeyDescriptors : IRemoteKeyDescriptorSource
{
    /// <summary>
    /// Gets the rows of the provider.
    /// </summary>
    private static RemoteKeyAlgorithm[] Rows { get; } =
    [
        new RemoteSigningAlgorithm
        {
            Provider = ConfigurationRemoteKeyProvider.ProviderName,
            Algorithm = "RS256",
            SecretType = SecretKeyTypes.Rsa,
            KeySizeBits = 2048,
            KeySpec = "RSA_2048",
            SigningAlgorithm = "RSASSA_PKCS1_V1_5_SHA_256",
            DigestAlgorithm = HashAlgorithmName.SHA256,
        },
        new RemoteSigningAlgorithm
        {
            Provider = ConfigurationRemoteKeyProvider.ProviderName,
            Algorithm = "ES256",
            SecretType = SecretKeyTypes.Ecc,
            KeySizeBits = 256,
            Curve = "P-256",
            KeySpec = "ECC_NIST_P256",
            SigningAlgorithm = "ECDSA_SHA_256",
            DigestAlgorithm = HashAlgorithmName.SHA256,
            IsDerEncodedSignature = true,
        },
        new RemoteSigningAlgorithm
        {
            Provider = ConfigurationRemoteKeyProvider.ProviderName,
            Algorithm = "ES384",
            SecretType = SecretKeyTypes.Ecc,
            KeySizeBits = 384,
            Curve = "P-384",
            KeySpec = "ECC_NIST_P384",
            SigningAlgorithm = "ECDSA_SHA_384",
            DigestAlgorithm = HashAlgorithmName.SHA384,
            IsDerEncodedSignature = true,
        },
    ];

    /// <inheritdoc />
    public IEnumerable<RemoteKeyProviderDescriptor> Providers =>
        [new() { Name = ConfigurationRemoteKeyProvider.ProviderName, CreatesKeys = false }];

    /// <inheritdoc />
    public IEnumerable<RemoteKeyAlgorithm> Algorithms => Rows;
}
