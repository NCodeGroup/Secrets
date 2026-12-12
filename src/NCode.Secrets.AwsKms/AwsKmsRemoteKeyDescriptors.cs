// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using NCode.Secrets.AwsKms.Options;
using NCode.Secrets.KeyTypes;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.AwsKms;

/// <summary>
/// Describes the AWS KMS remote key provider and its rows of the mapping from a JOSE algorithm, or for a post-quantum
/// key its parameter set, to the AWS Key Management Service key specification and the signing, encryption, key
/// agreement or key encapsulation algorithm that create a key and operate with it. The provider creates keys when a
/// region is set.
/// </summary>
/// <remarks>
/// RSA keys of 2048, 3072 and 4096 bits sign with <c>RS256</c>, <c>RS384</c> and <c>RS512</c> (PKCS #1 v1.5) and with
/// <c>PS256</c>, <c>PS384</c> and <c>PS512</c> (PSS); ECC keys on <c>P-256</c>, <c>P-384</c> and <c>P-521</c> sign with
/// <c>ES256</c>, <c>ES384</c> and <c>ES512</c>, and the service returns an ECDSA signature as a DER <c>SEQUENCE</c>.
/// Every RSA and ECC signing row has the service sign the digest of the signing input. RSA keys also decrypt a content
/// key with OAEP over SHA-1 (<c>RSA-OAEP</c>) or SHA-256 (<c>RSA-OAEP-256</c>), and ECC keys also agree a shared secret
/// with <c>DeriveSharedSecret</c> for <c>ECDH-ES</c> and <c>ECDH-ES+A128KW</c>, <c>ECDH-ES+A192KW</c> and
/// <c>ECDH-ES+A256KW</c>. ML-DSA keys of <c>ML-DSA-44</c>, <c>ML-DSA-65</c> and <c>ML-DSA-87</c> sign μ with
/// <c>ML_DSA_SHAKE_256</c>, and ML-KEM keys of <c>ML-KEM-512</c>, <c>ML-KEM-768</c> and <c>ML-KEM-1024</c> decapsulate
/// with <c>ML_KEM</c>.
/// </remarks>
// See ADR-1576 and ADR-1604.
internal sealed class AwsKmsRemoteKeyDescriptors(IOptions<AwsKmsRemoteKeyProviderOptions> options)
    : IRemoteKeyDescriptorSource
{
    /// <summary>
    /// Gets the sizes in bits of the RSA keys that the provider creates.
    /// </summary>
    private static int[] RsaKeySizesBits { get; } = [2048, 3072, 4096];

    /// <summary>
    /// Gets the digests of the signing rows, each with its size in bits and the curve whose size matches it.
    /// </summary>
    private static (
        int HashSizeBits,
        HashAlgorithmName Digest,
        EccCurveSpecification Curve
    )[] Hashes { get; } =
    [
        (256, HashAlgorithmName.SHA256, EccCurveSpecification.P256),
        (384, HashAlgorithmName.SHA384, EccCurveSpecification.P384),
        (512, HashAlgorithmName.SHA512, EccCurveSpecification.P521),
    ];

    /// <summary>
    /// Gets the JOSE content key decryption algorithms of the RSA rows, each with the name of the service's
    /// encryption algorithm that implements it.
    /// </summary>
    private static (string Algorithm, string EncryptionAlgorithm)[] DecryptionAlgorithms { get; } =
    [("RSA-OAEP", "RSAES_OAEP_SHA_1"), ("RSA-OAEP-256", "RSAES_OAEP_SHA_256")];

    /// <summary>
    /// Gets the JOSE key agreement algorithms of the ECC rows.
    /// </summary>
    private static string[] KeyAgreementAlgorithmNames { get; } =
    ["ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW"];

    /// <summary>
    /// Gets the ML-DSA parameter sets of the signing rows, each with the name of the service's key specification.
    /// </summary>
    private static (MLDsaAlgorithm Algorithm, string KeySpec)[] MlDsaKeySpecs { get; } =
    [
        (MLDsaAlgorithm.MLDsa44, "ML_DSA_44"),
        (MLDsaAlgorithm.MLDsa65, "ML_DSA_65"),
        (MLDsaAlgorithm.MLDsa87, "ML_DSA_87"),
    ];

    /// <summary>
    /// Gets the ML-KEM parameter sets of the key encapsulation rows, each with the name of the service's key
    /// specification.
    /// </summary>
    private static (MLKemAlgorithm Algorithm, string KeySpec)[] MlKemKeySpecs { get; } =
    [
        (MLKemAlgorithm.MLKem512, "ML_KEM_512"),
        (MLKemAlgorithm.MLKem768, "ML_KEM_768"),
        (MLKemAlgorithm.MLKem1024, "ML_KEM_1024"),
    ];

    /// <summary>
    /// Gets the rows of every algorithm that the provider describes, created once because they never change.
    /// </summary>
    private static IReadOnlyList<RemoteKeyAlgorithm> Rows { get; } = CreateRows();

    /// <summary>
    /// Gets the provider options, whose region decides whether the provider creates keys.
    /// </summary>
    private IOptions<AwsKmsRemoteKeyProviderOptions> Options { get; } = options;

    /// <inheritdoc />
    public IEnumerable<RemoteKeyProviderDescriptor> Providers =>
        [
            new()
            {
                Name = RemoteKeyProviderNames.AwsKms,
                CreatesKeys = !string.IsNullOrEmpty(Options.Value.Region),
            },
        ];

    /// <inheritdoc />
    public IEnumerable<RemoteKeyAlgorithm> Algorithms => Rows;

    /// <summary>
    /// Creates the rows of every algorithm that the provider describes: the RS and PS rows of each digest and RSA key
    /// size, the ES rows, the decryption rows, the key agreement rows, the ML-DSA rows and the ML-KEM rows.
    /// </summary>
    /// <returns>The rows, in that order.</returns>
    private static List<RemoteKeyAlgorithm> CreateRows()
    {
        // The RS and PS rows of each digest and size, the ES rows, the decryption rows, the key agreement rows, the
        // ML-DSA rows and the ML-KEM rows.
        var capacity =
            2 * Hashes.Length * RsaKeySizesBits.Length
            + Hashes.Length
            + DecryptionAlgorithms.Length * RsaKeySizesBits.Length
            + KeyAgreementAlgorithmNames.Length * Hashes.Length
            + MlDsaKeySpecs.Length
            + MlKemKeySpecs.Length;
        var rows = new List<RemoteKeyAlgorithm>(capacity);

        foreach (var (hashSizeBits, digest, _) in Hashes)
        {
            foreach (var keySizeBits in RsaKeySizesBits)
            {
                var row = CreateRsaRow(
                    $"RS{hashSizeBits}",
                    keySizeBits,
                    $"RSASSA_PKCS1_V1_5_SHA_{hashSizeBits}",
                    digest
                );
                rows.Add(row);
            }
        }

        foreach (var (hashSizeBits, digest, _) in Hashes)
        {
            foreach (var keySizeBits in RsaKeySizesBits)
            {
                var row = CreateRsaRow(
                    $"PS{hashSizeBits}",
                    keySizeBits,
                    $"RSASSA_PSS_SHA_{hashSizeBits}",
                    digest
                );
                rows.Add(row);
            }
        }

        foreach (var (hashSizeBits, digest, curve) in Hashes)
        {
            var row = new RemoteSigningAlgorithm
            {
                Provider = RemoteKeyProviderNames.AwsKms,
                Algorithm = $"ES{hashSizeBits}",
                SecretType = SecretKeyTypes.Ecc,
                KeySizeBits = curve.CurveSizeBits,
                Curve = curve.CurveName,
                KeySpec = $"ECC_NIST_P{curve.CurveSizeBits}",
                SigningAlgorithm = $"ECDSA_SHA_{hashSizeBits}",
                DigestAlgorithm = digest,
                IsDerEncodedSignature = true,
            };
            rows.Add(row);
        }

        foreach (var (algorithm, encryptionAlgorithm) in DecryptionAlgorithms)
        {
            foreach (var keySizeBits in RsaKeySizesBits)
            {
                var row = new RemoteDecryptionAlgorithm
                {
                    Provider = RemoteKeyProviderNames.AwsKms,
                    Algorithm = algorithm,
                    SecretType = SecretKeyTypes.Rsa,
                    KeySizeBits = keySizeBits,
                    KeySpec = $"RSA_{keySizeBits}",
                    EncryptionAlgorithm = encryptionAlgorithm,
                };
                rows.Add(row);
            }
        }

        foreach (var algorithm in KeyAgreementAlgorithmNames)
        {
            foreach (var (_, _, curve) in Hashes)
            {
                var row = new RemoteKeyAgreementAlgorithm
                {
                    Provider = RemoteKeyProviderNames.AwsKms,
                    Algorithm = algorithm,
                    SecretType = SecretKeyTypes.Ecc,
                    KeySizeBits = curve.CurveSizeBits,
                    Curve = curve.CurveName,
                    KeySpec = $"ECC_NIST_P{curve.CurveSizeBits}",
                    KeyAgreementAlgorithm = "ECDH",
                };
                rows.Add(row);
            }
        }

        // An ML-DSA row has the service sign the message representative μ, so the signing input meets no size limit.
        foreach (var (algorithm, keySpec) in MlDsaKeySpecs)
        {
            var row = new RemoteSigningAlgorithm
            {
                Provider = RemoteKeyProviderNames.AwsKms,
                Algorithm = algorithm.Name,
                SecretType = SecretKeyTypes.Akp,
                KeySizeBits = algorithm.PublicKeySizeInBytes * 8,
                Curve = algorithm.Name,
                KeySpec = keySpec,
                SigningAlgorithm = "ML_DSA_SHAKE_256",
                IsExternalMu = true,
            };
            rows.Add(row);
        }

        foreach (var (algorithm, keySpec) in MlKemKeySpecs)
        {
            var row = new RemoteKeyEncapsulationAlgorithm
            {
                Provider = RemoteKeyProviderNames.AwsKms,
                Algorithm = algorithm.Name,
                SecretType = SecretKeyTypes.MlKem,
                KeySizeBits = algorithm.EncapsulationKeySizeInBytes * 8,
                Curve = algorithm.Name,
                KeySpec = keySpec,
                KeyEncapsulationAlgorithm = "ML_KEM",
            };
            rows.Add(row);
        }

        return rows;
    }

    /// <summary>
    /// Creates the signing row of an RSA key.
    /// </summary>
    /// <param name="algorithm">The JOSE algorithm, such as <c>RS256</c> or <c>PS256</c>.</param>
    /// <param name="keySizeBits">The size of the RSA key in bits.</param>
    /// <param name="signingAlgorithm">The name of the service's signing algorithm.</param>
    /// <param name="digest">The digest that the service signs.</param>
    /// <returns>The row for the algorithm at the key size.</returns>
    private static RemoteSigningAlgorithm CreateRsaRow(
        string algorithm,
        int keySizeBits,
        string signingAlgorithm,
        HashAlgorithmName digest
    ) =>
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = algorithm,
            SecretType = SecretKeyTypes.Rsa,
            KeySizeBits = keySizeBits,
            KeySpec = $"RSA_{keySizeBits}",
            SigningAlgorithm = signingAlgorithm,
            DigestAlgorithm = digest,
        };
}
