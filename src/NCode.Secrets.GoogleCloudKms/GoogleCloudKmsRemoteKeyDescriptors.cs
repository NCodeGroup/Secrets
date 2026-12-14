// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using NCode.Secrets.GoogleCloudKms.Options;
using NCode.Secrets.KeyTypes;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.GoogleCloudKms;

/// <summary>
/// Describes the Google Cloud Key Management Service remote key provider and its rows of the mapping from a JOSE
/// algorithm, or for a post-quantum key its parameter set, to the Google Cloud Key Management Service crypto key
/// version algorithm that creates a key and signs, decrypts or decapsulates for it. The provider creates keys when a
/// key ring is set.
/// </summary>
/// <remarks>
/// <para>
/// A Cloud KMS algorithm fixes the key size, the padding and the digest, so the key specification and the signing
/// algorithm of a row are the same name. RSA keys of 2048, 3072 and 4096 bits sign with <c>RS256</c> (PKCS #1 v1.5) and
/// with <c>PS256</c> (PSS) over SHA-256, and keys of 4096 bits also sign with <c>RS512</c> and <c>PS512</c> over
/// SHA-512. ECC keys on <c>P-256</c> and <c>P-384</c> sign with <c>ES256</c> and <c>ES384</c>, and the service returns
/// an ECDSA signature as a DER <c>SEQUENCE</c>.
/// </para>
/// <para>
/// Every RSA and ECC row has the service sign the digest of the signing input. ML-DSA keys of <c>ML-DSA-44</c>,
/// <c>ML-DSA-65</c> and <c>ML-DSA-87</c> sign μ with <c>PQ_SIGN_ML_DSA_44_EXTERNAL_MU</c>,
/// <c>PQ_SIGN_ML_DSA_65_EXTERNAL_MU</c> and <c>PQ_SIGN_ML_DSA_87_EXTERNAL_MU</c>, and SLH-DSA keys of
/// <c>SLH-DSA-SHA2-128s</c> sign the whole signing input with <c>PQ_SIGN_SLH_DSA_SHA2_128S</c>.
/// </para>
/// <para>
/// RSA keys also have Cloud KMS decrypt a content key with OAEP over the digest of the row: <c>RSA-OAEP</c> over SHA-1
/// and <c>RSA-OAEP-256</c> over SHA-256 for keys of 2048, 3072 and 4096 bits, and <c>RSA-OAEP-512</c> over SHA-512 for
/// keys of 4096 bits. Cloud KMS agrees no keys, so no row holds an <c>ECDH-ES</c> key.
/// </para>
/// <para>
/// ML-KEM keys of <c>ML-KEM-768</c> and <c>ML-KEM-1024</c> decapsulate a shared secret with <c>ML_KEM_768</c> and
/// <c>ML_KEM_1024</c>, whose name is both the key specification and the key encapsulation algorithm of the row.
/// </para>
/// </remarks>
// See ADR-1576, ADR-1604 and ADR-1655.
internal sealed class GoogleCloudKmsRemoteKeyDescriptors(
    IOptions<GoogleCloudKmsRemoteKeyProviderOptions> options
) : IRemoteKeyDescriptorSource
{
    /// <summary>
    /// Gets the sizes in bits of the RSA keys that the provider creates.
    /// </summary>
    private static int[] RsaKeySizesBits { get; } = [2048, 3072, 4096];

    /// <summary>
    /// Gets the ML-DSA parameter sets of the signing rows, each with the Cloud KMS algorithm that signs its message
    /// representative μ.
    /// </summary>
    private static (MLDsaAlgorithm Algorithm, string KeySpec)[] MlDsaKeySpecs { get; } =
    [
        (MLDsaAlgorithm.MLDsa44, "PQ_SIGN_ML_DSA_44_EXTERNAL_MU"),
        (MLDsaAlgorithm.MLDsa65, "PQ_SIGN_ML_DSA_65_EXTERNAL_MU"),
        (MLDsaAlgorithm.MLDsa87, "PQ_SIGN_ML_DSA_87_EXTERNAL_MU"),
    ];

    /// <summary>
    /// Gets the ML-KEM parameter sets of the key encapsulation rows, each with the Cloud KMS algorithm that
    /// decapsulates with it.
    /// </summary>
    private static (MLKemAlgorithm Algorithm, string KeySpec)[] MlKemKeySpecs { get; } =
    [(MLKemAlgorithm.MLKem768, "ML_KEM_768"), (MLKemAlgorithm.MLKem1024, "ML_KEM_1024")];

    /// <summary>
    /// Gets the rows of every algorithm that the provider describes, created once because they never change.
    /// </summary>
    private static IReadOnlyList<RemoteKeyAlgorithm> Rows { get; } = CreateRows();

    /// <summary>
    /// Gets the provider options, whose key ring decides whether the provider creates keys.
    /// </summary>
    private IOptions<GoogleCloudKmsRemoteKeyProviderOptions> Options { get; } = options;

    /// <inheritdoc />
    public IEnumerable<RemoteKeyProviderDescriptor> Providers =>
        [
            new()
            {
                Name = RemoteKeyProviderNames.GoogleCloudKms,
                CreatesKeys = !string.IsNullOrEmpty(Options.Value.KeyRing),
            },
        ];

    /// <inheritdoc />
    public IEnumerable<RemoteKeyAlgorithm> Algorithms => Rows;

    /// <summary>
    /// Creates the rows of every algorithm that the provider describes: the signing rows of the RSA and ECC keys, then
    /// the decryption rows of the RSA keys, then the ML-DSA rows, the SLH-DSA row and the ML-KEM rows.
    /// </summary>
    /// <returns>The rows, in that order.</returns>
    private static List<RemoteKeyAlgorithm> CreateRows()
    {
        // The RS256, PS256, RSA-OAEP and RSA-OAEP-256 rows of each size, and the RS512, PS512, ES256, ES384 and
        // RSA-OAEP-512 rows, the ML-DSA rows, the SLH-DSA row and the ML-KEM rows.
        var capacity =
            4 * RsaKeySizesBits.Length + 5 + MlDsaKeySpecs.Length + 1 + MlKemKeySpecs.Length;
        var rows = new List<RemoteKeyAlgorithm>(capacity);

        foreach (var keySizeBits in RsaKeySizesBits)
        {
            var row = CreateRsaRow(
                "RS256",
                keySizeBits,
                $"RSA_SIGN_PKCS1_{keySizeBits}_SHA256",
                HashAlgorithmName.SHA256
            );
            rows.Add(row);
        }

        var rs512Row = CreateRsaRow(
            "RS512",
            4096,
            "RSA_SIGN_PKCS1_4096_SHA512",
            HashAlgorithmName.SHA512
        );
        rows.Add(rs512Row);

        var ps512Row = CreateRsaRow(
            "PS512",
            4096,
            "RSA_SIGN_PSS_4096_SHA512",
            HashAlgorithmName.SHA512
        );
        rows.Add(ps512Row);

        foreach (var keySizeBits in RsaKeySizesBits)
        {
            var row = CreateRsaRow(
                "PS256",
                keySizeBits,
                $"RSA_SIGN_PSS_{keySizeBits}_SHA256",
                HashAlgorithmName.SHA256
            );
            rows.Add(row);
        }

        var es256Row = CreateEccRow(
            "ES256",
            EccCurveSpecification.P256,
            "EC_SIGN_P256_SHA256",
            HashAlgorithmName.SHA256
        );
        rows.Add(es256Row);

        var es384Row = CreateEccRow(
            "ES384",
            EccCurveSpecification.P384,
            "EC_SIGN_P384_SHA384",
            HashAlgorithmName.SHA384
        );
        rows.Add(es384Row);

        foreach (var keySizeBits in RsaKeySizesBits)
        {
            var row = CreateDecryptionRow(
                "RSA-OAEP",
                keySizeBits,
                $"RSA_DECRYPT_OAEP_{keySizeBits}_SHA1"
            );
            rows.Add(row);
        }

        foreach (var keySizeBits in RsaKeySizesBits)
        {
            var row = CreateDecryptionRow(
                "RSA-OAEP-256",
                keySizeBits,
                $"RSA_DECRYPT_OAEP_{keySizeBits}_SHA256"
            );
            rows.Add(row);
        }

        var rsaOaep512Row = CreateDecryptionRow(
            "RSA-OAEP-512",
            4096,
            "RSA_DECRYPT_OAEP_4096_SHA512"
        );
        rows.Add(rsaOaep512Row);

        // An ML-DSA row has the service sign the message representative μ, so the signing input stays on the host.
        foreach (var (algorithm, keySpec) in MlDsaKeySpecs)
        {
            var row = new RemoteSigningAlgorithm
            {
                Provider = RemoteKeyProviderNames.GoogleCloudKms,
                Algorithm = algorithm.Name,
                SecretType = SecretKeyTypes.Akp,
                KeySizeBits = algorithm.PublicKeySizeInBytes * 8,
                Curve = algorithm.Name,
                KeySpec = keySpec,
                SigningAlgorithm = keySpec,
                IsExternalMu = true,
            };
            rows.Add(row);
        }

        // The SLH-DSA row names no digest, so the service signs the whole signing input as pure SLH-DSA. Its parameter
        // set's public key is 32 bytes.
        var slhDsaRow = new RemoteSigningAlgorithm
        {
            Provider = RemoteKeyProviderNames.GoogleCloudKms,
            Algorithm = "SLH-DSA-SHA2-128s",
            SecretType = SecretKeyTypes.SlhDsa,
            KeySizeBits = 256,
            Curve = "SLH-DSA-SHA2-128s",
            KeySpec = "PQ_SIGN_SLH_DSA_SHA2_128S",
            SigningAlgorithm = "PQ_SIGN_SLH_DSA_SHA2_128S",
        };
        rows.Add(slhDsaRow);

        // An ML-KEM row has the service decapsulate the ciphertext that its public half encapsulated on the host
        // (ADR-1655 decision 1).
        foreach (var (algorithm, keySpec) in MlKemKeySpecs)
        {
            var row = new RemoteKeyEncapsulationAlgorithm
            {
                Provider = RemoteKeyProviderNames.GoogleCloudKms,
                Algorithm = algorithm.Name,
                SecretType = SecretKeyTypes.MlKem,
                KeySizeBits = algorithm.EncapsulationKeySizeInBytes * 8,
                Curve = algorithm.Name,
                KeySpec = keySpec,
                KeyEncapsulationAlgorithm = keySpec,
            };
            rows.Add(row);
        }

        return rows;
    }

    /// <summary>
    /// Creates the row of an RSA decryption algorithm, whose Cloud KMS algorithm is both its key specification and its
    /// encryption algorithm.
    /// </summary>
    /// <param name="algorithm">The JOSE content key decryption algorithm, such as <c>RSA-OAEP-256</c>.</param>
    /// <param name="keySizeBits">The size in bits of the RSA key.</param>
    /// <param name="keySpec">The name of the Cloud KMS crypto key version algorithm.</param>
    /// <returns>The decryption row.</returns>
    private static RemoteDecryptionAlgorithm CreateDecryptionRow(
        string algorithm,
        int keySizeBits,
        string keySpec
    ) =>
        new()
        {
            Provider = RemoteKeyProviderNames.GoogleCloudKms,
            Algorithm = algorithm,
            SecretType = SecretKeyTypes.Rsa,
            KeySizeBits = keySizeBits,
            KeySpec = keySpec,
            EncryptionAlgorithm = keySpec,
        };

    /// <summary>
    /// Creates the row of an RSA signing algorithm, whose Cloud KMS algorithm is both its key specification and its
    /// signing algorithm.
    /// </summary>
    /// <param name="algorithm">The JOSE signing algorithm, such as <c>PS256</c>.</param>
    /// <param name="keySizeBits">The size in bits of the RSA key.</param>
    /// <param name="keySpec">The name of the Cloud KMS crypto key version algorithm.</param>
    /// <param name="digest">The digest that the service signs.</param>
    /// <returns>The signing row.</returns>
    private static RemoteSigningAlgorithm CreateRsaRow(
        string algorithm,
        int keySizeBits,
        string keySpec,
        HashAlgorithmName digest
    ) =>
        new()
        {
            Provider = RemoteKeyProviderNames.GoogleCloudKms,
            Algorithm = algorithm,
            SecretType = SecretKeyTypes.Rsa,
            KeySizeBits = keySizeBits,
            KeySpec = keySpec,
            SigningAlgorithm = keySpec,
            DigestAlgorithm = digest,
        };

    /// <summary>
    /// Creates the row of an ECDSA signing algorithm, whose Cloud KMS algorithm is both its key specification and its
    /// signing algorithm, and whose signature the service returns DER encoded.
    /// </summary>
    /// <param name="algorithm">The JOSE signing algorithm, such as <c>ES256</c>.</param>
    /// <param name="curve">The curve of the key.</param>
    /// <param name="keySpec">The name of the Cloud KMS crypto key version algorithm.</param>
    /// <param name="digest">The digest that the service signs.</param>
    /// <returns>The signing row.</returns>
    private static RemoteSigningAlgorithm CreateEccRow(
        string algorithm,
        EccCurveSpecification curve,
        string keySpec,
        HashAlgorithmName digest
    ) =>
        new()
        {
            Provider = RemoteKeyProviderNames.GoogleCloudKms,
            Algorithm = algorithm,
            SecretType = SecretKeyTypes.Ecc,
            KeySizeBits = curve.CurveSizeBits,
            Curve = curve.CurveName,
            KeySpec = keySpec,
            SigningAlgorithm = keySpec,
            DigestAlgorithm = digest,
            IsDerEncodedSignature = true,
        };
}
