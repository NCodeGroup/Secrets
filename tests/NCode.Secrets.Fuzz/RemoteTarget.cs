// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Fuzz;

/// <summary>
/// Provides the target of the key factory's remote key imports, which read the <c>SubjectPublicKeyInfo</c> that a key
/// management service returns for a key whose private half it holds: an RSA, elliptic-curve, ML-DSA, ML-KEM and
/// SLH-DSA key, each bound to a mapping row of its kind.
/// </summary>
// See ADR-1667 decision 2. Each row is the one the seed corpus's key of its kind matches, so a seed passes the row's
// size and curve checks and reaches the key the import creates.
internal static class RemoteTarget
{
    /// <summary>
    /// Gets the provider each binding names.
    /// </summary>
    private static FuzzRemoteKeyProvider KeyProvider { get; } = new();

    /// <summary>
    /// Gets the binding of a 2048-bit RSA key that signs.
    /// </summary>
    private static RemoteKeyBinding RsaBinding { get; } =
        CreateBinding(
            new RemoteSigningAlgorithm
            {
                Provider = FuzzRemoteKeyProvider.ProviderName,
                Algorithm = "RS256",
                SecretType = SecretKeyTypes.Rsa,
                KeySizeBits = 2048,
                KeySpec = "RSA_2048",
                SigningAlgorithm = "RSASSA_PKCS1_V1_5_SHA_256",
                DigestAlgorithm = HashAlgorithmName.SHA256,
            }
        );

    /// <summary>
    /// Gets the binding of a P-256 elliptic-curve key that signs.
    /// </summary>
    private static RemoteKeyBinding EccBinding { get; } =
        CreateBinding(
            new RemoteSigningAlgorithm
            {
                Provider = FuzzRemoteKeyProvider.ProviderName,
                Algorithm = "ES256",
                SecretType = SecretKeyTypes.Ecc,
                KeySizeBits = 256,
                Curve = "P-256",
                KeySpec = "ECC_NIST_P256",
                SigningAlgorithm = "ECDSA_SHA_256",
                DigestAlgorithm = HashAlgorithmName.SHA256,
                IsDerEncodedSignature = true,
            }
        );

    /// <summary>
    /// Gets the binding of an ML-DSA-65 key that signs the message representative.
    /// </summary>
    private static RemoteKeyBinding MlDsaBinding { get; } =
        CreateBinding(
            new RemoteSigningAlgorithm
            {
                Provider = FuzzRemoteKeyProvider.ProviderName,
                Algorithm = "ML-DSA-65",
                SecretType = SecretKeyTypes.Akp,
                KeySizeBits = 15616,
                Curve = "ML-DSA-65",
                KeySpec = "ML_DSA_65",
                SigningAlgorithm = "ML_DSA_SHAKE_256",
                IsExternalMu = true,
            }
        );

    /// <summary>
    /// Gets the binding of an ML-KEM-768 key that decapsulates.
    /// </summary>
    private static RemoteKeyBinding MlKemBinding { get; } =
        CreateBinding(
            new RemoteKeyEncapsulationAlgorithm
            {
                Provider = FuzzRemoteKeyProvider.ProviderName,
                Algorithm = "ML-KEM-768",
                SecretType = SecretKeyTypes.MlKem,
                KeySizeBits = 9472,
                Curve = "ML-KEM-768",
                KeySpec = "ML_KEM_768",
                KeyEncapsulationAlgorithm = "ML_KEM",
            }
        );

    /// <summary>
    /// Gets the binding of an SLH-DSA-SHA2-128f key that signs the whole signing input.
    /// </summary>
    private static RemoteKeyBinding SlhDsaBinding { get; } =
        CreateBinding(
            new RemoteSigningAlgorithm
            {
                Provider = FuzzRemoteKeyProvider.ProviderName,
                Algorithm = "SLH-DSA-SHA2-128f",
                SecretType = SecretKeyTypes.SlhDsa,
                KeySizeBits = 256,
                Curve = "SLH-DSA-SHA2-128f",
                KeySpec = "SLH_DSA_SHA2_128F",
                SigningAlgorithm = "SLH_DSA_SHA2_128F",
            }
        );

    /// <summary>
    /// Imports the input as the public key of a remote RSA, elliptic-curve, ML-DSA, ML-KEM and SLH-DSA key.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    public static void Run(ReadOnlySpan<byte> input)
    {
        var bytes = input.ToArray();
        var factory = FuzzImport.KeyFactory;
        var metadata = FuzzImport.Metadata;
        FuzzImport.Attempt(() => factory.CreateRsaRemote(metadata, bytes, RsaBinding));
        FuzzImport.Attempt(() => factory.CreateEccRemote(metadata, bytes, EccBinding));
        FuzzImport.Attempt(() => factory.CreateAkpRemote(metadata, bytes, MlDsaBinding));
        FuzzImport.Attempt(() => factory.CreateMlKemRemote(metadata, bytes, MlKemBinding));
        FuzzImport.Attempt(() => factory.CreateSlhDsaRemote(metadata, bytes, SlhDsaBinding));
    }

    /// <summary>
    /// Binds a key to the provider, under the reference <c>fuzz:fuzz-key</c>, and to a mapping row.
    /// </summary>
    /// <param name="row">The mapping row.</param>
    /// <returns>The binding.</returns>
    private static RemoteKeyBinding CreateBinding(RemoteKeyAlgorithm row) =>
        new()
        {
            Services = RemoteKeyServices.Create(
                FuzzRemoteKeyProvider.ProviderName,
                isDescribed: true,
                [new(typeof(IRemotePublicKeyReader), KeyProvider)]
            ),
            Reference = new RemoteKeyReference(
                FuzzRemoteKeyProvider.ProviderName,
                FuzzImport.KeyId
            ),
            Algorithm = row,
        };
}
