// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.AwsKms.Options;
using NCode.Secrets.RemoteKeys;
using Xunit;

namespace NCode.Secrets.AwsKms.Tests;

public class AwsKmsRemoteKeyDescriptorsTests
{
    private static HashAlgorithmName Sha256 { get; } = HashAlgorithmName.SHA256;
    private static HashAlgorithmName Sha384 { get; } = HashAlgorithmName.SHA384;
    private static HashAlgorithmName Sha512 { get; } = HashAlgorithmName.SHA512;

    private static (
        string Algorithm,
        string SecretType,
        int KeySizeBits,
        string? Curve,
        string KeySpec,
        string SigningAlgorithm,
        HashAlgorithmName Digest,
        bool IsDer
    )[] Expected { get; } =
    [
        ("RS256", "rsa", 2048, null, "RSA_2048", "RSASSA_PKCS1_V1_5_SHA_256", Sha256, false),
        ("RS256", "rsa", 3072, null, "RSA_3072", "RSASSA_PKCS1_V1_5_SHA_256", Sha256, false),
        ("RS256", "rsa", 4096, null, "RSA_4096", "RSASSA_PKCS1_V1_5_SHA_256", Sha256, false),
        ("RS384", "rsa", 2048, null, "RSA_2048", "RSASSA_PKCS1_V1_5_SHA_384", Sha384, false),
        ("RS384", "rsa", 3072, null, "RSA_3072", "RSASSA_PKCS1_V1_5_SHA_384", Sha384, false),
        ("RS384", "rsa", 4096, null, "RSA_4096", "RSASSA_PKCS1_V1_5_SHA_384", Sha384, false),
        ("RS512", "rsa", 2048, null, "RSA_2048", "RSASSA_PKCS1_V1_5_SHA_512", Sha512, false),
        ("RS512", "rsa", 3072, null, "RSA_3072", "RSASSA_PKCS1_V1_5_SHA_512", Sha512, false),
        ("RS512", "rsa", 4096, null, "RSA_4096", "RSASSA_PKCS1_V1_5_SHA_512", Sha512, false),
        ("PS256", "rsa", 2048, null, "RSA_2048", "RSASSA_PSS_SHA_256", Sha256, false),
        ("PS256", "rsa", 3072, null, "RSA_3072", "RSASSA_PSS_SHA_256", Sha256, false),
        ("PS256", "rsa", 4096, null, "RSA_4096", "RSASSA_PSS_SHA_256", Sha256, false),
        ("PS384", "rsa", 2048, null, "RSA_2048", "RSASSA_PSS_SHA_384", Sha384, false),
        ("PS384", "rsa", 3072, null, "RSA_3072", "RSASSA_PSS_SHA_384", Sha384, false),
        ("PS384", "rsa", 4096, null, "RSA_4096", "RSASSA_PSS_SHA_384", Sha384, false),
        ("PS512", "rsa", 2048, null, "RSA_2048", "RSASSA_PSS_SHA_512", Sha512, false),
        ("PS512", "rsa", 3072, null, "RSA_3072", "RSASSA_PSS_SHA_512", Sha512, false),
        ("PS512", "rsa", 4096, null, "RSA_4096", "RSASSA_PSS_SHA_512", Sha512, false),
        ("ES256", "ecc", 256, "P-256", "ECC_NIST_P256", "ECDSA_SHA_256", Sha256, true),
        ("ES384", "ecc", 384, "P-384", "ECC_NIST_P384", "ECDSA_SHA_384", Sha384, true),
        ("ES512", "ecc", 521, "P-521", "ECC_NIST_P521", "ECDSA_SHA_512", Sha512, true),
    ];

    private static AwsKmsRemoteKeyDescriptors CreateSource(string? region = "us-west-2") =>
        new(
            Microsoft.Extensions.Options.Options.Create(
                new AwsKmsRemoteKeyProviderOptions { Region = region }
            )
        );

    #region Providers Property Tests

    [Fact]
    public void Providers_DescribesTheAwsKmsProvider()
    {
        var source = CreateSource();

        var descriptor = Assert.Single(source.Providers);

        Assert.Equal(RemoteKeyProviderNames.AwsKms, descriptor.Name);
    }

    [Fact]
    public void Providers_WithRegion_CreatesKeys()
    {
        var source = CreateSource("us-west-2");

        var descriptor = Assert.Single(source.Providers);

        Assert.True(descriptor.CreatesKeys);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Providers_WithoutRegion_CreatesNoKeys(string? region)
    {
        var source = CreateSource(region);

        var descriptor = Assert.Single(source.Providers);

        Assert.False(descriptor.CreatesKeys);
    }

    #endregion

    #region Algorithms Property Tests

    [Fact]
    public void Algorithms_Rows_MatchTheMapping()
    {
        var source = CreateSource();

        var rows = source
            .Algorithms.OfType<RemoteSigningAlgorithm>()
            .Where(x => !x.IsExternalMu)
            .ToList();

        Assert.Equal(Expected.Length, rows.Count);
        foreach (var expected in Expected)
        {
            var row = Assert.Single(rows, x =>
                x.Algorithm == expected.Algorithm && x.KeySizeBits == expected.KeySizeBits
            );
            Assert.Equal(RemoteKeyProviderNames.AwsKms, row.Provider);
            Assert.Equal("sig", row.Use);
            Assert.Equal(expected.SecretType, row.SecretType);
            Assert.Equal(expected.Curve, row.Curve);
            Assert.Equal(expected.KeySpec, row.KeySpec);
            Assert.Equal(expected.SigningAlgorithm, row.SigningAlgorithm);
            Assert.Equal(expected.Digest, row.DigestAlgorithm);
            Assert.Equal(expected.IsDer, row.IsDerEncodedSignature);
        }
    }

    [Fact]
    public void Algorithms_DecryptionRows_MatchTheMapping()
    {
        var source = CreateSource();

        var rows = source.Algorithms.OfType<RemoteDecryptionAlgorithm>().ToList();

        Assert.Equal(6, rows.Count);
        foreach (var keySizeBits in new[] { 2048, 3072, 4096 })
        {
            var oaep = Assert.Single(rows, x =>
                x.Algorithm == "RSA-OAEP" && x.KeySizeBits == keySizeBits
            );
            Assert.Equal("RSAES_OAEP_SHA_1", oaep.EncryptionAlgorithm);

            var oaep256 = Assert.Single(rows, x =>
                x.Algorithm == "RSA-OAEP-256" && x.KeySizeBits == keySizeBits
            );
            Assert.Equal("RSAES_OAEP_SHA_256", oaep256.EncryptionAlgorithm);
        }

        Assert.All(rows, row =>
        {
            Assert.Equal(RemoteKeyProviderNames.AwsKms, row.Provider);
            Assert.Equal("enc", row.Use);
            Assert.Equal(SecretKeyTypes.Rsa, row.SecretType);
            Assert.Null(row.Curve);
            Assert.Equal($"RSA_{row.KeySizeBits}", row.KeySpec);
        });
    }

    [Fact]
    public void Algorithms_KeyAgreementRows_MatchTheMapping()
    {
        var source = CreateSource();

        var rows = source.Algorithms.OfType<RemoteKeyAgreementAlgorithm>().ToList();

        Assert.Equal(12, rows.Count);
        foreach (
            var algorithm in new[]
            {
                "ECDH-ES",
                "ECDH-ES+A128KW",
                "ECDH-ES+A192KW",
                "ECDH-ES+A256KW",
            }
        )
        {
            Assert.Single(rows, x => x.Algorithm == algorithm && x.Curve == "P-256");
            Assert.Single(rows, x => x.Algorithm == algorithm && x.Curve == "P-384");
            Assert.Single(rows, x => x.Algorithm == algorithm && x.Curve == "P-521");
        }

        var p521 = Assert.Single(rows, x => x.Algorithm == "ECDH-ES" && x.Curve == "P-521");
        Assert.Equal("ECC_NIST_P521", p521.KeySpec);
        Assert.Equal(521, p521.KeySizeBits);

        Assert.All(rows, row =>
        {
            Assert.Equal(RemoteKeyProviderNames.AwsKms, row.Provider);
            Assert.Equal("enc", row.Use);
            Assert.Equal(SecretKeyTypes.Ecc, row.SecretType);
            Assert.Equal("ECDH", row.KeyAgreementAlgorithm);
        });
    }

    [Fact]
    public void Algorithms_Rows_CountsEveryKind()
    {
        var source = CreateSource();

        var rows = source.Algorithms.ToList();

        Assert.Equal(Expected.Length + 6 + 12 + 3 + 3, rows.Count);
    }

    [Fact]
    public void Algorithms_Rows_HaveUniqueSelectors()
    {
        var source = CreateSource();

        var selectors = source
            .Algorithms.Select(x => (x.Provider, x.Algorithm, x.SecretType, x.KeySizeBits, x.Curve))
            .ToList();

        Assert.Equal(selectors.Count, selectors.Distinct().Count());
    }

    [Fact]
    public void Algorithms_EveryRsaAndEccSigningRow_SignsADigest()
    {
        var source = CreateSource();

        Assert.All(
            source.Algorithms.OfType<RemoteSigningAlgorithm>().Where(x => !x.IsExternalMu),
            row => Assert.NotNull(row.DigestAlgorithm)
        );
    }

    [Theory]
    [InlineData("ML-DSA-44", 10496, "ML_DSA_44")]
    [InlineData("ML-DSA-65", 15616, "ML_DSA_65")]
    [InlineData("ML-DSA-87", 20736, "ML_DSA_87")]
    public void Algorithms_MlDsaRows_SignTheMessageRepresentative(
        string algorithm,
        int keySizeBits,
        string keySpec
    )
    {
        var source = CreateSource();

        var row = Assert.Single(source.Algorithms.OfType<RemoteSigningAlgorithm>(), x =>
            x.IsExternalMu && x.Algorithm == algorithm
        );

        Assert.Equal(RemoteKeyProviderNames.AwsKms, row.Provider);
        Assert.Equal("sig", row.Use);
        Assert.Equal(SecretKeyTypes.Akp, row.SecretType);
        Assert.Equal(keySizeBits, row.KeySizeBits);
        Assert.Equal(algorithm, row.Curve);
        Assert.Equal(keySpec, row.KeySpec);
        Assert.Equal("ML_DSA_SHAKE_256", row.SigningAlgorithm);
        Assert.Null(row.DigestAlgorithm);
        Assert.False(row.IsDerEncodedSignature);
        Assert.True(row.IsExternalMu);
    }

    [Theory]
    [InlineData("ML-KEM-512", 6400, "ML_KEM_512")]
    [InlineData("ML-KEM-768", 9472, "ML_KEM_768")]
    [InlineData("ML-KEM-1024", 12544, "ML_KEM_1024")]
    public void Algorithms_MlKemRows_DecapsulateWithMlKem(
        string algorithm,
        int keySizeBits,
        string keySpec
    )
    {
        var source = CreateSource();

        var row = Assert.Single(source.Algorithms.OfType<RemoteKeyEncapsulationAlgorithm>(), x =>
            x.Algorithm == algorithm
        );

        Assert.Equal(RemoteKeyProviderNames.AwsKms, row.Provider);
        Assert.Equal("enc", row.Use);
        Assert.Equal(SecretKeyTypes.MlKem, row.SecretType);
        Assert.Equal(keySizeBits, row.KeySizeBits);
        Assert.Equal(algorithm, row.Curve);
        Assert.Equal(keySpec, row.KeySpec);
        Assert.Equal("ML_KEM", row.KeyEncapsulationAlgorithm);
    }

    [Fact]
    public void Algorithms_ProvisionedDefaults_ArePresent()
    {
        var source = CreateSource();

        var rows = source.Algorithms.ToList();

        Assert.Contains(rows, x => x.Algorithm == "RS256" && x.KeySizeBits == 3072);
        Assert.Contains(rows, x => x.Algorithm == "PS256" && x.KeySizeBits == 3072);
        Assert.Contains(rows, x => x.Algorithm == "ES256" && x.Curve == "P-256");
    }

    #endregion
}
