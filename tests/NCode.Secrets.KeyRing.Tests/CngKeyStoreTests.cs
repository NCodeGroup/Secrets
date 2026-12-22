// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Runtime.Versioning;
using System.Security.Cryptography;
using NCode.Secrets.Keys;
using Xunit;

namespace NCode.Secrets.KeyRing.Tests;

// The Microsoft Software Key Storage Provider stands in for a TPM or a hardware security module, which a hosted
// runner isn't promised. Every key a test creates is deleted when the test ends (ADR-1710 decision 11).
[SupportedOSPlatform("windows")]
public sealed class CngKeyStoreTests : IDisposable
{
    private const string KspName = "Microsoft Software Key Storage Provider";

    private const string StoreName = "software";

    // NTE_BAD_KEYSET, the error that CNG returns for a key name its store doesn't hold; its message is localized.
    private const int NteBadKeyset = unchecked((int)0x80090016);

    private static CngProvider Ksp => CngProvider.MicrosoftSoftwareKeyStorageProvider;

    private static byte[] SigningInput { get; } = "the signing input"u8.ToArray();

    private static HashAlgorithmName HashOf(string algorithm) => new($"SHA{algorithm[2..]}");

    private string Prefix { get; } = $"ncode-secrets-test-{Guid.NewGuid():N}";

    private List<string> KeyNames { get; } = [];

    public void Dispose()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        foreach (var keyName in KeyNames)
        {
            using var key = CngKey.Open(keyName, Ksp);
            key.Delete();
        }
    }

    private string CreateKey(CngAlgorithm algorithm, CngKeyUsages usage, int? rsaSizeBits = null)
    {
        var keyName = $"{Prefix}-{KeyNames.Count}";
        var parameters = new CngKeyCreationParameters { Provider = Ksp, KeyUsage = usage };
        if (rsaSizeBits is { } length)
        {
            parameters.Parameters.Add(
                new CngProperty("Length", BitConverter.GetBytes(length), CngPropertyOptions.None)
            );
        }

        using var key = CngKey.Create(algorithm, keyName, parameters);
        KeyNames.Add(keyName);
        return keyName;
    }

    #region SignAsync Tests

    [Theory]
    [InlineData("RS256", 2048)]
    [InlineData("RS512", 3072)]
    [InlineData("PS384", 2048)]
    public async Task SignAsync_RsaKey_WritesASignatureThatTheKeyVerifies(
        string algorithm,
        int sizeBits
    )
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), KeyStoreSkipReasons.WindowsCng);
        var keyName = CreateKey(CngAlgorithm.Rsa, CngKeyUsages.Signing, sizeBits);
        var padding = algorithm.StartsWith("PS", StringComparison.Ordinal)
            ? RSASignaturePadding.Pss
            : RSASignaturePadding.Pkcs1;
        var signature = new byte[sizeBits / 8];

        await using var provider = StoreHarness.Build(StoreName, ("Provider", KspName));
        var remoteKey = await StoreHarness.ReadAsync(
            provider,
            algorithm,
            SecretKeyTypes.Rsa,
            sizeBits,
            curve: null,
            $"{StoreName}/{keyName}",
            CancellationToken.None
        );
        var written = await remoteKey.SignAsync(
            algorithm,
            SigningInput,
            signature,
            CancellationToken.None
        );

        var rsaKey = Assert.IsAssignableFrom<RsaSecretKey>(remoteKey);
        Assert.Equal(sizeBits / 8, written);
        Assert.True(rsaKey.VerifyData(SigningInput, signature, HashOf(algorithm), padding));
    }

    [Theory]
    [InlineData("ES256", 256, "P-256", "ECDSA_P256")]
    [InlineData("ES384", 384, "P-384", "ECDSA_P384")]
    [InlineData("ES512", 521, "P-521", "ECDSA_P521")]
    public async Task SignAsync_EccKey_WritesASignatureThatTheKeyVerifies(
        string algorithm,
        int sizeBits,
        string curve,
        string cngAlgorithm
    )
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), KeyStoreSkipReasons.WindowsCng);
        var keyName = CreateKey(new CngAlgorithm(cngAlgorithm), CngKeyUsages.Signing);
        var expectedLength = (sizeBits + 7) / 8 * 2;
        var signature = new byte[expectedLength];

        await using var provider = StoreHarness.Build(StoreName, ("Provider", KspName));
        var remoteKey = await StoreHarness.ReadAsync(
            provider,
            algorithm,
            SecretKeyTypes.Ecc,
            sizeBits,
            curve,
            $"{StoreName}/{keyName}",
            CancellationToken.None
        );
        var written = await remoteKey.SignAsync(
            algorithm,
            SigningInput,
            signature,
            CancellationToken.None
        );

        var eccKey = Assert.IsAssignableFrom<EccSecretKey>(remoteKey);
        Assert.Equal(expectedLength, written);
        Assert.True(eccKey.VerifyData(SigningInput, signature, HashOf(algorithm)));
    }

    #endregion

    #region DecryptAsync Tests

    [Theory]
    [InlineData("RSA-OAEP")]
    [InlineData("RSA-OAEP-256")]
    public async Task DecryptAsync_RsaKey_WritesThePlaintextThatTheKeyEncrypted(string algorithm)
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), KeyStoreSkipReasons.WindowsCng);
        const int sizeBits = 2048;
        var keyName = CreateKey(CngAlgorithm.Rsa, CngKeyUsages.Decryption, sizeBits);
        var padding = string.Equals(algorithm, "RSA-OAEP-256", StringComparison.Ordinal)
            ? RSAEncryptionPadding.OaepSHA256
            : RSAEncryptionPadding.OaepSHA1;
        var plaintext = "a content key"u8.ToArray();
        var buffer = new byte[190];

        await using var provider = StoreHarness.Build(StoreName, ("Provider", KspName));
        var remoteKey = await StoreHarness.ReadAsync(
            provider,
            algorithm,
            SecretKeyTypes.Rsa,
            sizeBits,
            curve: null,
            $"{StoreName}/{keyName}",
            CancellationToken.None
        );
        var rsaKey = Assert.IsAssignableFrom<RsaSecretKey>(remoteKey);
        using var publicHalf = rsaKey.ExportRSA();
        var ciphertext = publicHalf.Encrypt(plaintext, padding);
        var written = await remoteKey.DecryptAsync(
            algorithm,
            ciphertext,
            buffer,
            CancellationToken.None
        );

        Assert.Equal(plaintext, buffer.AsSpan(0, written).ToArray());
    }

    #endregion

    #region DeriveSharedSecretAsync Tests

    [Fact]
    public async Task DeriveSharedSecretAsync_EccKey_WritesTheRawSecretThatThePeerDerives()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), KeyStoreSkipReasons.WindowsCng);
        var keyName = CreateKey(CngAlgorithm.ECDiffieHellmanP256, CngKeyUsages.KeyAgreement);
        using var peer = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var peerSubjectPublicKeyInfo = peer.ExportSubjectPublicKeyInfo();
        var buffer = new byte[64];

        await using var provider = StoreHarness.Build(StoreName, ("Provider", KspName));
        var remoteKey = await StoreHarness.ReadAsync(
            provider,
            "ECDH-ES",
            SecretKeyTypes.Ecc,
            256,
            "P-256",
            $"{StoreName}/{keyName}",
            CancellationToken.None
        );
        var eccKey = Assert.IsAssignableFrom<EccSecretKey>(remoteKey);
        using var publicHalf = eccKey.ExportECDiffieHellman();
        using var publicKey = publicHalf.PublicKey;
        var expected = peer.DeriveRawSecretAgreement(publicKey);
        var written = await remoteKey.DeriveSharedSecretAsync(
            "ECDH-ES",
            peerSubjectPublicKeyInfo,
            buffer,
            CancellationToken.None
        );

        Assert.Equal(32, written);
        Assert.Equal(expected, buffer.AsSpan(0, written).ToArray());
    }

    #endregion

    #region ReadKeyAsync Tests

    [Fact]
    public async Task ReadKeyAsync_AbsentKey_Throws()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), KeyStoreSkipReasons.WindowsCng);
        var keyId = $"{StoreName}/{Prefix}-absent";

        await using var provider = StoreHarness.Build(StoreName, ("Provider", KspName));

        var exception = await Assert.ThrowsAsync<CryptographicException>(async () =>
            await StoreHarness.ReadAsync(
                provider,
                "RS256",
                SecretKeyTypes.Rsa,
                2048,
                curve: null,
                keyId,
                CancellationToken.None
            )
        );

        Assert.Equal(NteBadKeyset, exception.HResult);
    }

    [Fact]
    public async Task ReadKeyAsync_EcdsaKeyReadAsAnAgreementKey_Throws()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), KeyStoreSkipReasons.WindowsCng);
        var keyName = CreateKey(CngAlgorithm.ECDsaP256, CngKeyUsages.Signing);

        await using var provider = StoreHarness.Build(StoreName, ("Provider", KspName));

        var exception = await Assert.ThrowsAsync<CryptographicException>(async () =>
            await StoreHarness.ReadAsync(
                provider,
                "ECDH-ES",
                SecretKeyTypes.Ecc,
                256,
                "P-256",
                $"{StoreName}/{keyName}",
                CancellationToken.None
            )
        );

        Assert.Contains("not a ECDH key", exception.Message);
    }

    #endregion
}
