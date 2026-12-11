// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.Collections;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;
using NCode.Secrets.RemoteKeys;
using NCode.Secrets.Tests.Keys;

namespace NCode.Secrets.Tests.Collections;

// See ADR-1595 decision 2.
public class SecretKeyCriteriaExtensionsTests : BaseTests
{
    private static byte[] KeyBytes { get; } =
    [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

    private static RemoteSigningAlgorithm RsaRow { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "PS256",
            SecretType = "rsa",
            KeySizeBits = 2048,
            KeySpec = "RSA_2048",
            SigningAlgorithm = "RSASSA_PSS_SHA_256",
            DigestAlgorithm = HashAlgorithmName.SHA256,
        };

    #region Matches Tests

    [Fact]
    public void Matches_WhenCriteriaAreDefault_MatchesAnyKey()
    {
        var key = CreateSymmetric(new KeyMetadata());

        var matches = key.Matches(default);

        Assert.True(matches);
    }

    [Fact]
    public void Matches_WhenKeyIdIsTheSame_Matches()
    {
        var key = CreateSymmetric(new KeyMetadata { KeyId = "Key-1" });

        var matches = key.Matches(new SecretKeyCriteria { KeyId = "Key-1" });

        Assert.True(matches);
    }

    [Fact]
    public void Matches_WhenKeyIdDiffersOnlyInCase_DoesNotMatch()
    {
        var key = CreateSymmetric(new KeyMetadata { KeyId = "Key-1" });

        var matches = key.Matches(new SecretKeyCriteria { KeyId = "key-1" });

        Assert.False(matches);
    }

    [Fact]
    public void Matches_WhenKeyHasNoKeyId_DoesNotMatchAKeyId()
    {
        var key = CreateSymmetric(new KeyMetadata());

        var matches = key.Matches(new SecretKeyCriteria { KeyId = "key-1" });

        Assert.False(matches);
    }

    [Fact]
    public void Matches_WhenKeyTypeIsTheSame_Matches()
    {
        var key = CreateSymmetric(new KeyMetadata());

        var matches = key.Matches(new SecretKeyCriteria { KeyType = SecretKeyTypes.Symmetric });

        Assert.True(matches);
    }

    [Fact]
    public void Matches_WhenKeyTypeDiffers_DoesNotMatch()
    {
        var key = CreateSymmetric(new KeyMetadata());

        var matches = key.Matches(new SecretKeyCriteria { KeyType = SecretKeyTypes.Rsa });

        Assert.False(matches);
    }

    [Fact]
    public void Matches_WhenKeyHasNoUse_MatchesAnyUse()
    {
        var key = CreateSymmetric(new KeyMetadata());

        var matches = key.Matches(new SecretKeyCriteria { Use = SecretKeyUses.Signature });

        Assert.True(matches);
    }

    [Fact]
    public void Matches_WhenKeyHasAnotherUse_DoesNotMatch()
    {
        var key = CreateSymmetric(new KeyMetadata { Use = SecretKeyUses.Encryption });

        var matches = key.Matches(new SecretKeyCriteria { Use = SecretKeyUses.Signature });

        Assert.False(matches);
    }

    [Fact]
    public void Matches_WhenKeyHasNoAlgorithm_MatchesAnyAlgorithm()
    {
        var key = CreateSymmetric(new KeyMetadata());

        var matches = key.Matches(new SecretKeyCriteria { Algorithm = "HS256" });

        Assert.True(matches);
    }

    [Fact]
    public void Matches_WhenKeyHasAnotherAlgorithm_DoesNotMatch()
    {
        var key = CreateSymmetric(new KeyMetadata { Algorithm = "HS512" });

        var matches = key.Matches(new SecretKeyCriteria { Algorithm = "HS256" });

        Assert.False(matches);
    }

    [Fact]
    public void Matches_WhenPrivateKeyIsRequiredOfASymmetricKey_Matches()
    {
        var key = CreateSymmetric(new KeyMetadata());

        var matches = key.Matches(new SecretKeyCriteria { RequirePrivateKey = true });

        Assert.True(matches);
    }

    [Fact]
    public void Matches_WhenPrivateKeyIsRequiredOfAPublicKey_DoesNotMatch()
    {
        using var rsa = RSA.Create(2048);
        var factory = CreateFactory();
        var key = factory.CreateRsaPublicKey(new KeyMetadata(), rsa);

        var matches = key.Matches(new SecretKeyCriteria { RequirePrivateKey = true });

        Assert.False(matches);
    }

    [Fact]
    public void Matches_WhenPrivateKeyIsRequiredOfAKeyThatHoldsIt_Matches()
    {
        using var rsa = RSA.Create(2048);
        var factory = CreateFactory();
        var key = factory.CreateRsa(new KeyMetadata(), rsa);

        var matches = key.Matches(new SecretKeyCriteria { RequirePrivateKey = true });

        Assert.True(matches);
    }

    [Fact]
    public void Matches_WhenPrivateKeyIsRequiredOfARemoteKey_Matches()
    {
        using var rsa = RSA.Create(2048);
        var subjectPublicKeyInfo = rsa.ExportSubjectPublicKeyInfo();
        var binding = new RemoteKeyBinding
        {
            Provider = CreateStrictMock<IRemoteKeyProvider>().Object,
            Reference = new RemoteKeyReference(RemoteKeyProviderNames.AwsKms, "key-1"),
            Algorithm = RsaRow,
        };
        var key = new RemoteRsaSecretKey(new KeyMetadata(), 2048, subjectPublicKeyInfo, binding);

        var matches = key.Matches(new SecretKeyCriteria { RequirePrivateKey = true });

        Assert.True(matches);
    }

    [Fact]
    public void Matches_WhenPrivateKeyIsRequiredOfAnotherKind_DoesNotMatch()
    {
        var key = new TestSecretKey(new KeyMetadata());

        var matches = key.Matches(new SecretKeyCriteria { RequirePrivateKey = true });

        Assert.False(matches);
    }

    [Fact]
    public void Matches_WhenKeyIsNull_Throws()
    {
        SecretKey key = null!;

        var exception = Assert.Throws<ArgumentNullException>(() => key.Matches(default));

        Assert.Equal("secretKey", exception.ParamName);
    }

    #endregion

    #region Scaffolding

    private DefaultSecretKeyFactory CreateFactory() =>
        new(SecretKeyMaterialProtector, new DefaultEccCurveCatalog([]));

    private SymmetricSecretKey CreateSymmetric(KeyMetadata metadata)
    {
        var factory = CreateFactory();
        return factory.CreateSymmetric(metadata, KeyBytes);
    }

    #endregion
}
