// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Collections;

// See ADR-1595 decision 2.
public class SecretKeyCriteriaExtensionsTests : BaseTests
{
    private static byte[] KeyBytes { get; } =
    [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

    private DefaultSecretKeyFactory CreateFactory() =>
        new(SecretKeyMaterialProtector, new DefaultEccCurveCatalog([]));

    private SymmetricSecretKey CreateSymmetric(KeyMetadata metadata) =>
        CreateFactory().CreateSymmetric(metadata, KeyBytes);

    [Fact]
    public void Matches_DefaultCriteria_MatchesAnyKey()
    {
        var key = CreateSymmetric(new KeyMetadata());

        Assert.True(key.Matches(default));
    }

    [Fact]
    public void Matches_KeyId_ComparesOrdinally()
    {
        var key = CreateSymmetric(new KeyMetadata { KeyId = "Key-1" });

        Assert.True(key.Matches(new SecretKeyCriteria { KeyId = "Key-1" }));
        Assert.False(key.Matches(new SecretKeyCriteria { KeyId = "key-1" }));
    }

    [Fact]
    public void Matches_KeyIdOnAKeyWithoutOne_DoesNotMatch()
    {
        var key = CreateSymmetric(new KeyMetadata());

        Assert.False(key.Matches(new SecretKeyCriteria { KeyId = "key-1" }));
    }

    [Fact]
    public void Matches_KeyType_ComparesTheKeysType()
    {
        var key = CreateSymmetric(new KeyMetadata());

        Assert.True(key.Matches(new SecretKeyCriteria { KeyType = SecretKeyTypes.Symmetric }));
        Assert.False(key.Matches(new SecretKeyCriteria { KeyType = SecretKeyTypes.Rsa }));
    }

    [Fact]
    public void Matches_UseOnAKeyWithoutOne_Matches()
    {
        var key = CreateSymmetric(new KeyMetadata());

        Assert.True(key.Matches(new SecretKeyCriteria { Use = SecretKeyUses.Signature }));
    }

    [Fact]
    public void Matches_UseOnAKeyWithAnother_DoesNotMatch()
    {
        var key = CreateSymmetric(new KeyMetadata { Use = SecretKeyUses.Encryption });

        Assert.False(key.Matches(new SecretKeyCriteria { Use = SecretKeyUses.Signature }));
    }

    [Fact]
    public void Matches_AlgorithmOnAKeyWithoutOne_Matches()
    {
        var key = CreateSymmetric(new KeyMetadata());

        Assert.True(key.Matches(new SecretKeyCriteria { Algorithm = "HS256" }));
    }

    [Fact]
    public void Matches_AlgorithmOnAKeyWithAnother_DoesNotMatch()
    {
        var key = CreateSymmetric(new KeyMetadata { Algorithm = "HS512" });

        Assert.False(key.Matches(new SecretKeyCriteria { Algorithm = "HS256" }));
    }

    [Fact]
    public void Matches_RequirePrivateKey_MatchesASymmetricKey()
    {
        var key = CreateSymmetric(new KeyMetadata());

        Assert.True(key.Matches(new SecretKeyCriteria { RequirePrivateKey = true }));
    }

    [Fact]
    public void Matches_RequirePrivateKey_DoesNotMatchAPublicKey()
    {
        using var rsa = RSA.Create(2048);
        var key = CreateFactory().CreateRsaPublicKey(new KeyMetadata(), rsa);

        Assert.False(key.Matches(new SecretKeyCriteria { RequirePrivateKey = true }));
    }

    [Fact]
    public void Matches_RequirePrivateKey_MatchesAKeyThatHoldsItsPrivateKey()
    {
        using var rsa = RSA.Create(2048);
        var key = CreateFactory().CreateRsa(new KeyMetadata(), rsa);

        Assert.True(key.Matches(new SecretKeyCriteria { RequirePrivateKey = true }));
    }

    [Fact]
    public void Matches_NullKey_Throws()
    {
        SecretKey key = null!;

        Assert.Throws<ArgumentNullException>(() => key.Matches(default));
    }
}
