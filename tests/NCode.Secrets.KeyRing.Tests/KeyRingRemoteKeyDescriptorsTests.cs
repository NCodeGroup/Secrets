// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Secrets.RemoteKeys;
using Xunit;

namespace NCode.Secrets.KeyRing.Tests;

public class KeyRingRemoteKeyDescriptorsTests
{
    private static KeyRingRemoteKeyDescriptors CreateSource() => new();

    #region Providers Property Tests

    [Fact]
    public void Providers_AnySource_DescribesTheKeyRingProviderThatCreatesNoKeys()
    {
        var source = CreateSource();

        var descriptor = Assert.Single(source.Providers);

        Assert.Equal("key-ring", descriptor.Name);
        Assert.Equal(RemoteKeyProviderNames.KeyRing, descriptor.Name);
        Assert.False(descriptor.CreatesKeys);
    }

    #endregion

    #region Algorithms Property Tests

    [Fact]
    public void Algorithms_Rows_CountsEveryKind()
    {
        var source = CreateSource();

        var rows = source.Algorithms.ToList();

        Assert.Equal(39, rows.Count);
        Assert.All(rows, row => Assert.Equal(RemoteKeyProviderNames.KeyRing, row.Provider));
    }

    [Fact]
    public void Algorithms_Rows_HaveUniqueSelectors()
    {
        var source = CreateSource();

        var selectors = source.Algorithms.Select(x => x.Selector).ToList();

        Assert.Equal(selectors.Count, selectors.Distinct().Count());
    }

    [Fact]
    public void Algorithms_SigningRows_CountEachKeyType()
    {
        var source = CreateSource();

        var rows = source.Algorithms.OfType<RemoteSigningAlgorithm>().ToList();

        Assert.Equal(18, rows.Count(x => x.SecretType == SecretKeyTypes.Rsa));
        Assert.Equal(3, rows.Count(x => x.SecretType == SecretKeyTypes.Ecc));
    }

    [Fact]
    public void Algorithms_DecryptionRows_CountSix()
    {
        var source = CreateSource();

        var rows = source.Algorithms.OfType<RemoteDecryptionAlgorithm>().ToList();

        Assert.Equal(6, rows.Count);
    }

    [Fact]
    public void Algorithms_KeyAgreementRows_CountTwelve()
    {
        var source = CreateSource();

        var rows = source.Algorithms.OfType<RemoteKeyAgreementAlgorithm>().ToList();

        Assert.Equal(12, rows.Count);
    }

    [Theory]
    [InlineData("RS256", 2048, null)]
    [InlineData("PS512", 4096, null)]
    [InlineData("ES512", 521, "P-521")]
    [InlineData("RSA-OAEP-256", 3072, null)]
    [InlineData("ECDH-ES+A192KW", 384, "P-384")]
    public void Algorithms_Selector_FindsExactlyOneRow(
        string algorithm,
        int keySizeBits,
        string? curve
    )
    {
        var source = CreateSource();

        var rows = source.Algorithms.ToList();

        var row = Assert.Single(rows, x =>
            x.Algorithm == algorithm && x.KeySizeBits == keySizeBits && x.Curve == curve
        );
        Assert.Equal(RemoteKeyProviderNames.KeyRing, row.Provider);
    }

    [Fact]
    public void Algorithms_EverySigningRow_NamesADigest()
    {
        var source = CreateSource();

        var rows = source.Algorithms.OfType<RemoteSigningAlgorithm>().ToList();

        Assert.All(rows, row => Assert.NotNull(row.DigestAlgorithm));
    }

    #endregion
}
