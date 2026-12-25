// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.Tests.Keys;

namespace NCode.Secrets.Tests.KeyMaterial;

public class SecretKeyExtensionsTests
{
    private static KeySizes[] LegalSizes { get; } = [new(minSize: 256, maxSize: 256, skipSize: 0)];

    #region Validate Tests

    [Fact]
    public void Validate_WhenTypeAndSizeValid_ReturnsTypedKey()
    {
        var key = new TestSecretKey(new KeyMetadata(), keySizeBits: 256);

#pragma warning disable CS0618 // Validate is obsolete (ADR-1719); these tests cover it until it is removed.
        var result = key.Validate<TestSecretKey>(LegalSizes);
#pragma warning restore CS0618

        Assert.Same(key, result);
    }

    [Fact]
    public void Validate_WhenWrongType_ThrowsArgumentException()
    {
        SecretKey key = new TestSecretKey(new KeyMetadata(), keySizeBits: 256);

#pragma warning disable CS0618 // Validate is obsolete (ADR-1719); these tests cover it until it is removed.
        var exception = Assert.Throws<ArgumentException>(() =>
            key.Validate<OtherSecretKey>(LegalSizes)
        );
#pragma warning restore CS0618

        Assert.Equal("secretKey", exception.ParamName);
    }

    [Fact]
    public void Validate_WhenIllegalSize_ThrowsArgumentException()
    {
        var key = new TestSecretKey(new KeyMetadata(), keySizeBits: 128);

#pragma warning disable CS0618 // Validate is obsolete (ADR-1719); these tests cover it until it is removed.
        var exception = Assert.Throws<ArgumentException>(() =>
            key.Validate<TestSecretKey>(LegalSizes)
        );
#pragma warning restore CS0618

        Assert.Equal("secretKey", exception.ParamName);
    }

    [Fact]
    public void Validate_WhenSecretKeyIsNull_ThrowsArgumentNullException()
    {
        SecretKey secretKey = null!;

#pragma warning disable CS0618 // Validate is obsolete (ADR-1719); these tests cover it until it is removed.
        var exception = Assert.Throws<ArgumentNullException>(() =>
            secretKey.Validate<TestSecretKey>(LegalSizes)
        );
#pragma warning restore CS0618

        Assert.Equal("secretKey", exception.ParamName);
    }

    #endregion

    private sealed class OtherSecretKey : SecretKey
    {
        public override string KeyType => "other";
        public override KeyMetadata Metadata => new();
        public override int KeySizeBits => 256;
    }
}
