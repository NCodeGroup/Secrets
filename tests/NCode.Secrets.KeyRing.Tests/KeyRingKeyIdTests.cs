// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Xunit;

namespace NCode.Secrets.KeyRing.Tests;

public class KeyRingKeyIdTests
{
    private const int MaxKeyNameLength = 256;

    #region TryParse Tests

    [Theory]
    [InlineData("tpm/signing-2026", "tpm", "signing-2026")]
    [InlineData("hsm/a:b?c=d", "hsm", "a:b?c=d")]
    [InlineData("hsm-1/Key Name With Spaces", "hsm-1", "Key Name With Spaces")]
    public void TryParse_ValidKeyId_SplitsAtTheFirstSeparator(
        string keyId,
        string expectedStoreName,
        string expectedKeyName
    )
    {
        var result = KeyRingKeyId.TryParse(keyId, out var storeName, out var keyName);

        Assert.True(result);
        Assert.Equal(expectedStoreName, storeName);
        Assert.Equal(expectedKeyName, keyName);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("tpm")]
    [InlineData("tpm/")]
    [InlineData("/key")]
    [InlineData("TPM/key")]
    [InlineData("tpm/a/b")]
    [InlineData("tpm/a\\b")]
    [InlineData("tpm/.")]
    [InlineData("tpm/..")]
    [InlineData("tpm/a\nb")]
    public void TryParse_InvalidKeyId_ReturnsFalseWithEmptyOutputs(string? keyId)
    {
        var result = KeyRingKeyId.TryParse(keyId, out var storeName, out var keyName);

        Assert.False(result);
        Assert.Equal(string.Empty, storeName);
        Assert.Equal(string.Empty, keyName);
    }

    [Fact]
    public void TryParse_KeyNameOfMaximumLength_ReturnsTrue()
    {
        var expectedKeyName = new string('k', MaxKeyNameLength);
        var keyId = $"tpm/{expectedKeyName}";

        var result = KeyRingKeyId.TryParse(keyId, out var storeName, out var keyName);

        Assert.True(result);
        Assert.Equal("tpm", storeName);
        Assert.Equal(expectedKeyName, keyName);
    }

    [Fact]
    public void TryParse_KeyNameOverMaximumLength_ReturnsFalseWithEmptyOutputs()
    {
        var longKeyName = new string('k', MaxKeyNameLength + 1);
        var keyId = $"tpm/{longKeyName}";

        var result = KeyRingKeyId.TryParse(keyId, out var storeName, out var keyName);

        Assert.False(result);
        Assert.Equal(string.Empty, storeName);
        Assert.Equal(string.Empty, keyName);
    }

    #endregion
}
