// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Secrets.AzureKeyVault.Options;
using Xunit;

namespace NCode.Secrets.AzureKeyVault.Tests.Options;

public class AzureKeyVaultRemoteKeyProviderOptionsValidatorTests
{
    private static AzureKeyVaultRemoteKeyProviderOptionsValidator CreateValidator() => new();

    #region Validate Tests

    [Theory]
    [InlineData("https://contoso.vault.azure.net")]
    [InlineData("https://contoso.vault.azure.net/")]
    [InlineData("https://contoso.managedhsm.azure.net")]
    [InlineData("https://contoso.vault.azure.cn")]
    public void Validate_VaultUri_Succeeds(string vaultUri)
    {
        var validator = CreateValidator();

        var result = validator.Validate(
            null,
            new AzureKeyVaultRemoteKeyProviderOptions { VaultUri = vaultUri, TagPrefix = "my-app" }
        );

        Assert.True(result.Succeeded);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Validate_NoVaultUri_Succeeds(string? vaultUri)
    {
        var validator = CreateValidator();

        var result = validator.Validate(
            null,
            new AzureKeyVaultRemoteKeyProviderOptions { VaultUri = vaultUri, TagPrefix = "my-app" }
        );

        Assert.True(result.Succeeded);
    }

    [Theory]
    [InlineData("contoso.vault.azure.net")]
    [InlineData("http://contoso.vault.azure.net")]
    [InlineData("https://contoso")]
    [InlineData("https://contoso.vault.azure.net/keys/ncode")]
    [InlineData("https://contoso.vault.azure.net\n")]
    [InlineData("https://contoso.vault.azure.net:8443")]
    [InlineData("https://user@contoso.vault.azure.net")]
    public void Validate_InvalidVaultUri_Fails(string vaultUri)
    {
        var validator = CreateValidator();

        var result = validator.Validate(
            null,
            new AzureKeyVaultRemoteKeyProviderOptions { VaultUri = vaultUri, TagPrefix = "my-app" }
        );

        Assert.True(result.Failed);
        Assert.Contains("VaultUri", result.FailureMessage);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Validate_HardwareProtected_DoesNotAffectTheResult(bool hardwareProtected)
    {
        var validator = CreateValidator();

        var result = validator.Validate(
            null,
            new AzureKeyVaultRemoteKeyProviderOptions
            {
                VaultUri = "https://contoso.vault.azure.net",
                TagPrefix = "my-app",
                HardwareProtected = hardwareProtected,
            }
        );

        Assert.True(result.Succeeded);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Validate_VaultUriWithoutTagPrefix_Fails(string? tagPrefix)
    {
        var validator = CreateValidator();

        var result = validator.Validate(
            null,
            new AzureKeyVaultRemoteKeyProviderOptions
            {
                VaultUri = "https://contoso.vault.azure.net",
                TagPrefix = tagPrefix,
            }
        );

        Assert.True(result.Failed);
        Assert.Contains("TagPrefix", result.FailureMessage);
    }

    [Theory]
    [InlineData("my-app")]
    [InlineData("ncode-identity")]
    [InlineData("a1-b2")]
    [InlineData("abcdefghijklmnopqrstuvwxyz-abcde")]
    public void Validate_TagPrefix_Succeeds(string tagPrefix)
    {
        var validator = CreateValidator();

        var result = validator.Validate(
            null,
            new AzureKeyVaultRemoteKeyProviderOptions
            {
                VaultUri = "https://contoso.vault.azure.net",
                TagPrefix = tagPrefix,
            }
        );

        Assert.True(result.Succeeded);
    }

    [Theory]
    [InlineData("My-App")]
    [InlineData("1app")]
    [InlineData("my--app")]
    [InlineData("my-app-")]
    [InlineData("my:app")]
    [InlineData("my_app")]
    [InlineData("my-app\n")]
    [InlineData("abcdefghijklmnopqrstuvwxyz-abcdef")]
    public void Validate_InvalidTagPrefix_Fails(string tagPrefix)
    {
        var validator = CreateValidator();

        var result = validator.Validate(
            null,
            new AzureKeyVaultRemoteKeyProviderOptions
            {
                VaultUri = "https://contoso.vault.azure.net",
                TagPrefix = tagPrefix,
            }
        );

        Assert.True(result.Failed);
        Assert.Contains("TagPrefix", result.FailureMessage);
        Assert.Contains($"It is '{tagPrefix}'.", result.FailureMessage);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(25)]
    [InlineData(1000)]
    public void Validate_MaxKeyVersionsInRange_Succeeds(int maxKeyVersions)
    {
        var validator = CreateValidator();

        var result = validator.Validate(
            null,
            new AzureKeyVaultRemoteKeyProviderOptions
            {
                VaultUri = "https://contoso.vault.azure.net",
                TagPrefix = "my-app",
                MaxKeyVersions = maxKeyVersions,
            }
        );

        Assert.True(result.Succeeded);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(1001)]
    public void Validate_MaxKeyVersionsOutOfRange_Fails(int maxKeyVersions)
    {
        var validator = CreateValidator();

        var result = validator.Validate(
            null,
            new AzureKeyVaultRemoteKeyProviderOptions
            {
                VaultUri = "https://contoso.vault.azure.net",
                TagPrefix = "my-app",
                MaxKeyVersions = maxKeyVersions,
            }
        );

        Assert.True(result.Failed);
        Assert.Contains("MaxKeyVersions must be from 1 to 1000.", result.FailureMessage);
        Assert.Contains($"It is {maxKeyVersions}.", result.FailureMessage);
    }

    [Fact]
    public void Validate_AllowedHostSuffixes_Succeeds()
    {
        var validator = CreateValidator();

        var result = validator.Validate(
            null,
            new AzureKeyVaultRemoteKeyProviderOptions
            {
                AllowedHostSuffixes = [".vault.azure.net", ".managedhsm.azure.net"],
            }
        );

        Assert.True(result.Succeeded);
    }

    [Theory]
    [InlineData("", "must not contain a blank entry.")]
    [InlineData(" ", "must not contain a blank entry.")]
    [InlineData("vault.azure.net", "entry 'vault.azure.net' must start with a dot")]
    [InlineData(".VAULT.azure.net", "entry '.VAULT.azure.net' is listed more than once.")]
    public void Validate_InvalidAllowedHostSuffix_Fails(string suffix, string expected)
    {
        var validator = CreateValidator();

        var result = validator.Validate(
            null,
            new AzureKeyVaultRemoteKeyProviderOptions
            {
                AllowedHostSuffixes = [".vault.azure.net", suffix],
            }
        );

        Assert.True(result.Failed);
        Assert.Contains(
            $"SecretProtection:RemoteKeyProviders:AzureKeyVault:AllowedHostSuffixes {expected}",
            result.FailureMessage
        );
    }

    [Fact]
    public void Validate_NullAllowedHostSuffixes_Fails()
    {
        var validator = CreateValidator();

        var result = validator.Validate(
            null,
            new AzureKeyVaultRemoteKeyProviderOptions { AllowedHostSuffixes = null! }
        );

        Assert.True(result.Failed);
        Assert.Contains("AllowedHostSuffixes must not be null.", result.FailureMessage);
    }

    [Fact]
    public void Validate_NullOptions_Throws()
    {
        var validator = CreateValidator();

        var exception = Assert.Throws<ArgumentNullException>(() => validator.Validate(null, null!));
        Assert.Equal("options", exception.ParamName);
    }

    #endregion
}
