// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Secrets.KeyRing.Options;
using Xunit;

namespace NCode.Secrets.KeyRing.Tests.Options;

public class KeyRingRemoteKeyProviderOptionsValidatorTests
{
    private const string StoresPath = "SecretProtection:RemoteKeyProviders:KeyRing:Stores";
    private const string StorePath = StoresPath + ":hsm";
    private const string KeyUriPath = StorePath + ":KeyUriTemplate";
    private const string PublicKeyUriPath = StorePath + ":PublicKeyUriTemplate";
    private const string LinuxKeyUriTemplate = "pkcs11:token=hsm;object={key};type=private";

    private static string[] Validate(
        KeyRingPlatform platform,
        KeyRingRemoteKeyProviderOptions options
    )
    {
        var validator = new KeyRingRemoteKeyProviderOptionsValidator(platform);

        var result = validator.Validate(null, options);

        return result.Failures?.ToArray() ?? [];
    }

    private static KeyRingRemoteKeyProviderOptions CreateOptions(
        string storeName,
        KeyRingStoreOptions store
    ) => new() { Stores = new Dictionary<string, KeyRingStoreOptions> { [storeName] = store } };

    private static KeyRingRemoteKeyProviderOptions CreateLinuxOptions(string? keyUriTemplate) =>
        CreateOptions(
            "hsm",
            new KeyRingStoreOptions { Provider = "pkcs11", KeyUriTemplate = keyUriTemplate }
        );

    #region Validate Tests

    [Fact]
    public void Validate_LinuxStoreWithKeyUriTemplate_Succeeds()
    {
        var options = CreateLinuxOptions(LinuxKeyUriTemplate);

        var failures = Validate(KeyRingPlatform.Linux, options);

        Assert.Empty(failures);
    }

    [Fact]
    public void Validate_WindowsStoreWithProvider_Succeeds()
    {
        var options = CreateOptions(
            "tpm",
            new KeyRingStoreOptions { Provider = "Microsoft Platform Crypto Provider" }
        );

        var failures = Validate(KeyRingPlatform.Windows, options);

        Assert.Empty(failures);
    }

    [Fact]
    public void Validate_NoStores_FailsNamingTheSection()
    {
        var options = new KeyRingRemoteKeyProviderOptions();

        var failures = Validate(KeyRingPlatform.Linux, options);

        var failure = Assert.Single(failures);
        Assert.Equal($"{StoresPath} must name at least one key store.", failure);
    }

    [Fact]
    public void Validate_NullStores_FailsNamingTheSection()
    {
        var options = new KeyRingRemoteKeyProviderOptions { Stores = null! };

        var failures = Validate(KeyRingPlatform.Windows, options);

        var failure = Assert.Single(failures);
        Assert.Equal($"{StoresPath} must name at least one key store.", failure);
    }

    [Fact]
    public void Validate_NullOptions_Throws()
    {
        var validator = new KeyRingRemoteKeyProviderOptionsValidator(KeyRingPlatform.Linux);

        var exception = Assert.Throws<ArgumentNullException>(() => validator.Validate(null, null!));

        Assert.Equal("options", exception.ParamName);
    }

    [Fact]
    public void Validate_OtherPlatform_FailsNamingTheStore()
    {
        var options = CreateLinuxOptions(LinuxKeyUriTemplate);

        var failures = Validate(KeyRingPlatform.Other, options);

        var failure = Assert.Single(failures);
        Assert.Equal(
            $"{StorePath} is on a platform that has no key store the provider reaches: only Windows and Linux have one.",
            failure
        );
    }

    [Fact]
    public void Validate_InvalidStoreName_Fails()
    {
        var options = CreateOptions(
            "My Store",
            new KeyRingStoreOptions { Provider = "pkcs11", KeyUriTemplate = LinuxKeyUriTemplate }
        );

        var failures = Validate(KeyRingPlatform.Linux, options);

        var failure = Assert.Single(failures);
        Assert.Equal(
            $"{StoresPath}:My Store must be named with lowercase letters and digits in groups separated by single hyphens, such as hsm.",
            failure
        );
    }

    [Fact]
    public void Validate_NullStore_FailsAndChecksNothingElse()
    {
        var options = CreateOptions("hsm", null!);

        var failures = Validate(KeyRingPlatform.Linux, options);

        var failure = Assert.Single(failures);
        Assert.Equal($"{StorePath} must not be null.", failure);
    }

    [Fact]
    public void Validate_NoProviderAndNoConcurrency_ReportsBoth()
    {
        var options = CreateOptions("tpm", new KeyRingStoreOptions { MaxConcurrency = 0 });

        var failures = Validate(KeyRingPlatform.Windows, options);

        Assert.Equal<string>(
            [
                $"{StoresPath}:tpm:Provider must name the key storage provider or OpenSSL provider.",
                $"{StoresPath}:tpm:MaxConcurrency must be at least 1. It is 0.",
            ],
            failures
        );
    }

    [Theory]
    [InlineData(null, "must be the provider's key URI with one {key}, such as handle:{key}.")]
    [InlineData("handle:0x81000001", "must hold {key} exactly once.")]
    [InlineData("handle:{key}{key}", "must hold {key} exactly once.")]
    [InlineData(
        "pkcs11:object={key};PIN-VALUE=1234",
        "must not hold pin-value: a PIN comes from pin-source or the module's own login, never from configuration."
    )]
    public void Validate_InvalidLinuxKeyUriTemplate_FailsOnKeyUriTemplate(
        string? keyUriTemplate,
        string expectedReason
    )
    {
        var options = CreateLinuxOptions(keyUriTemplate);

        var failures = Validate(KeyRingPlatform.Linux, options);

        var failure = Assert.Single(failures);
        Assert.Equal($"{KeyUriPath} {expectedReason}", failure);
    }

    [Fact]
    public void Validate_LinuxPinSourceAndPublicKeyUriTemplate_Succeeds()
    {
        var options = CreateOptions(
            "hsm",
            new KeyRingStoreOptions
            {
                Provider = "pkcs11",
                KeyUriTemplate =
                    "pkcs11:token=hsm;object={key};type=private;pin-source=file:/run/secrets/pin",
                PublicKeyUriTemplate = "pkcs11:token=hsm;object={key};type=public",
            }
        );

        var failures = Validate(KeyRingPlatform.Linux, options);

        Assert.Empty(failures);
    }

    [Theory]
    [InlineData("pkcs11:token=hsm;type=public", "must hold {key} exactly once.")]
    [InlineData(
        "pkcs11:object={key};pin-value=1234",
        "must not hold pin-value: a PIN comes from pin-source or the module's own login, never from configuration."
    )]
    public void Validate_InvalidLinuxPublicKeyUriTemplate_FailsOnPublicKeyUriTemplate(
        string publicKeyUriTemplate,
        string expectedReason
    )
    {
        var options = CreateOptions(
            "hsm",
            new KeyRingStoreOptions
            {
                Provider = "pkcs11",
                KeyUriTemplate = LinuxKeyUriTemplate,
                PublicKeyUriTemplate = publicKeyUriTemplate,
            }
        );

        var failures = Validate(KeyRingPlatform.Linux, options);

        var failure = Assert.Single(failures);
        Assert.Equal($"{PublicKeyUriPath} {expectedReason}", failure);
    }

    [Fact]
    public void Validate_WindowsStoreWithUriTemplates_FailsOnBoth()
    {
        var options = CreateOptions(
            "hsm",
            new KeyRingStoreOptions
            {
                Provider = "Microsoft Software Key Storage Provider",
                KeyUriTemplate = LinuxKeyUriTemplate,
                PublicKeyUriTemplate = "pkcs11:token=hsm;object={key};type=public",
            }
        );

        var failures = Validate(KeyRingPlatform.Windows, options);

        Assert.Equal<string>(
            [
                $"{KeyUriPath} is for an OpenSSL provider and is refused on Windows.",
                $"{PublicKeyUriPath} is for an OpenSSL provider and is refused on Windows.",
            ],
            failures
        );
    }

    [Fact]
    public void Validate_LinuxStoreWithMachineKey_Fails()
    {
        var options = CreateOptions(
            "hsm",
            new KeyRingStoreOptions
            {
                Provider = "pkcs11",
                KeyUriTemplate = LinuxKeyUriTemplate,
                MachineKey = true,
            }
        );

        var failures = Validate(KeyRingPlatform.Linux, options);

        var failure = Assert.Single(failures);
        Assert.Equal(
            $"{StorePath}:MachineKey is for a Windows key storage provider and is refused on Linux.",
            failure
        );
    }

    #endregion
}
