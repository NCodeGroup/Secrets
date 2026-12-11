// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Secrets.Configuration;

namespace NCode.Secrets.Tests.Configuration;

// See ADR-1598 decision 3.
public class ConfiguredSecretKeysOptionsValidatorTests
{
    private static ConfiguredSecretKeysOptions CreateOptions(
        params ConfiguredSecretKeyOptions[] entries
    ) => new() { Keys = [.. entries] };

    private static IEnumerable<string> Validate(ConfiguredSecretKeysOptions options)
    {
        var validator = new ConfiguredSecretKeysOptionsValidator();
        var result = validator.Validate(name: null, options);
        return result.Failures ?? [];
    }

    #region Validate Tests

    [Fact]
    public void Validate_WithoutEntries_Succeeds()
    {
        var options = CreateOptions();

        var result = new ConfiguredSecretKeysOptionsValidator().Validate(name: null, options);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_WithoutAKeyList_Fails()
    {
        var options = new ConfiguredSecretKeysOptions { Keys = null! };

        var failures = Validate(options);

        Assert.Equal(["SecretProtection:Keys must be set."], failures);
    }

    [Fact]
    public void Validate_WithANullEntry_FailsNamingItAndValidatesTheRest()
    {
        var options = CreateOptions(null!, new ConfiguredSecretKeyOptions { PemFile = "key.pem" });

        var failures = Validate(options);

        Assert.Equal(
            ["SecretProtection:Keys:0 must be set.", "SecretProtection:Keys:1:KeyId must be set."],
            failures
        );
    }

    [Fact]
    public void Validate_WithOneSourceEach_Succeeds()
    {
        var options = CreateOptions(
            new ConfiguredSecretKeyOptions { KeyId = "pem", PemFile = "key.pem" },
            new ConfiguredSecretKeyOptions
            {
                KeyId = "pfx",
                Pkcs12File = "key.pfx",
                Password = "secret",
            },
            new ConfiguredSecretKeyOptions { KeyId = "oct", SymmetricKey = "AQID" },
            new ConfiguredSecretKeyOptions
            {
                KeyId = "kms",
                Algorithm = "ES256",
                RemoteKey = new ConfiguredRemoteKeyOptions
                {
                    Reference = "aws-kms:key-1",
                    KeyType = "ecc",
                    KeySizeBits = 256,
                    Curve = "P-256",
                },
            }
        );

        var result = new ConfiguredSecretKeysOptionsValidator().Validate(name: null, options);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_WithoutAKeyId_FailsNamingTheEntry()
    {
        var options = CreateOptions(new ConfiguredSecretKeyOptions { PemFile = "key.pem" });

        var failures = Validate(options);

        Assert.Equal(["SecretProtection:Keys:0:KeyId must be set."], failures);
    }

    [Fact]
    public void Validate_WithASharedKeyId_FailsNamingTheSecondEntry()
    {
        var options = CreateOptions(
            new ConfiguredSecretKeyOptions { KeyId = "key-1", PemFile = "a.pem" },
            new ConfiguredSecretKeyOptions { KeyId = "key-1", PemFile = "b.pem" }
        );

        var failures = Validate(options);

        Assert.Equal(
            ["SecretProtection:Keys:1:KeyId must differ from the key id of every other entry."],
            failures
        );
    }

    [Fact]
    public void Validate_WithoutASource_Fails()
    {
        var options = CreateOptions(new ConfiguredSecretKeyOptions { KeyId = "key-1" });

        var failures = Validate(options);

        Assert.Equal(
            [
                "SecretProtection:Keys:0 must set exactly one of PemFile, Pkcs12File, SymmetricKey and RemoteKey.",
            ],
            failures
        );
    }

    [Fact]
    public void Validate_WithTwoSources_FailsWithoutQuotingTheMaterial()
    {
        var options = CreateOptions(
            new ConfiguredSecretKeyOptions
            {
                KeyId = "key-1",
                PemFile = "key.pem",
                SymmetricKey = "c2VjcmV0LW1hdGVyaWFs",
            }
        );

        var failures = Validate(options).ToList();

        Assert.Equal(
            [
                "SecretProtection:Keys:0 must set exactly one of PemFile, Pkcs12File, SymmetricKey and RemoteKey.",
            ],
            failures
        );
        Assert.DoesNotContain(failures, failure => failure.Contains("c2VjcmV0LW1hdGVyaWFs"));
    }

    [Fact]
    public void Validate_WithAPasswordBesideASymmetricKey_FailsWithoutQuotingIt()
    {
        var options = CreateOptions(
            new ConfiguredSecretKeyOptions
            {
                KeyId = "key-1",
                SymmetricKey = "AQID",
                Password = "hunter2",
            }
        );

        var failures = Validate(options).ToList();

        Assert.Equal(
            ["SecretProtection:Keys:0:Password must be set only beside PemFile or Pkcs12File."],
            failures
        );
        Assert.DoesNotContain(failures, failure => failure.Contains("hunter2"));
    }

    [Fact]
    public void Validate_WithAnIncompleteRemoteKey_FailsForEachMissingValue()
    {
        var options = CreateOptions(
            new ConfiguredSecretKeyOptions
            {
                KeyId = "kms",
                RemoteKey = new ConfiguredRemoteKeyOptions { Reference = "key-1" },
            }
        );

        var failures = Validate(options);

        Assert.Equal(
            [
                "SecretProtection:Keys:0:RemoteKey:Reference must be a provider's name and a key identifier separated by a colon, such as aws-kms:<key id>.",
                "SecretProtection:Keys:0:RemoteKey:KeyType must be set.",
                "SecretProtection:Keys:0:RemoteKey:KeySizeBits must be greater than 0.",
                "SecretProtection:Keys:0:Algorithm must be set for a remote key, to choose its row.",
            ],
            failures
        );
    }

    #endregion
}
