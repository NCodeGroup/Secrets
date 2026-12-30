<!-- template:package-header -->
# NCode.Secrets.AzureKeyVault

[![CI](https://github.com/NCodeGroup/Secrets/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Secrets/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FSecrets%2Fmain%2Fsrc%2FNCode.Secrets.AzureKeyVault%2FNCode.Secrets.AzureKeyVault.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Secrets.AzureKeyVault#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-secrets.ncode.io-512BD4)](https://secrets.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Secrets)](https://github.com/NCodeGroup/Secrets/blob/main/LICENSE.txt)
<!-- /template:package-header -->

[![NuGet version](https://img.shields.io/nuget/v/NCode.Secrets.AzureKeyVault?logo=nuget)](https://www.nuget.org/packages/NCode.Secrets.AzureKeyVault/) [![NuGet downloads](https://img.shields.io/nuget/dt/NCode.Secrets.AzureKeyVault?logo=nuget)](https://www.nuget.org/packages/NCode.Secrets.AzureKeyVault/)

**Keep your NCode.Secrets keys in Azure Key Vault or Managed HSM.** The provider creates RSA and elliptic-curve keys
in a vault, signs with them and unwraps content keys with them there, so your application never holds their private
halves. In your code, such a key is the same RSA or elliptic-curve key as one held in memory. Credentials come from
`DefaultAzureCredential`, such as a managed identity, never from configuration.

## Installation

```shell
dotnet add package NCode.Secrets.AzureKeyVault
```

## Quick start

Register the provider on the builder that `AddSecretsLibrary()` returns. It binds the
`SecretProtection:RemoteKeyProviders:AzureKeyVault` section of the configuration strictly, so an unknown setting is an
error, and the host validates it as it starts:

```csharp
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets;
using NCode.Secrets.AzureKeyVault;

var configuration = new ConfigurationBuilder()
    .AddInMemoryCollection(
        new Dictionary<string, string?>
        {
            ["SecretProtection:RemoteKeyProviders:AzureKeyVault:VaultUri"] =
                "https://contoso.vault.azure.net",
            ["SecretProtection:RemoteKeyProviders:AzureKeyVault:TagPrefix"] = "my-app",
        }
    )
    .Build();
var services = new ServiceCollection();
services.AddSecretsLibrary().AddAzureKeyVaultRemoteKeyProvider(configuration);
```

`AddAzureKeyVaultRemoteKeyProviderIfConfigured(configuration)` registers the provider only when that section exists.
`VaultUri` is the Key Vault or Managed HSM in which the provider creates and lists keys. `TagPrefix` names the
application that owns the keys, and is required when `VaultUri` is set: 1 to 32 lowercase letters and digits in
groups separated by single hyphens, beginning with a letter. The provider lists only the keys whose tags carry the
prefix, so two applications in one vault never list each other's keys.

## Supported algorithms

The provider holds keys for these JWA algorithms. Key is the key type, and Operation is what the key does.

| Algorithm | Key | Operation |
| --- | --- | --- |
| `RS256`, `RS384`, `RS512` | RSA, 2048, 3072 or 4096 bits | Sign, PKCS #1 v1.5 |
| `PS256`, `PS384`, `PS512` | RSA, 2048, 3072 or 4096 bits | Sign, PSS |
| `ES256` | `P-256` | Sign |
| `ES384` | `P-384` | Sign |
| `ES512` | `P-521` | Sign |
| `RSA-OAEP`, `RSA-OAEP-256` | RSA, 2048, 3072 or 4096 bits | Unwrap a content key |

Key Vault agrees no keys, so the provider holds no `ECDH-ES` key: encrypt to a Key Vault key with `RSA-OAEP` or
`RSA-OAEP-256`.

## Permissions

The host's identity needs only the key permissions of the calls it makes:

- `create` to create a key, and `list` to count the versions of the key it adds one to;
- `get`, `sign` and `unwrapKey` to use a key;
- `list` to list keys and their versions;
- `update` to disable a key version, which is how the provider destroys it, and to retag it;
- `list` and `delete` to delete a key, recoverably under the vault's soft delete, once destroying a version leaves it
  no enabled version;
- `wrapKey` and `unwrapKey` to wrap and unwrap a key through `AddAzureKeyVaultRemoteKeyWrapper`, with an RSA key of
  3072 bits or more, on a host that ends with a suffix of `AllowedHostSuffixes`: by default the Key Vault and Managed
  HSM domains of the public, China and US government clouds.

A call whose request names a `RemoteKeyAccess` requests its tokens for the Microsoft Entra directory that the access
names, so the host's application registration must be multi-tenant and consented to in that directory, which grants
it these permissions on the key.

Without `list` or `delete`, the provider still creates and destroys keys, and leaves a key whose versions are all
disabled in the vault. No call purges a key. Grant `update` and `delete` on a vault that holds only the application's
keys: an access policy or a role assignment on a vault reaches every key in it, and a role assignment on a resource
group or subscription every vault there, so the identity could otherwise disable, delete or retag another
application's keys.

## Documentation

- [Use Azure Key Vault](https://secrets.ncode.io/guides/use-azure-key-vault/): every option, the keys the provider
  creates and how it destroys them, and a key read from Key Vault that signs.
- [Use a key management service](https://secrets.ncode.io/guides/use-a-key-management-service/): choose a provider
  and register it.
- [Remote keys](https://secrets.ncode.io/concepts/remote-keys/): how a provider, its algorithms and the resolver that
  reads a key fit together.
- [Trace and measure remote key calls](https://secrets.ncode.io/guides/trace-remote-key-calls/): the traces and
  metrics of each call to the service.

## Related packages

- [NCode.Secrets](https://www.nuget.org/packages/NCode.Secrets/): the library this package extends, which creates,
  loads and resolves keys.
- [NCode.Secrets.AwsKms](https://www.nuget.org/packages/NCode.Secrets.AwsKms/),
  [NCode.Secrets.GoogleCloudKms](https://www.nuget.org/packages/NCode.Secrets.GoogleCloudKms/) and
  [NCode.Secrets.KeyRing](https://www.nuget.org/packages/NCode.Secrets.KeyRing/): the same for AWS KMS, Google Cloud
  KMS and a TPM or an HSM.

## Versioning and license

The public API follows [Semantic Versioning](https://semver.org/) from 1.0.0, and the
[release notes](https://github.com/NCodeGroup/Secrets/releases) list each version's changes.
NCode.Secrets is licensed under the
[Apache License 2.0](https://github.com/NCodeGroup/Secrets/blob/main/LICENSE.txt). Report a bug or ask for a feature
in [the issues](https://github.com/NCodeGroup/Secrets/issues), and a vulnerability privately as
[SECURITY.md](https://github.com/NCodeGroup/Secrets/blob/main/SECURITY.md) says.
