<!-- template:package-header -->
# NCode.Secrets.AzureKeyVault

[![CI](https://github.com/NCodeGroup/Secrets/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Secrets/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FSecrets%2Fmain%2Fsrc%2FNCode.Secrets.AzureKeyVault%2FNCode.Secrets.AzureKeyVault.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Secrets.AzureKeyVault#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-secrets.ncode.io-512BD4)](https://secrets.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Secrets)](https://github.com/NCodeGroup/Secrets/blob/main/LICENSE.txt)
<!-- /template:package-header -->

The opt-in Azure Key Vault and Managed HSM remote key provider for NCode.Secrets. It holds signing and encryption keys
in the service, creates them there, signs with them, unwraps content keys with them through `RSA-OAEP` and
`RSA-OAEP-256`, and destroys them by disabling their versions. Key Vault agrees no keys, so the provider holds no
`ECDH-ES` key: a host encrypts to a Key Vault key with one of its `RSA-OAEP` rows. Credentials come from
`DefaultAzureCredential`, never from configuration.

## Registration

`builder.AddAzureKeyVaultRemoteKeyProvider(configuration)` extends the `IServiceBuilder<SecretsLibrary>` that
`AddSecretsLibrary()` returns and binds the `SecretProtection:RemoteKeyProviders:AzureKeyVault` section strictly,
validated when the host starts; `AddAzureKeyVaultRemoteKeyProviderIfConfigured(configuration)` registers it only when
that section exists:

```csharp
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

`TagPrefix` names the application that owns the keys and is required when `VaultUri` is set: 1 to 32 lowercase letters
and digits in groups separated by single hyphens, beginning with a letter, such as `my-app`. The provider tags each key
version it creates `<TagPrefix>-owner`, `<TagPrefix>-secret`, `<TagPrefix>-algorithm`, `<TagPrefix>-group` and
`<TagPrefix>-deployment`. It lists only the keys whose tags carry the prefix, so two applications in one vault never
list each other's keys. Retagging writes the `<TagPrefix>-deployment` tag on the key version that the identifier names,
whether or not that key version carries the prefix.

The service's client seam, `IAzureKeyVaultClientFactory`, its directory clients, `AzureDirectoryClients`, and the key
identifier parser, `AzureKeyVaultKeyId`, are public.

## Algorithms

`RS256`, `RS384`, `RS512`, `PS256`, `PS384` and `PS512` sign with RSA keys of 2048, 3072 and 4096 bits, and `ES256`,
`ES384` and `ES512` with `P-256`, `P-384` and `P-521` keys. `RSA-OAEP` and `RSA-OAEP-256` unwrap content keys with RSA
keys of those sizes. Key Vault agrees no keys.

## Permissions

The host's identity needs only the key permissions of the calls it makes: `create` to create a key; `get`, `sign` and
`unwrapKey` to use one; `list` to list keys and their versions; and `update` to disable a key version, which is how the
provider destroys it, and to retag it. No call deletes or purges a key.

Grant `update` on a vault that holds only the application's keys: an access policy or a role assignment on a vault
reaches every key in it, and a role assignment on a resource group or subscription every vault there, so the identity
could otherwise disable or retag another application's keys.

## Related Packages

- `NCode.Secrets` resolves the remote keys this package holds.

## Documentation

- [NCode.Secrets](https://github.com/NCodeGroup/Secrets#readme), the product's overview.
- [Use Azure Key Vault](https://secrets.ncode.io/guides/use-azure-key-vault/): the provider from adding the package to
  a key that signs, with its options, permissions and algorithms.
- [ADR-1569](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1569-each-key-management-service-has-a-remote-key-provider-package-whose-client-is-its-public-seam.md):
  each key management service has a remote-key provider package whose client is its public seam.
- [ADR-1574](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1574-a-remote-key-provider-names-the-keys-it-creates-under-a-prefix-the-host-configures.md):
  a remote key provider names the keys it creates under a prefix the host configures.
- [ADR-1576](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1576-each-remote-key-provider-creates-its-rows-keys-with-the-matching-usage-and-needs-only-the-permissions-of-its-calls.md):
  each remote key provider creates its rows' keys with the matching usage and needs only the permissions of its calls.
- [ADR-1575](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md):
  a remote key is an RSA or ECC key that holds its public half, acts only as its row's kind, and has every result
  checked locally.
- [ADR-1604](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1604-a-remote-key-is-also-an-ml-dsa-slh-dsa-or-ml-kem-key-and-an-ml-kem-key-decapsulates-through-an-operation-of-its-own.md):
  a remote key is also an ML-DSA, SLH-DSA or ML-KEM key, and an ML-KEM key decapsulates through an operation of its own.
- [ADR-1577](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1577-a-remote-key-provider-lists-only-its-configured-locations-keys-retags-a-key-by-its-identifier-and-destroys-keys-recoverably.md):
  a remote key provider lists only its configured location's keys, retags a key by its identifier, and destroys keys
  recoverably.
- [ADR-1608](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1608-the-public-api-is-stable-from-1-0-0-its-members-that-name-an-experimental-dotnet-type-included.md):
  the public API follows Semantic Versioning from 1.0.0, its members that name an experimental .NET type included.
