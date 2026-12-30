<!-- template:package-header -->
# NCode.Secrets.GoogleCloudKms

[![CI](https://github.com/NCodeGroup/Secrets/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Secrets/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FSecrets%2Fmain%2Fsrc%2FNCode.Secrets.GoogleCloudKms%2FNCode.Secrets.GoogleCloudKms.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Secrets.GoogleCloudKms#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-secrets.ncode.io-512BD4)](https://secrets.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Secrets)](https://github.com/NCodeGroup/Secrets/blob/main/LICENSE.txt)
<!-- /template:package-header -->

[![NuGet version](https://img.shields.io/nuget/v/NCode.Secrets.GoogleCloudKms?logo=nuget)](https://www.nuget.org/packages/NCode.Secrets.GoogleCloudKms/) [![NuGet downloads](https://img.shields.io/nuget/dt/NCode.Secrets.GoogleCloudKms?logo=nuget)](https://www.nuget.org/packages/NCode.Secrets.GoogleCloudKms/)

**Keep your NCode.Secrets keys in Google Cloud Key Management Service (Cloud KMS).** The provider creates RSA,
elliptic-curve, ML-DSA, SLH-DSA and ML-KEM keys in a key ring, and signs, decrypts content keys and decapsulates with
them there, so your application never holds their private halves. In your code, such a key is the same RSA,
elliptic-curve or post-quantum key as one held in memory. Credentials come from Application Default Credentials, such
as a service account the host runs as, never from configuration.

## Installation

```shell
dotnet add package NCode.Secrets.GoogleCloudKms
```

## Quick start

Register the provider on the builder that `AddSecretsLibrary()` returns. It binds the
`SecretProtection:RemoteKeyProviders:GoogleCloudKms` section of the configuration strictly, so an unknown setting is an
error, and the host validates it as it starts:

```csharp
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets;
using NCode.Secrets.GoogleCloudKms;

var configuration = new ConfigurationBuilder()
    .AddInMemoryCollection(
        new Dictionary<string, string?>
        {
            ["SecretProtection:RemoteKeyProviders:GoogleCloudKms:KeyRing"] =
                "projects/my-project/locations/us-central1/keyRings/my-key-ring",
            ["SecretProtection:RemoteKeyProviders:GoogleCloudKms:LabelPrefix"] = "my-app",
        }
    )
    .Build();
var services = new ServiceCollection();
services.AddSecretsLibrary().AddGoogleCloudKmsRemoteKeyProvider(configuration);
```

`AddGoogleCloudKmsRemoteKeyProviderIfConfigured(configuration)` registers the provider only when that section exists.
`KeyRing` is the key ring in which the provider creates and lists keys. `LabelPrefix` names the application that owns
the keys, and is required when `KeyRing` is set: 1 to 32 lowercase letters and digits in groups separated by single
hyphens, beginning with a letter. The provider lists only the keys whose labels carry the prefix, so two applications
in one key ring never list each other's keys.

## Supported algorithms

The provider holds keys for these JWA algorithms. Key is the key type, and Operation is what the key does.

| Algorithm | Key | Operation |
| --- | --- | --- |
| `RS256`, `PS256` | RSA, 2048, 3072 or 4096 bits | Sign, PKCS #1 v1.5 or PSS |
| `RS512`, `PS512` | RSA, 4096 bits | Sign, PKCS #1 v1.5 or PSS |
| `ES256` | `P-256` | Sign |
| `ES384` | `P-384` | Sign |
| `RSA-OAEP`, `RSA-OAEP-256` | RSA, 2048, 3072 or 4096 bits | Decrypt a content key |
| `RSA-OAEP-512` | RSA, 4096 bits | Decrypt a content key |
| `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | ML-DSA of the same parameter set | Sign |
| `SLH-DSA-SHA2-128s` | SLH-DSA of the same parameter set | Sign |
| `ML-KEM-768`, `ML-KEM-1024` | ML-KEM of the same parameter set | Decapsulate a shared secret |

Cloud KMS agrees no keys, so the provider holds no `ECDH-ES` key: encrypt to a Cloud KMS key with one of the
`RSA-OAEP` algorithms, or encapsulate to the public half of one of its ML-KEM keys. Cloud KMS holds ML-DSA, SLH-DSA
and ML-KEM keys as software keys alone, so creating one throws an `InvalidOperationException` while the
`HardwareProtected` option is `true`, its default.

## Permissions

The host's identity needs only the permissions of the calls it makes:

- to create a key: `cloudkms.cryptoKeys.create` and `cloudkms.cryptoKeyVersions.create`;
- to use a key: `cloudkms.cryptoKeyVersions.get`, `cloudkms.cryptoKeyVersions.viewPublicKey`,
  `cloudkms.cryptoKeyVersions.useToSign`, `cloudkms.cryptoKeyVersions.useToDecrypt` and
  `cloudkms.cryptoKeyVersions.useToDecapsulate`;
- to destroy a key: `cloudkms.cryptoKeyVersions.destroy`;
- to list keys: `cloudkms.cryptoKeys.list` and `cloudkms.cryptoKeyVersions.list`;
- to retag a key: `cloudkms.cryptoKeys.get` and `cloudkms.cryptoKeys.update`;
- to wrap and unwrap a key through `AddGoogleCloudKmsRemoteKeyWrapper`: `cloudkms.cryptoKeyVersions.useToEncrypt` and
  `cloudkms.cryptoKeyVersions.useToDecrypt`.

A call whose request names a `RemoteKeyAccess` impersonates the service account that the access names, and that
account needs these permissions in place of the host's identity. The host's identity then needs the Service Account
Token Creator role, or `iam.serviceAccounts.getAccessToken`, on that account.

Grant `cloudkms.cryptoKeyVersions.destroy` and `cloudkms.cryptoKeys.update` on a key ring that holds only the
application's keys: a grant on a key ring reaches every crypto key in it, and one on a project every key in the
project, so the identity could otherwise destroy or retag another application's keys.

## Trimming and Native AOT

This package declares itself neither trimmable nor compatible with native AOT, unlike `NCode.Secrets` and the AWS KMS
and Azure Key Vault providers: the Google Cloud client libraries it calls, such as `Google.Api.Gax.Grpc` and
`Google.Apis`, use reflection and code generated at run time, so an application that registers the provider and
publishes with `PublishTrimmed` or `PublishAot` gets trim and AOT warnings from them. Publish such an application
without trimming, or keep its keys in AWS KMS or Azure Key Vault.

## Documentation

- [Use Google Cloud KMS](https://secrets.ncode.io/guides/use-google-cloud-kms/): every option, the keys the provider
  creates and how it destroys them, and a key read from Cloud KMS that signs.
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
  [NCode.Secrets.AzureKeyVault](https://www.nuget.org/packages/NCode.Secrets.AzureKeyVault/) and
  [NCode.Secrets.KeyRing](https://www.nuget.org/packages/NCode.Secrets.KeyRing/): the same for AWS KMS, Azure Key
  Vault and a TPM or an HSM.

## Versioning and license

The public API follows [Semantic Versioning](https://semver.org/) from 1.0.0, and the
[release notes](https://github.com/NCodeGroup/Secrets/releases) list each version's changes.
NCode.Secrets is licensed under the
[Apache License 2.0](https://github.com/NCodeGroup/Secrets/blob/main/LICENSE.txt). Report a bug or ask for a feature
in [the issues](https://github.com/NCodeGroup/Secrets/issues), and a vulnerability privately as
[SECURITY.md](https://github.com/NCodeGroup/Secrets/blob/main/SECURITY.md) says.
