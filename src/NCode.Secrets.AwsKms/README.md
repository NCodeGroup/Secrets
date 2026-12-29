<!-- template:package-header -->
# NCode.Secrets.AwsKms

[![CI](https://github.com/NCodeGroup/Secrets/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Secrets/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FSecrets%2Fmain%2Fsrc%2FNCode.Secrets.AwsKms%2FNCode.Secrets.AwsKms.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Secrets.AwsKms#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-secrets.ncode.io-512BD4)](https://secrets.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Secrets)](https://github.com/NCodeGroup/Secrets/blob/main/LICENSE.txt)
<!-- /template:package-header -->

[![NuGet version](https://img.shields.io/nuget/v/NCode.Secrets.AwsKms?logo=nuget)](https://www.nuget.org/packages/NCode.Secrets.AwsKms/) [![NuGet downloads](https://img.shields.io/nuget/dt/NCode.Secrets.AwsKms?logo=nuget)](https://www.nuget.org/packages/NCode.Secrets.AwsKms/)

**Keep your NCode.Secrets keys in AWS Key Management Service (KMS).** The provider creates RSA, elliptic-curve, ML-DSA
and ML-KEM keys in AWS KMS, and signs, decrypts, agrees keys and decapsulates with them there, so your application
never holds their private halves. In your code, such a key is the same RSA, elliptic-curve or post-quantum key as one
held in memory. Credentials come from the AWS SDK's default credential chain, such as an instance role, never from
configuration.

## Installation

```shell
dotnet add package NCode.Secrets.AwsKms
```

## Quick start

Register the provider on the builder that `AddSecretsLibrary()` returns. It binds the
`SecretProtection:RemoteKeyProviders:AwsKms` section of the configuration strictly, so an unknown setting is an error,
and the host validates it as it starts:

```csharp
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets;
using NCode.Secrets.AwsKms;

var configuration = new ConfigurationBuilder()
    .AddInMemoryCollection(
        new Dictionary<string, string?>
        {
            ["SecretProtection:RemoteKeyProviders:AwsKms:Region"] = "us-west-2",
            ["SecretProtection:RemoteKeyProviders:AwsKms:TagPrefix"] = "my-app",
        }
    )
    .Build();
var services = new ServiceCollection();
services.AddSecretsLibrary().AddAwsKmsRemoteKeyProvider(configuration);
```

`AddAwsKmsRemoteKeyProviderIfConfigured(configuration)` registers the provider only when that section exists.
`Region` is the AWS region in which the provider creates and lists keys. `TagPrefix` names the application that owns
the keys, and is required when `Region` is set: 1 to 32 lowercase letters and digits in groups separated by single
hyphens, beginning with a letter, and not `aws`. The provider lists only the keys whose tags carry the prefix, so two
applications in one region never list each other's keys.

## Supported algorithms

The provider holds keys for these JWA algorithms. Key is the key type, and Operation is what the key does.

| Algorithm | Key | Operation |
| --- | --- | --- |
| `RS256`, `RS384`, `RS512` | RSA, 2048, 3072 or 4096 bits | Sign, PKCS #1 v1.5 |
| `PS256`, `PS384`, `PS512` | RSA, 2048, 3072 or 4096 bits | Sign, PSS |
| `ES256` | `P-256` | Sign |
| `ES384` | `P-384` | Sign |
| `ES512` | `P-521` | Sign |
| `RSA-OAEP`, `RSA-OAEP-256` | RSA, 2048, 3072 or 4096 bits | Decrypt a content key |
| `ECDH-ES` | `P-256`, `P-384` or `P-521` | Agree a shared secret |
| `ECDH-ES+A128KW` | `P-256`, `P-384` or `P-521` | Agree a shared secret |
| `ECDH-ES+A192KW` | `P-256`, `P-384` or `P-521` | Agree a shared secret |
| `ECDH-ES+A256KW` | `P-256`, `P-384` or `P-521` | Agree a shared secret |
| `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | ML-DSA of the same parameter set | Sign |
| `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` | ML-KEM of the same parameter set | Decapsulate a shared secret |

An ML-DSA key signs the message representative μ that it computes on the host, so a signing input may be longer than
the 4096 bytes AWS KMS signs of a whole message.

## Permissions

The host's identity needs only the permissions of the calls it makes:

- to create a key: `kms:CreateKey` and `kms:TagResource`;
- to use a key: `kms:GetPublicKey`, `kms:Sign`, `kms:Decrypt`, `kms:DeriveSharedSecret` and, for an ML-KEM key,
  `kms:Decapsulate`;
- to destroy a key: `kms:ScheduleKeyDeletion` and `kms:DescribeKey`;
- to list keys: `kms:ListKeys`, `kms:ListResourceTags` and `kms:DescribeKey`;
- to retag a key: `kms:TagResource`;
- to wrap and unwrap a key through `AddAwsKmsRemoteKeyWrapper`: `kms:Encrypt` and `kms:Decrypt`.

A call whose request names a `RemoteKeyAccess` assumes the IAM role that the access names, with its binding as the
external ID, and the role needs these permissions in place of the host's identity. The host's identity then needs
`sts:AssumeRole` on that role, whose trust policy names the host and requires the external ID.

Grant `kms:ScheduleKeyDeletion` with an IAM policy condition on the `<TagPrefix>:deployment` resource tag, so the
identity destroys only its own deployment's keys, and limit `kms:TagResource` with conditions on the tags it may write,
since a tag it writes can widen that grant.

## Documentation

- [Use AWS KMS](https://secrets.ncode.io/guides/use-aws-kms/): every option, the keys the provider creates and how it
  destroys them, and a key read from AWS KMS that signs.
- [Use a key management service](https://secrets.ncode.io/guides/use-a-key-management-service/): choose a provider
  and register it.
- [Remote keys](https://secrets.ncode.io/concepts/remote-keys/): how a provider, its algorithms and the resolver that
  reads a key fit together.
- [Trace and measure remote key calls](https://secrets.ncode.io/guides/trace-remote-key-calls/): the traces and
  metrics of each call to the service.

## Related packages

- [NCode.Secrets](https://www.nuget.org/packages/NCode.Secrets/): the library this package extends, which creates,
  loads and resolves keys.
- [NCode.Secrets.AzureKeyVault](https://www.nuget.org/packages/NCode.Secrets.AzureKeyVault/),
  [NCode.Secrets.GoogleCloudKms](https://www.nuget.org/packages/NCode.Secrets.GoogleCloudKms/) and
  [NCode.Secrets.KeyRing](https://www.nuget.org/packages/NCode.Secrets.KeyRing/): the same for Azure Key Vault, Google
  Cloud KMS and a TPM or an HSM.

## Versioning and license

The public API follows [Semantic Versioning](https://semver.org/) from 1.0.0, and the
[release notes](https://github.com/NCodeGroup/Secrets/releases) list each version's changes.
NCode.Secrets is licensed under the
[Apache License 2.0](https://github.com/NCodeGroup/Secrets/blob/main/LICENSE.txt). Report a bug or ask for a feature
in [the issues](https://github.com/NCodeGroup/Secrets/issues), and a vulnerability privately as
[SECURITY.md](https://github.com/NCodeGroup/Secrets/blob/main/SECURITY.md) says.
