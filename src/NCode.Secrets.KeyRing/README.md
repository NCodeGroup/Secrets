<!-- template:package-header -->
# NCode.Secrets.KeyRing

[![CI](https://github.com/NCodeGroup/Secrets/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Secrets/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FSecrets%2Fmain%2Fsrc%2FNCode.Secrets.KeyRing%2FNCode.Secrets.KeyRing.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Secrets.KeyRing#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-secrets.ncode.io-512BD4)](https://secrets.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Secrets)](https://github.com/NCodeGroup/Secrets/blob/main/LICENSE.txt)
<!-- /template:package-header -->

[![NuGet version](https://img.shields.io/nuget/v/NCode.Secrets.KeyRing?logo=nuget)](https://www.nuget.org/packages/NCode.Secrets.KeyRing/) [![NuGet downloads](https://img.shields.io/nuget/dt/NCode.Secrets.KeyRing?logo=nuget)](https://www.nuget.org/packages/NCode.Secrets.KeyRing/)

**Keep your NCode.Secrets keys in a TPM or a hardware security module.** The provider signs, decrypts and agrees keys
with RSA and elliptic-curve keys that the key stores of the operating system hold, Windows CNG key storage providers
and OpenSSL providers, so your application never holds their private halves. In your code, such a key is the same RSA
or elliptic-curve key as one held in memory. The package uses .NET's own `RSA`, `ECDsa` and `ECDiffieHellman` types and
has no dependency of its own. An operator provisions each key: the provider creates, lists, retags and destroys none.

## Installation

```shell
dotnet add package NCode.Secrets.KeyRing
```

## Quick start

Name each key store in the configuration. A store is a name and the provider that reaches it, such as a TPM through the
`tpm2` OpenSSL provider:

```json
{
  "SecretProtection": {
    "RemoteKeyProviders": {
      "KeyRing": {
        "Stores": {
          "tpm": {
            "Provider": "tpm2",
            "KeyUriTemplate": "handle:{key}"
          }
        }
      }
    }
  }
}
```

Register the provider on the builder that `AddSecretsLibrary()` returns. It binds the
`SecretProtection:RemoteKeyProviders:KeyRing` section of the configuration strictly, so an unknown setting is an error,
and the host validates it as it starts:

```csharp
using NCode.Secrets;
using NCode.Secrets.KeyRing;

services.AddSecretsLibrary().AddKeyRingRemoteKeyProvider(configuration);
```

A key identifier is `<store>/<key>`, so the TPM handle `0x81000001` is `tpm/0x81000001`. On Linux, `KeyUriTemplate` is
the OpenSSL provider's key URI with one `{key}` that the key's name replaces. On Windows, `Provider` names a key storage
provider, such as `Microsoft Software Key Storage Provider`, and the key's CNG name is the key. No setting holds a PIN,
and a key's name can't add one: on Linux the provider percent-encodes the name as one component of the URI. A PIN comes
from `pin-source` in the template or from the module's own login.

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

A device serves a subset of these rows. The provider holds no post-quantum key.

## Documentation

- [Use a key ring](https://secrets.ncode.io/guides/use-a-key-ring/): every option, the stores of the operating system
  and what each serves, and a key read from a TPM that signs.
- [Remote keys](https://secrets.ncode.io/concepts/remote-keys/): how a provider, its algorithms and the resolver that
  reads a key fit together.

## Related packages

- [NCode.Secrets](https://www.nuget.org/packages/NCode.Secrets/): the library this package extends, which creates,
  loads and resolves keys.
- [NCode.Secrets.AwsKms](https://www.nuget.org/packages/NCode.Secrets.AwsKms/),
  [NCode.Secrets.AzureKeyVault](https://www.nuget.org/packages/NCode.Secrets.AzureKeyVault/) and
  [NCode.Secrets.GoogleCloudKms](https://www.nuget.org/packages/NCode.Secrets.GoogleCloudKms/): the same for AWS KMS,
  Azure Key Vault and Google Cloud KMS.

## Versioning and license

The public API follows [Semantic Versioning](https://semver.org/) from 1.0.0, and the
[release notes](https://github.com/NCodeGroup/Secrets/releases) list each version's changes.
NCode.Secrets is licensed under the
[Apache License 2.0](https://github.com/NCodeGroup/Secrets/blob/main/LICENSE.txt). Report a bug or ask for a feature
in [the issues](https://github.com/NCodeGroup/Secrets/issues), and a vulnerability privately as
[SECURITY.md](https://github.com/NCodeGroup/Secrets/blob/main/SECURITY.md) says.
