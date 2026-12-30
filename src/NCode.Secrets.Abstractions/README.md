<!-- template:package-header -->
# NCode.Secrets.Abstractions

[![CI](https://github.com/NCodeGroup/Secrets/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Secrets/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FSecrets%2Fmain%2Fsrc%2FNCode.Secrets.Abstractions%2FNCode.Secrets.Abstractions.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Secrets.Abstractions#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-secrets.ncode.io-512BD4)](https://secrets.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Secrets)](https://github.com/NCodeGroup/Secrets/blob/main/LICENSE.txt)
<!-- /template:package-header -->

[![NuGet version](https://img.shields.io/nuget/v/NCode.Secrets.Abstractions?logo=nuget)](https://www.nuget.org/packages/NCode.Secrets.Abstractions/) [![NuGet downloads](https://img.shields.io/nuget/dt/NCode.Secrets.Abstractions?logo=nuget)](https://www.nuget.org/packages/NCode.Secrets.Abstractions/)

**The interfaces and key classes of NCode.Secrets, for a library that uses keys without depending on their
implementation.** Reference this package from code that finds keys and signs, verifies, encrypts or decrypts with them.
The application that hosts that code adds [NCode.Secrets](https://www.nuget.org/packages/NCode.Secrets/), whose
`AddSecretsLibrary()` registers the implementations.

## Installation

```shell
dotnet add package NCode.Secrets.Abstractions
```

## Quick start

A library takes an `ISecretKeyCollectionProvider`, such as through its constructor, finds the elliptic-curve key
`signing-2027` by its id and signs `data` with it. The provider holds the keys the application adds, such as the ones
`AddConfiguredSecretKeys()` loads from configuration, and `ExportECDsa()` returns the key as a .NET `ECDsa`, to
dispose once it has signed.

```csharp
using System.Security.Cryptography;
using NCode.Secrets.Collections;
using NCode.Secrets.Keys;

byte[]? signature = null;
var keys = keyProvider.Collection;
if (keys.TryGetByKeyId("signing-2027", out var key) && key is EccSecretKey eccKey)
{
    using var signer = eccKey.ExportECDsa();
    signature = signer.SignData(data, HashAlgorithmName.SHA256);
}
```

## What it holds

- **Keys.** `SecretKey`, the base of every key, with its id, use, algorithm and the dates it activates, retires and
  expires, and its kinds: `SymmetricSecretKey`, `RsaSecretKey` and `EccSecretKey`, and the post-quantum
  `AkpSecretKey` (ML-DSA), `SlhDsaSecretKey` (SLH-DSA), `CompositeMlDsaSecretKey` (composite ML-DSA) and
  `MlKemSecretKey` (ML-KEM). `RentPrivateKey` leases a symmetric key's bytes in a sensitive buffer that disposing the
  lease zeroes.
- **Collections.** `ISecretKeyCollection`, which finds a key by its id, and `ISecretKeyCollectionProvider`, which
  gives the application's current collection of keys. `SecretKeyCriteria` and the rules that choose keys by it:
  `Matches` judges one key, `Match`, `GetActive` and `GetValid` filter a sequence of keys, and `TryGetCurrent`
  picks the key that signs now.
- **Creating keys.** `ISecretKeyFactory`, which creates a key from a .NET key such as an `RSA`, `ECDsa` or `MLDsa`,
  from PEM, from a certificate or from a public key, and the parameters that generate or import a key.
- **Private material in memory.** `ISecretKeyMaterialProtector`, which keeps a key's private material encrypted in
  memory, and `SecretKeyMaterialProtectorExtensions`, which protects a key's material, unprotects it into a
  sensitive buffer that is zeroed after use and imports a PKCS#8 private key from its protected form.
- **Key types.** `ISecretKeyTypeCatalog` and `ISecretKeyTypeDescriptor`, which describe each type of key,
  `IEccCurveCatalog`, which lists the supported elliptic curves, `MlDsaParameterSets`, `MlKemParameterSets` and
  `SlhDsaParameterSets`, which list the post-quantum parameter sets, and `SecretKeyTypes` and `SecretKeyUses`, the
  names of the key types and uses.
- **Keys in a key management service.** `IRemoteSecretKey`, a key whose private half a service holds,
  `IRemoteKeyResolver`, which finds a provider's row for an algorithm and reads a key the service holds, and
  `IRemoteKeyServiceCatalog`, which finds each contract of a service by its type, `IRemoteKeyService` with the contract
  of each operation it has, `RemoteKeyContract`, which declares a contract of your own,
  `IRemoteKeyWrapper`, which wraps and unwraps a key of your own under a key the service holds, and
  `IRemoteKeyDescriptorSource`, which a provider for a service of your own implements.

## Documentation

The [documentation site](https://secrets.ncode.io/) explains each contract:

- [The key model](https://secrets.ncode.io/concepts/keys/): what a key holds, its kinds and how keys are created.
- [Collections and the current key](https://secrets.ncode.io/concepts/collections/): find a key by its id, and pick
  the key that signs now.
- [Active and validity windows](https://secrets.ncode.io/concepts/lifecycle/): when a key signs and encrypts, and when
  it still verifies and decrypts.
- [Private material in memory](https://secrets.ncode.io/concepts/protected-material/): how a key's private material
  stays encrypted between operations.
- [Key types](https://secrets.ncode.io/concepts/key-types/) and
  [Extend the key model](https://secrets.ncode.io/guides/extend-the-model/): add a type of key of your own.
- [Remote keys](https://secrets.ncode.io/concepts/remote-keys/) and
  [Write a remote key provider](https://secrets.ncode.io/guides/write-a-remote-key-provider/): reach a key management
  service of your own.
- [API reference](https://secrets.ncode.io/reference/api/): a page for every public type of each package, from its
  code and documentation comments, with the page that explains it.

## Related packages

- [NCode.Secrets](https://www.nuget.org/packages/NCode.Secrets/): the implementation, which an application adds to
  create, load and protect its keys.
- [NCode.Jose.Abstractions](https://www.nuget.org/packages/NCode.Jose.Abstractions/): the JSON Web Key form of each
  key, which reads and writes the public key material this package imports and exports.

## Versioning and license

The public API follows [Semantic Versioning](https://semver.org/) from 1.0.0, and the
[release notes](https://github.com/NCodeGroup/Secrets/releases) list each version's changes.
NCode.Secrets is licensed under the
[Apache License 2.0](https://github.com/NCodeGroup/Secrets/blob/main/LICENSE.txt). Report a bug or ask for a feature
in [the issues](https://github.com/NCodeGroup/Secrets/issues), and a vulnerability privately as
[SECURITY.md](https://github.com/NCodeGroup/Secrets/blob/main/SECURITY.md) says.
