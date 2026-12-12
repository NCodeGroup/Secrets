<!-- template:readme-header -->
<p align="center">
  <img src="NCodeGroup.png" alt="NCode Group" width="96" height="96">
</p>

<h1 align="center">NCode.Secrets</h1>

<p align="center">
  Every cryptographic key a .NET application uses, behind one API: RSA, elliptic-curve, symmetric and post-quantum (ML-DSA, SLH-DSA, ML-KEM) keys. Generate them, import them or load them from configuration, rotate them by date, and keep their private material encrypted in memory or in AWS KMS, Azure Key Vault, Google Cloud KMS or a key management service of your own.
</p>

<p align="center">
  <a href="https://www.nuget.org/packages/NCode.Secrets/"><img alt="NuGet version" src="https://img.shields.io/nuget/v/NCode.Secrets?logo=nuget"></a>
  <a href="https://www.nuget.org/packages/NCode.Secrets/"><img alt="NuGet downloads" src="https://img.shields.io/nuget/dt/NCode.Secrets?logo=nuget"></a>
  <a href="https://github.com/NCodeGroup/Secrets/actions/workflows/ci.yml?query=branch%3Amain"><img alt="CI" src="https://github.com/NCodeGroup/Secrets/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://www.nuget.org/packages/NCode.Secrets#supportedframeworks-body-tab"><img alt="Target framework" src="https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FSecrets%2Fmain%2Fsrc%2FNCode.Secrets%2FNCode.Secrets.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4"></a>
  <a href="https://secrets.ncode.io/"><img alt="Documentation" src="https://img.shields.io/badge/docs-secrets.ncode.io-512BD4"></a>
  <a href="LICENSE.txt"><img alt="License" src="https://img.shields.io/github/license/NCodeGroup/Secrets"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/NCodeGroup/Secrets"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/NCodeGroup/Secrets/badge"></a>
  <a href="https://www.bestpractices.dev/projects/18038"><img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/18038/badge"></a>
</p>
<!-- /template:readme-header -->

<p align="center">
  <a href="https://secrets.ncode.io/concepts/post-quantum-keys/"><img alt="Post-quantum: ML-DSA, ML-KEM, SLH-DSA" src="https://img.shields.io/badge/post--quantum-ML--DSA%20%C2%B7%20ML--KEM%20%C2%B7%20SLH--DSA-2ea44f"></a>
</p>

NCode.Secrets gives a .NET application one API for every cryptographic key it uses: RSA, elliptic-curve and symmetric
keys, and post-quantum keys that sign with ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) or exchange keys with ML-KEM
(FIPS 203).

- **Get keys any way.** Generate them, import them from PEM, PKCS#8, PKCS#12 or a certificate, or load them from
  configuration and reload them when it changes.
- **Rotate them by date.** Each key has an active window and a validity window, and the library picks the current key.
- **Keep them where you choose.** Hold a key in memory with its private material encrypted, or in AWS KMS, Azure Key
  Vault or Google Cloud KMS, whichever supports its type, where its private half never leaves the service.
- **Extend it.** Add a key management service of your own with one provider and one descriptor source, or a key type of
  your own.

Post-quantum keys matter now: data recorded today can be decrypted once a quantum computer breaks RSA and elliptic-curve
keys, and NIST deprecates those algorithms after 2030 and disallows them after 2035
([NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)).

Outside issues and pull requests are welcome: [CONTRIBUTING.md](CONTRIBUTING.md) says how to propose a change.

## Installation

Add the package to a project:

```shell
dotnet add package NCode.Secrets
```

To hold keys in a key management service, add its provider's package too: `NCode.Secrets.AwsKms`,
`NCode.Secrets.AzureKeyVault` or `NCode.Secrets.GoogleCloudKms`, such as:

```shell
dotnet add package NCode.Secrets.AwsKms
```

## Quick start

`AddSecretsLibrary()` registers the library's services. This program registers them, creates a post-quantum signing key,
ML-DSA-65, through `ISecretKeyFactory`, signs and verifies with it, and prints the key's public half. The key's private
material stays encrypted in memory.

```csharp
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

var services = new ServiceCollection();
services.AddSecretsLibrary();
await using var provider = services.BuildServiceProvider();
var factory = provider.GetRequiredService<ISecretKeyFactory>();

// Create a post-quantum signing key, ML-DSA-65. Its private material is encrypted in memory from here on.
AkpSecretKey signingKey;
using (var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65))
{
    signingKey = factory.CreateAkp(
        new KeyMetadata { KeyId = "signing-2027", Use = "sig" },
        mlDsa
    );
}

// Sign and verify: the BCL key holds the plaintext only until it is disposed.
var data = "Hello, NCode.Secrets"u8.ToArray();
byte[] signature;
bool valid;
using (var signer = signingKey.ExportMLDsa())
{
    signature = signer.SignData(data);
    valid = signer.VerifyData(data, signature);
}

Console.WriteLine(
    $"{signingKey.Metadata.KeyId}: {signingKey.AlgorithmName}, valid: {valid}"
);
var publicKeyPem = signingKey.ExportSubjectPublicKeyInfoPem();
Console.WriteLine(publicKeyPem);
```

ML-DSA runs on Linux with OpenSSL 3.5 or later and on Windows 11 24H2 or later and Windows Server 2025 with the
November 2025 update; elsewhere `MLDsa.GenerateKey` throws a `PlatformNotSupportedException`.

## Usage

The [documentation site](https://secrets.ncode.io/) explains the whole library: post-quantum keys, the key model and
its kinds of key, private material encrypted in memory, key types, the active and validity windows, and key
collections, then a guide for each task.

### Post-quantum keys

- [Post-quantum keys](https://secrets.ncode.io/concepts/post-quantum-keys/): which one fits each job, what each costs
  in bytes, where each runs and what the library leaves out.
- [Move to post-quantum keys](https://secrets.ncode.io/guides/move-to-post-quantum-keys/): move a signing key from RSA
  or an elliptic curve to ML-DSA through the key rotation the library has.
- [Generate a key](https://secrets.ncode.io/guides/generate-a-key/), a post-quantum one among them.

### Keys in a key management service

- [Remote keys](https://secrets.ncode.io/concepts/remote-keys/): a key whose private half stays in the service, and
  the providers, rows and resolver behind it.
- [Use a key management service](https://secrets.ncode.io/guides/use-a-key-management-service/), then its provider's
  page: [AWS KMS](https://secrets.ncode.io/guides/use-aws-kms/),
  [Azure Key Vault and Managed HSM](https://secrets.ncode.io/guides/use-azure-key-vault/) or
  [Google Cloud KMS](https://secrets.ncode.io/guides/use-google-cloud-kms/).
- [Write a remote key provider](https://secrets.ncode.io/guides/write-a-remote-key-provider/) for a key management
  service of your own.
- [Trace and measure remote key calls](https://secrets.ncode.io/guides/trace-remote-key-calls/);
  [docs/metrics.md](docs/metrics.md) lists every metric and span.

### Every kind of key

- [Import a key](https://secrets.ncode.io/guides/import-a-key/) from PEM, from PKCS#8 with or without a password,
  from PKCS#12 or from a certificate.
- [Compare and pin public keys](https://secrets.ncode.io/guides/compare-public-keys/).
- [Rotate keys](https://secrets.ncode.io/guides/rotate-keys/) through their active and validity windows.
- [Load keys from configuration](https://secrets.ncode.io/guides/load-keys-from-configuration/) and reload them on
  change.
- [Extend the key model](https://secrets.ncode.io/guides/extend-the-model/) with a key type of your own.

[What it protects](https://secrets.ncode.io/security/what-it-protects/) says what the encryption in memory guards
against and what it doesn't.

## Development

The quickest way to start is the dev container: open the repository in a GitHub Codespace, or in VS Code with the Dev Containers extension, and [.devcontainer/devcontainer.json](.devcontainer/devcontainer.json) installs PowerShell 7 and the project's tools and packages, so the commands below run as they are. [CONTRIBUTING.md](CONTRIBUTING.md) says what to install without it.

Run from the repository root in PowerShell 7.6 or later:

| Task | Command |
|---|---|
| Build | `dotnet build` |
| Test | `dotnet test` |

Most changes here are planned and executed with coding agents, as
[CONTRIBUTING.md](CONTRIBUTING.md#ai-assisted-work) says.

## Project

<!-- template:readme-project -->
- [Documentation site](https://secrets.ncode.io/): the guides and the API reference.
- [Issues](https://github.com/NCodeGroup/Secrets/issues): report a bug or ask for a feature.
- [CONTRIBUTING.md](CONTRIBUTING.md): how to set up, build, test and propose a change.
- [SECURITY.md](SECURITY.md): how to report a vulnerability privately.
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [GOVERNANCE.md](GOVERNANCE.md) and [ROADMAP.md](ROADMAP.md): how we work together, who decides, and where the project is going.
- [docs/architecture.md](docs/architecture.md) and [docs/assurance-case.md](docs/assurance-case.md): how the project is built, and why it meets its security requirements.
- [docs/decisions/](docs/decisions/README.md): the decisions behind the design, the project's and the template's.
- [docs/replies.md](docs/replies.md): the replies the maintainers post to people outside the project.
- `CHANGELOG.md`: in the Keep a Changelog format, what the product does until its first stable release, and what changed in each release from then on. The first plan creates it.
- [LICENSE.txt](LICENSE.txt): the license.
<!-- /template:readme-project -->

## License

NCode.Secrets is licensed under the [Apache License 2.0](LICENSE.txt).
