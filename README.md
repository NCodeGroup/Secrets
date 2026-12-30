<!-- template:readme-header -->
<p align="center">
  <img src="NCodeGroup.png" alt="NCode Group" width="96" height="96">
</p>

<h1 align="center">NCode.Secrets</h1>

<p align="center">
  Every cryptographic key a .NET application uses, behind one API: RSA, elliptic-curve, symmetric and post-quantum (ML-DSA, SLH-DSA, ML-KEM) keys. Generate them, import them or load them from configuration, rotate them by date, and keep their private material encrypted in memory, in AWS KMS, Azure Key Vault or Google Cloud KMS, in a TPM or a hardware security module, or in a key management service of your own.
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

**One API for every cryptographic key your .NET application uses.** RSA, elliptic-curve, symmetric and post-quantum
keys: generate them, import them or load them from configuration, rotate them by date, and keep their private material
encrypted in memory, in a cloud key management service such as AWS KMS, Azure Key Vault or Google Cloud KMS, or in a
TPM or a hardware security module.

- **Ready for post-quantum cryptography.** Sign with ML-DSA or SLH-DSA and exchange keys with ML-KEM, NIST's
  post-quantum standards (FIPS 204, 205 and 203), next to the RSA and elliptic-curve keys you use today. NIST
  deprecates RSA and elliptic-curve keys after 2030 and disallows them after 2035
  ([NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)).
- **Private keys stay encrypted in memory.** Each key's private material is held as AES-256-GCM ciphertext under a
  random key made once per process, and is decrypted only for the operation that needs it. A memory dump, a crash
  report or a swap file holds ciphertext, not your keys.
- **Keys from anywhere.** Generate a key in one call, import one from PEM, PKCS#8 (with or without a password),
  PKCS#12 (`.pfx`) or a certificate, or list your keys in `appsettings.json` and have them reload when it changes.
- **Key rotation built in.** Give each key the date it starts signing, the date it stops signing and the date it
  expires. The library picks the current signing key, and every key that may still verify.
- **The same code for local, cloud and hardware keys.** A key held in AWS KMS, Azure Key Vault, Google Cloud KMS, a
  TPM or a hardware security module is the same RSA, elliptic-curve or post-quantum key in your code, and its
  private half never leaves the service or the device. A key management service of your own plugs in the same way.
- **No secrets in telemetry or errors.** Traces and metrics never carry key material, signatures or plaintexts, and
  the error for a bad configured key names the entry, never its material or password.
- **Made for dependency injection.** One call, `services.AddSecretsLibrary()`, registers everything.

## Installation

```shell
dotnet add package NCode.Secrets
```

To keep keys in a cloud key management service, a TPM or a hardware security module, add its package too:
`NCode.Secrets.AwsKms`, `NCode.Secrets.AzureKeyVault`, `NCode.Secrets.GoogleCloudKms` or
`NCode.Secrets.KeyRing`, such as:

```shell
dotnet add package NCode.Secrets.AwsKms
```

## Quick start

This program registers the library's services, creates a post-quantum signing key (ML-DSA-65), signs and verifies a
message with it, and prints the key's public half. Between operations, the key's private material stays encrypted in
memory. ML-DSA needs Linux with OpenSSL 3.5 or later or a recent Windows, as [Supported keys](#supported-keys) says.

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

## Usage

### Supported keys

| Key | What it's for | Class |
| --- | --- | --- |
| Symmetric | A shared secret, such as an HMAC key for HS256 | `SymmetricSecretKey` |
| RSA | Signatures and encryption | `RsaSecretKey` |
| Elliptic curve (P-256, P-384, P-521) | ECDSA signatures and ECDH key agreement | `EccSecretKey` |
| ML-DSA (FIPS 204) | Post-quantum signatures | `AkpSecretKey` |
| SLH-DSA (FIPS 205) | Post-quantum hash-based signatures, for keys that must hold for decades | `SlhDsaSecretKey` |
| Composite ML-DSA (RFC 10073) | Signing with ML-DSA and RSA, ECDSA or EdDSA at once, so a forger must break both | `CompositeMlDsaSecretKey` |
| ML-KEM (FIPS 203) | Post-quantum key exchange | `MlKemSecretKey` |

.NET runs the post-quantum algorithms through the operating system's cryptography:

- **Linux with OpenSSL 3.5 or later:** ML-DSA, ML-KEM and SLH-DSA.
- **Windows 11 24H2 or later and Windows Server 2025, with the November 2025 update:** ML-DSA and ML-KEM.
- **macOS:** none of the three.

Where the platform lacks an algorithm, its key throws a `PlatformNotSupportedException`.

### Load keys from configuration

List your keys under `SecretProtection:Keys`. Each entry has a key id, its use and algorithm, the dates it activates,
retires and expires, and one source of material: a PEM file (encrypted when a `Password` is set), a PKCS#12 file,
base64url symmetric key bytes, or a key in a cloud key management service.

```json
{
  "SecretProtection": {
    "Keys": [
      {
        "KeyId": "signing-2027",
        "Use": "sig",
        "Algorithm": "ES256",
        "ActivatesWhen": "2027-01-01T00:00:00Z",
        "RetiresWhen": "2028-01-01T00:00:00Z",
        "ExpiresWhen": "2028-02-01T00:00:00Z",
        "PemFile": "keys/signing-2027.pem"
      }
    ]
  }
}
```

Then add them in a host built with `Host.CreateApplicationBuilder`. The keys load as the host starts, so a bad entry
fails the start instead of the first request, and they reload whenever the configuration changes:

```csharp
builder.Services.AddSecretsLibrary().AddConfiguredSecretKeys(builder.Configuration);

using var host = builder.Build();
await host.StartAsync();

var keys = host.Services.GetRequiredService<ISecretKeyCollectionProvider>().Collection;
var found = keys.TryGetByKeyId("signing-2027", out var signingKey);
```

### Keep keys in a key management service or a TPM

A key management service (KMS), a TPM or a hardware security module holds a key's private half and signs or decrypts
with it on request. Add the package for yours, and the key works like any other in your code:

| Package | Service | Keys it holds |
| --- | --- | --- |
| [NCode.Secrets.AwsKms](https://www.nuget.org/packages/NCode.Secrets.AwsKms/) | AWS KMS | RSA, elliptic-curve, ML-DSA, ML-KEM |
| [NCode.Secrets.AzureKeyVault](https://www.nuget.org/packages/NCode.Secrets.AzureKeyVault/) | Azure Key Vault and Managed HSM | RSA, elliptic-curve |
| [NCode.Secrets.GoogleCloudKms](https://www.nuget.org/packages/NCode.Secrets.GoogleCloudKms/) | Google Cloud KMS | RSA, elliptic-curve, ML-DSA, SLH-DSA, ML-KEM |
| [NCode.Secrets.KeyRing](https://www.nuget.org/packages/NCode.Secrets.KeyRing/) | A TPM or a hardware security module, through the key stores of the operating system | RSA, elliptic-curve |

The key ring signs, decrypts and agrees keys through the key stores of the operating system, Windows CNG key storage
providers and OpenSSL providers, with no dependency of its own. An operator provisions each key there first.

[Write a remote key provider](https://secrets.ncode.io/guides/write-a-remote-key-provider/) shows how to add a service
of your own, and [Trace and measure remote key calls](https://secrets.ncode.io/guides/trace-remote-key-calls/) shows
the traces and metrics those calls emit; [docs/metrics.md](docs/metrics.md) lists every metric and span.

### Guides

The [documentation site](https://secrets.ncode.io/) has a guide for each task:

- [Quick start](https://secrets.ncode.io/start/quick-start/): sign with a post-quantum key, then with a P-256 key,
  and verify with a key made from its public half.
- [Post-quantum keys](https://secrets.ncode.io/concepts/post-quantum-keys/): which key fits each job, how large its
  keys and signatures are, and where it runs.
- [Move to post-quantum keys](https://secrets.ncode.io/guides/move-to-post-quantum-keys/): move a signing key from
  RSA or an elliptic curve to ML-DSA.
- [Generate a key](https://secrets.ncode.io/guides/generate-a-key/) and
  [import a key](https://secrets.ncode.io/guides/import-a-key/) from PEM, PKCS#8, PKCS#12 or a certificate.
- [Compare and pin public keys](https://secrets.ncode.io/guides/compare-public-keys/).
- [Rotate keys](https://secrets.ncode.io/guides/rotate-keys/) by the dates each key activates, retires and expires.
- [Load keys from configuration](https://secrets.ncode.io/guides/load-keys-from-configuration/): every setting of an
  entry, and what happens when one is wrong.
- [Use a key management service](https://secrets.ncode.io/guides/use-a-key-management-service/), with a page for
  [AWS KMS](https://secrets.ncode.io/guides/use-aws-kms/),
  [Azure Key Vault](https://secrets.ncode.io/guides/use-azure-key-vault/) and
  [Google Cloud KMS](https://secrets.ncode.io/guides/use-google-cloud-kms/).
- [Use a key ring](https://secrets.ncode.io/guides/use-a-key-ring/): keys in a TPM or an HSM, through Windows CNG key
  storage providers and OpenSSL providers.
- [Wrap a key](https://secrets.ncode.io/guides/wrap-a-key/) of your own under a key that AWS KMS, Azure Key Vault or
  Google Cloud KMS holds.
- [Extend the key model](https://secrets.ncode.io/guides/extend-the-model/) with a key type of your own.
- [What it protects](https://secrets.ncode.io/security/what-it-protects/): what the encryption in memory guards
  against, and what it leaves to your application.
- [API reference](https://secrets.ncode.io/reference/api/): a page for every public type of each package, from its
  code and documentation comments, with the page that explains it.

### Related packages

- [NCode.Secrets.Abstractions](https://www.nuget.org/packages/NCode.Secrets.Abstractions/): the interfaces and key
  classes `NCode.Secrets` implements, for a library that only consumes keys.
- [NCode.Jose](https://www.nuget.org/packages/NCode.Jose/): JSON Web Keys for these keys, registered with
  `AddJoseLibrary()` on the same builder.

## Development

Issues and pull requests from outside the project are welcome: [CONTRIBUTING.md](CONTRIBUTING.md) says how to propose
a change.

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
- [CHANGELOG.md](CHANGELOG.md): in the Keep a Changelog format, what changed in each release.
- [LICENSE.txt](LICENSE.txt): the license.
<!-- /template:readme-project -->

## License

NCode.Secrets is licensed under the [Apache License 2.0](LICENSE.txt).
