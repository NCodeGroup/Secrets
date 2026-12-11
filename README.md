<!-- template:readme-header -->
<p align="center">
  <img src="NCodeGroup.png" alt="NCode Group" width="96" height="96">
</p>

<h1 align="center">NCode.Secrets</h1>

<p align="center">
  A .NET key model whose private key material stays encrypted in memory: RSA, elliptic-curve, ML-DSA, ML-KEM, SLH-DSA and symmetric keys, key types, key collections, and keys held in AWS KMS, Azure Key Vault and Google Cloud KMS.
</p>

<p align="center">
  <a href="https://www.nuget.org/packages/NCode.Secrets/"><img alt="NuGet version" src="https://img.shields.io/nuget/v/NCode.Secrets?logo=nuget"></a>
  <a href="https://www.nuget.org/packages/NCode.Secrets/"><img alt="NuGet downloads" src="https://img.shields.io/nuget/dt/NCode.Secrets?logo=nuget"></a>
  <a href="https://github.com/NCodeGroup/Secrets/actions/workflows/ci.yml?query=branch%3Amain"><img alt="CI" src="https://github.com/NCodeGroup/Secrets/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://www.nuget.org/packages/NCode.Secrets#supportedframeworks-body-tab"><img alt="Target framework" src="https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FSecrets%2Fmain%2Fsrc%2FNCode.Secrets%2FNCode.Secrets.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4"></a>
  <a href="https://secrets.ncode.io/"><img alt="Documentation" src="https://img.shields.io/badge/docs-secrets.ncode.io-512BD4"></a>
  <a href="LICENSE.txt"><img alt="License" src="https://img.shields.io/github/license/NCodeGroup/Secrets"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/NCodeGroup/Secrets"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/NCodeGroup/Secrets/badge"></a>
</p>
<!-- /template:readme-header -->

Outside issues and pull requests are welcome: [CONTRIBUTING.md](CONTRIBUTING.md) says how to propose a change.

## Installation

Add the package to a project:

```shell
dotnet add package NCode.Secrets
```

## Quick start

`AddSecretsLibrary()` registers the key model. This program registers it, creates an RSA key through
`ISecretKeyFactory` and prints the key's public half. The key's private material stays encrypted in memory.

```csharp
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

var services = new ServiceCollection();
services.AddSecretsLibrary();

using var provider = services.BuildServiceProvider();
var factory = provider.GetRequiredService<ISecretKeyFactory>();

using var rsa = RSA.Create(2048);
var key = factory.CreateRsa(new KeyMetadata { KeyId = "signing-2026", Use = "sig" }, rsa);

Console.WriteLine($"{key.Metadata.KeyId}: {key.KeySizeBits}-bit {key.KeyType}");
Console.WriteLine(key.ExportSubjectPublicKeyInfoPem());
```

## Usage

### Import a key

`ISecretKeyFactory` creates a key from key material you already hold: `CreateRsaPem`, `CreateEccPem` and `CreateAkpPem`
take a PEM private key, `CreateRsaPkcs8`, `CreateEccPkcs8` and `CreateAkpPkcs8` take PKCS#8, `Create` takes a
certificate or a certificate chain, and `CreateSymmetric` takes a symmetric key. `CreateRsaSpki`, `CreateEccSpki` and
`CreateAkpSpki` take only a public key, which makes a key that verifies and never signs.

```csharp
var key = factory.CreateRsaPem(
    new KeyMetadata { KeyId = "partner-2026", Use = "sig" },
    File.ReadAllText("partner-private-key.pem"));
```

A key file protected by a password imports with its password, which the factory takes as a `ReadOnlySpan<char>`:
`CreateRsaEncryptedPem`, `CreateEccEncryptedPem` and `CreateAkpEncryptedPem` take an encrypted PKCS#8 PEM,
`CreateRsaEncryptedPkcs8`, `CreateEccEncryptedPkcs8` and `CreateAkpEncryptedPkcs8` its DER, and `CreatePkcs12` a
PKCS#12 (`.pfx`) file, whose other certificates become the key's issuers. `CreatePem`, `CreatePkcs8`,
`CreateEncryptedPem` and `CreateEncryptedPkcs8` read the key's family from its PEM label or PKCS#8 algorithm
identifier, for a caller that doesn't know it
([ADR-1596](docs/decisions/1596-a-protected-key-is-imported-through-the-key-factory-and-its-family-is-read-from-its-pem-label-or-pkcs8-algorithm.md)).

```csharp
// Hold the password in a char[] and clear it afterwards: a string can't be cleared.
char[] password = passwordSource.Read();

var partnerKey = factory.CreateEncryptedPem(
    new KeyMetadata { KeyId = "partner-2026", Use = "sig" },
    File.ReadAllText("partner-private-key.pem"),
    password);

var clientKey = factory.CreatePkcs12(
    new KeyMetadata { Use = "sig" },
    File.ReadAllBytes("client.pfx"),
    password);

Array.Clear(password);
```

### Give a key a lifetime

A key signs and encrypts only in its active window, from `ActivatesWhen` to `RetiresWhen`, and verifies and decrypts
until `ExpiresWhen`, so a retired key still verifies what it signed
([ADR-1579](docs/decisions/1579-a-key-signs-and-encrypts-only-in-its-active-window-and-verifies-and-decrypts-only-in-its-validity-window.md)).

```csharp
var metadata = new KeyMetadata
{
    KeyId = "signing-2027",
    Use = "sig",
    ActivatesWhen = DateTimeOffset.UtcNow.AddDays(30),
    RetiresWhen = DateTimeOffset.UtcNow.AddDays(395),
    ExpiresWhen = DateTimeOffset.UtcNow.AddDays(425),
};
```

### Choose a key

`SecretKeyCriteria` describes the keys a caller wants, and the extension methods of `SecretKeyCollectionExtensions`
choose them from any sequence of keys, such as an `ISecretKeyCollection`: `TryGetCurrent` returns the key to sign with
now, the active match that activated last, and `GetValid` the matches that still verify
([ADR-1595](docs/decisions/1595-every-asymmetric-key-says-whether-it-holds-its-private-half-and-a-collections-current-key-is-the-active-match-that-activated-last.md)).

```csharp
var criteria = new SecretKeyCriteria
{
    Use = SecretKeyUses.Signature,
    Algorithm = "ES256",
    RequirePrivateKey = true,
};

if (keys.TryGetCurrent(criteria, DateTimeOffset.UtcNow, out var signingKey))
    Console.WriteLine($"Signing with {signingKey.KeyId}");

var verifyingKeys = keys.GetValid(criteria with { RequirePrivateKey = false }, DateTimeOffset.UtcNow);
```

An asymmetric key's `HasPrivateKey` says whether it holds its private half, `TryComputeSubjectPublicKeyInfoHash`
writes the hash of its public half into the caller's buffer, such as for an RFC 7469 pin, and `HasSamePublicKey`
compares two keys' public halves.

### Generate a key

`GenerateKey` on `ISecretKeyTypeCatalog` generates a key of any registered key type in one call, after the key type
validates the parameters.

```csharp
var catalog = provider.GetRequiredService<ISecretKeyTypeCatalog>();
var key = catalog.GenerateKey(
    SecretKeyTypes.Ecc,
    new KeyMetadata { KeyId = "signing-2027", Use = "sig" },
    new SecretKeyGenerationParameters { KeySizeBits = 256, Curve = "P-256" });
```

### Use a post-quantum key

Beside ML-DSA, the key model holds ML-KEM (FIPS 203) key encapsulation keys, `SecretKeyTypes.MlKem`, in `ML-KEM-512`,
`ML-KEM-768` and `ML-KEM-1024`, and SLH-DSA (FIPS 205) stateless hash-based signature keys, `SecretKeyTypes.SlhDsa`, in
twelve SHA2 and SHAKE parameter sets, such as `SLH-DSA-SHA2-128s`. `ISecretKeyFactory` creates them as it creates an AKP
key: `CreateMlKem` and `CreateSlhDsa` take a BCL key, and the members that end in `PublicKey`, `Pem`, `Pkcs8`,
`EncryptedPem`, `EncryptedPkcs8` and `Spki` take its public half or its encodings, and `CreatePem`, `CreatePkcs8`,
`CreateEncryptedPem` and `CreateEncryptedPkcs8` read either family from the key. `GenerateKey` generates either by the
parameter set named in `Curve`, and a platform without the algorithm refuses it with `PlatformNotSupportedException`
([ADR-1597](docs/decisions/1597-ml-kem-and-slh-dsa-keys-are-key-types-of-their-own-created-through-the-key-factory-as-an-akp-key-is.md),
[ADR-1600](docs/decisions/1600-ml-kem-and-slh-dsa-keys-import-encrypted-and-by-their-family-as-the-other-asymmetric-keys-do.md)).

```csharp
var key = catalog.GenerateKey(
    SecretKeyTypes.MlKem,
    new KeyMetadata { KeyId = "key-exchange-2027", Use = "enc" },
    new SecretKeyGenerationParameters { KeySizeBits = 9472, Curve = "ML-KEM-768" });
```

### Keep a key in a key management service

Each provider package registers its remote key provider on the builder that `AddSecretsLibrary()` returns, and binds
its section of `SecretProtection:RemoteKeyProviders` strictly, validated when the host starts:
`AddAwsKmsRemoteKeyProvider` for `NCode.Secrets.AwsKms`, `AddAzureKeyVaultRemoteKeyProvider` for
`NCode.Secrets.AzureKeyVault` and `AddGoogleCloudKmsRemoteKeyProvider` for `NCode.Secrets.GoogleCloudKms`. Each
provider takes its credentials from its SDK's default credential chain, never from configuration.

```csharp
services
    .AddSecretsLibrary()
    .AddAwsKmsRemoteKeyProvider(configuration);
```

```json
{
  "SecretProtection": {
    "RemoteKeyProviders": {
      "AwsKms": { "Region": "us-west-2", "TagPrefix": "my-app" }
    }
  }
}
```

`IRemoteKeyResolver` reads, creates and proves the keys a provider holds, and a remote key signs or decrypts through
its service while its public half verifies locally
([ADR-1568](docs/decisions/1568-a-remote-key-provider-is-described-by-data-and-reads-signs-and-decrypts-by-key-identifier.md),
[ADR-1575](docs/decisions/1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md)).

Each call a remote key or `IRemoteKeyResolver` makes to its service is a span, a count and a duration under the
activity source and meter `NCode.Secrets`, tagged with the provider, the operation, the algorithm and the outcome, and
never with key material or the data it signs or decrypts: add `NCode.Secrets` to the host's OpenTelemetry tracing and
metrics. [docs/metrics.md](docs/metrics.md) lists the names, tags and units
([ADR-1599](docs/decisions/1599-remote-key-calls-are-traced-and-measured-through-one-static-activity-source-and-meter-and-no-secret-reaches-telemetry.md)).

Each package's readme lists its options.

### Load keys from configuration

`AddConfiguredSecretKeys(configuration)` on the builder that `AddSecretsLibrary()` returns loads the keys a host lists
in `SecretProtection:Keys` into the default `ISecretKeyCollectionProvider`. Each entry has a `KeyId`, its `Use`,
`Algorithm` and lifecycle instants, and one source of material: a `PemFile` or a `Pkcs12File`, with its `Password`
when the file is protected, a base64url `SymmetricKey`, or a `RemoteKey` that `IRemoteKeyResolver` reads. The keys
load as the host starts, and an entry the key model refuses, such as a missing file or a wrong password, fails the start
with a message that names the entry and never its material. A change to the configuration reloads them and raises the
collection's change notification, and a reload that is refused keeps the keys loaded before
([ADR-1598](docs/decisions/1598-keys-listed-in-configuration-load-as-the-host-starts-and-reload-on-change-and-an-entry-the-model-refuses-fails-the-load.md)).

```csharp
services
    .AddSecretsLibrary()
    .AddConfiguredSecretKeys(configuration);
```

```json
{
  "SecretProtection": {
    "Keys": [
      {
        "KeyId": "signing-2027",
        "Use": "sig",
        "Algorithm": "ES256",
        "ActivatesWhen": "2027-01-01T00:00:00Z",
        "PemFile": "/run/secrets/signing-2027.pem"
      },
      {
        "KeyId": "partner-2027",
        "Pkcs12File": "/run/secrets/partner-2027.pfx",
        "Password": "<bound from a secret store>"
      },
      {
        "KeyId": "kms-signing",
        "Algorithm": "RS256",
        "RemoteKey": {
          "Reference": "aws-kms:arn:aws:kms:us-west-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
          "KeyType": "rsa",
          "KeySizeBits": 3072
        }
      }
    ]
  }
}
```

A password in configuration is a string the configuration holds, which can't be cleared: bind it from a secret store,
such as a key vault's configuration provider, never from a file the application ships.

## Development

The quickest way to start is the dev container: open the repository in a GitHub Codespace, or in VS Code with the Dev Containers extension, and [.devcontainer/devcontainer.json](.devcontainer/devcontainer.json) installs PowerShell 7 and the project's tools and packages, so the commands below run as they are. [CONTRIBUTING.md](CONTRIBUTING.md) says what to install without it.

Run from the repository root in PowerShell 7.6 or later:

| Task | Command |
|---|---|
| Build | `dotnet build` |
| Test | `dotnet test` |

## AI-Assisted Workflow

This repository is set up for plan-then-execute coding: Claude Opus plans each change into `PLAN.md`, a cheaper model executes it one verified step at a time, and any step that needs a decision goes back to Opus. [AGENTS.md](AGENTS.md) is the index of the instructions every agent follows.

Work in Claude Code or GitHub Copilot, and switch whenever you like: both have the same commands, and `PLAN.md` is the only state they share, so one can plan and the other execute. Each bills its own subscription.

| Tool | Plan | Execute | Re-plan one step | Review | Land, then finish |
|---|---|---|---|---|---|
| Claude Code | `/plan-feature <what to build>` (or `/plan-bugfix`, `/plan-refactor`, `/plan-tests`, …), or `/plan-issue #42` for an issue, then review `PLAN.md` | `/orchestrate-plan` | `/replan-step N` | `/review-plan-diff` | `/ship-plan`, then `/finish-plan` |
| Copilot Chat in VS Code | The Copilot Planner agent on Opus, or `/plan-feature` or `/plan-issue #42` | Run all steps with subagents, or Execute next step | Re-plan with the planner | Review the work | `/ship-plan`, then `/finish-plan` |
| Copilot CLI | `copilot --model claude-opus-5.5`, then `/plan-feature` or `/plan-issue #42` | `/model claude-sonnet-5.5`, then `/orchestrate-plan` | `/replan-step N` | `/review-plan-diff` | `/ship-plan`, then `/finish-plan` |

In Claude Code, plan in Accept edits mode and execute in Auto.

Each plan gets its own git worktree under `.claude/worktrees/`, in every tool, so several sessions can work on different plans at once.

The workflow files come from a Copier template, which owns them: never edit `.template/`, `.template-version`, `.githooks/pre-push`, `.github/instructions/project-template.instructions.md`, `.copier-answers.yml`, `CLAUDE.md` or the commands, agents and skills the template generates. To change how agents work here, edit `AGENTS.md` or a file it lists. To pull in template improvements, run `.\.template\Update-Project.ps1`: it updates itself, replaces the template's files, merges template changes into the shared settings files, and never touches `AGENTS.md`, and in this README and the packages' readmes renders again only the blocks between `<!-- template:<name> -->` and `<!-- /template:<name> -->` markers, such as the header and the `## Project` list, from the answers: change them with `.\.template\Update-Project.ps1 -Data`, never by editing inside the markers. To plan the update first, with a trial run, the project files that need changing and the checks, run `/plan-template-update`. The weekly `template-update` workflow opens an issue, labeled `template-update`, when a newer template version is out, and closes it once the project has updated; `/plan-issue` plans it.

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
