<!-- template:readme-header -->
<p align="center">
  <img src="NCodeGroup.png" alt="NCode Group" width="96" height="96">
</p>

<h1 align="center">NCode.Secrets</h1>

<p align="center">
  Post-quantum keys for .NET: signatures with ML-DSA and SLH-DSA and key exchange with ML-KEM, beside RSA, elliptic-curve and symmetric keys, each with its private material encrypted in memory, and RSA and elliptic-curve keys held in AWS KMS, Azure Key Vault or Google Cloud KMS.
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

<p align="center">
  <a href="https://secrets.ncode.io/concepts/post-quantum-keys/"><img alt="Post-quantum: ML-DSA, ML-KEM, SLH-DSA" src="https://img.shields.io/badge/post--quantum-ML--DSA%20%C2%B7%20ML--KEM%20%C2%B7%20SLH--DSA-2ea44f"></a>
</p>

NCode.Secrets gives .NET post-quantum keys: post-quantum signatures with ML-DSA (FIPS 204) and SLH-DSA (FIPS 205),
and post-quantum key exchange with ML-KEM (FIPS 203), beside RSA, elliptic-curve and symmetric keys, with the private
material of every key encrypted in memory. They matter now: data recorded today can be decrypted once a quantum
computer breaks RSA and elliptic-curve keys, and NIST deprecates those algorithms after 2030 and disallows them after
2035
([NIST IR 8547](https://www.nist.gov/news-events/news/2026/10/nist-report-provides-guidelines-transition-post-quantum-cryptography)).

Outside issues and pull requests are welcome: [CONTRIBUTING.md](CONTRIBUTING.md) says how to propose a change.

## Installation

Add the package to a project:

```shell
dotnet add package NCode.Secrets
```

## Quick start

`AddSecretsLibrary()` registers the key model. This program registers it, creates a post-quantum signing key,
ML-DSA-65, through `ISecretKeyFactory`, signs and verifies with it, and prints the key's public half. The key's
private material stays encrypted in memory.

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
Console.WriteLine(signingKey.ExportSubjectPublicKeyInfoPem());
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

### Every kind of key

- [Import a key](https://secrets.ncode.io/guides/import-a-key/) from PEM, from PKCS#8 with or without a password,
  from PKCS#12 or from a certificate.
- [Compare and pin public keys](https://secrets.ncode.io/guides/compare-public-keys/).
- [Rotate keys](https://secrets.ncode.io/guides/rotate-keys/) through their active and validity windows.
- [Load keys from configuration](https://secrets.ncode.io/guides/load-keys-from-configuration/) and reload them on
  change.
- [Use a key management service](https://secrets.ncode.io/guides/use-a-key-management-service/): AWS KMS, Azure Key
  Vault or Google Cloud KMS.
- [Extend the key model](https://secrets.ncode.io/guides/extend-the-model/) with a key type or a key management
  service of your own.
- [Trace and measure remote key calls](https://secrets.ncode.io/guides/trace-remote-key-calls/);
  [docs/metrics.md](docs/metrics.md) lists every metric and span.

[What it protects](https://secrets.ncode.io/security/what-it-protects/) says what the encryption in memory guards
against and what it doesn't.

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
