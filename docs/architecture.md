# Architecture

How NCode.Secrets is built. [assurance-case.md](assurance-case.md) explains why the design meets its security
requirements.

## Components

NCode.Secrets is six packages and the build rules they stand under.

```mermaid
flowchart TD
    Core["NCode.Secrets"] --> Abstractions["NCode.Secrets.Abstractions"]
    Aws["NCode.Secrets.AwsKms"] --> Abstractions
    Azure["NCode.Secrets.AzureKeyVault"] --> Abstractions
    Google["NCode.Secrets.GoogleCloudKms"] --> Abstractions
    KeyRing["NCode.Secrets.KeyRing"] --> Abstractions
```

| Component | Role | Records |
| --- | --- | --- |
| `NCode.Secrets.Abstractions` | The contracts: secret keys and their kinds, key generation and import parameters, the key factory, the material protector, key collections and their providers, the key criteria and the rules that choose keys by them, the key type and curve catalogs, and the remote-key contracts. | [ADR-1540](decisions/1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md), [ADR-1560](decisions/1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md), [ADR-1721](decisions/1721-the-key-selection-rules-live-with-their-criteria-in-the-contracts-package-and-ncode-secrets-forwards-them.md) |
| `NCode.Secrets` | The implementation: the keys, the AES-GCM material protector, the factory, the key type and curve catalogs, the collections and the remote-key resolver, registered by `AddSecretsLibrary()`. | [ADR-1540](decisions/1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md), [ADR-1578](decisions/1578-one-resolver-reads-every-remote-key-one-prover-proves-it-and-one-exception-refuses-it.md), [ADR-1579](decisions/1579-a-key-signs-and-encrypts-only-in-its-active-window-and-verifies-and-decrypts-only-in-its-validity-window.md) |
| `NCode.Secrets.AwsKms`, `NCode.Secrets.AzureKeyVault`, `NCode.Secrets.GoogleCloudKms` | One opt-in remote key provider per key management service, each the only package that references its service's SDK. | [ADR-1569](decisions/1569-each-key-management-service-has-a-remote-key-provider-package-whose-client-is-its-public-seam.md), [ADR-1575](decisions/1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md), [ADR-1604](decisions/1604-a-remote-key-is-also-an-ml-dsa-slh-dsa-or-ml-kem-key-and-an-ml-kem-key-decapsulates-through-an-operation-of-its-own.md) |
| `NCode.Secrets.KeyRing` | One opt-in remote key provider over the operating system's key stores, Windows CNG key storage providers and OpenSSL providers, which reaches a TPM or an HSM through .NET's own types, references no SDK, and creates, lists and destroys no key. | [ADR-1710](decisions/1710-an-os-key-store-provider-reaches-tpm-and-hsm-keys-through-cng-and-openssl-providers-and-creates-lists-and-destroys-none.md) |
| `analyzers/NCode.Secrets.Analyzers` | The repository's Roslyn analyzers `NCS0001`, `NCS0002`, `NCS0003`, `NCS0006` and `NCS0007`, loaded by every other project and never packed. | [ADR-1594](decisions/1594-the-product-carries-ncode-joses-analyzer-rules-banned-api-lists-and-build-guards-as-copies-of-its-own.md), [ADR-1606](decisions/1606-a-test-is-skipped-where-the-platform-lacks-what-it-needs-and-ci-requires-each-post-quantum-algorithm-its-runner-has.md) |
| Build guards | `Directory.Build.targets` and `build/NCode.Secrets.Boundary.targets` refuse a package that leaves the allowed list, a project that references NCode.Jose, a namespace outside a project's name and a package that doesn't follow its folder; `build/Test-BuildGuards.ps1` proves each, and `build/gate.ps1` runs it before the Definition of Done. | [ADR-1594](decisions/1594-the-product-carries-ncode-joses-analyzer-rules-banned-api-lists-and-build-guards-as-copies-of-its-own.md) |

The library's code and records started as a copy of NCodeGroup/Jose's key model at `v0.8.1`
([ADR-1593](decisions/1593-the-key-models-code-arrives-as-a-copy-of-ncodegroup-jose-at-a-release-tag-and-its-history-stays-there.md)).

## Design Rules

- Decisions the design rests on are recorded in [decisions/](decisions/README.md).
- Warnings are errors ([ADR-0100](decisions/project-template/0100-warnings-are-errors-in-every-project.md)), and
  disallowed APIs are banned at build time
  ([ADR-0102](decisions/project-template/0102-disallowed-apis-are-banned-at-build-time.md)).
- The public API is tracked and evolves compatibly
  ([ADR-0131](decisions/project-template/0131-public-api-is-tracked-and-evolves-compatibly.md)), and each package is
  validated against the last published package
  ([ADR-0147](decisions/project-template/0147-packages-are-validated-against-the-last-published-package.md)).
- A key's private material stays encrypted in memory under a per-process key, behind `ISecretKeyMaterialProtector`
  ([ADR-1540](decisions/1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md)).
- A remote key acts only as its row's kind, and every result its service returns is checked locally against the key's
  public half
  ([ADR-1575](decisions/1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md),
  [ADR-1604](decisions/1604-a-remote-key-is-also-an-ml-dsa-slh-dsa-or-ml-kem-key-and-an-ml-kem-key-decapsulates-through-an-operation-of-its-own.md)).
- NCode.Secrets references nothing of NCode.Jose, and a package references only the packages
  `build/NCode.Secrets.Boundary.targets` allows
  ([ADR-1594](decisions/1594-the-product-carries-ncode-joses-analyzer-rules-banned-api-lists-and-build-guards-as-copies-of-its-own.md)).
- Each package's released public API is in its `PublicAPI.Shipped.txt`, and what changed since the last release in
  its `PublicAPI.Unshipped.txt` ([api-compatibility.md](api-compatibility.md)).

## Build and Release

CI runs the project's commands on every pull request
(`.github/workflows/ci.yml`). Releases are tagged and published as
[ADR-0016](decisions/project-template/0016-releases-are-tagged-and-published-when-their-pull-request-merges.md)
records. `publish.yml` tests and packs the tagged commit, pushes to nuget.org through trusted publishing from the
`nuget` environment, which takes release tags only, and calls `release-provenance.yml` and `raise-baseline.yml`
([ADR-0137](decisions/project-template/0137-the-release-workflow-starts-package-publishing.md),
[ADR-0151](decisions/project-template/0151-release-follow-ups-are-jobs-publish-calls.md)).
