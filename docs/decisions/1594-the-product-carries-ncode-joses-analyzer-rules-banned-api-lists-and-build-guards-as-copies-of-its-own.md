# 1594. The product carries NCode.Jose's analyzer rules, banned-API lists and build guards as copies of its own

- **Status:** Accepted (amended by 1606, 1657)
- **Date:** 2026-12-10
- **Deciders:** NCode Group

## Context

The key model builds in NCodeGroup/Jose under rules that NCodeGroup/Jose carries as copies of NCodeGroup/identity's
([NCodeGroup/Jose ADR-1549][jose-1549], [NCodeGroup/Jose ADR-1559][jose-1559] and
[NCodeGroup/Jose ADR-1589][jose-1589]): four analyzer rules, banned-API lists, an allowed-package check, a namespace
check and the logging-generator, runtime-band and packing-folder guards, each proved by `build/Test-BuildGuards.ps1`
(read at `v0.8.1` on 2026-12-10).
[NCodeGroup/Jose ADR-1592][jose-1592] decision 7 makes the rules both products follow copies of this repository's own,
and its decision 2 lets NCode.Secrets reference the BCL, `Microsoft.Extensions.*` abstractions and NCode's foundation
libraries, `NCode.Buffers`, `NCode.LiveCollections` and `NCode.Registration`, and no package of NCode.Jose. The key
model references no `NCode.PropertyBag` and reads no NumericDate, and the project template's `build/dod.ps1` has no
stage for a project's own checks.

## Decision

**The product carries NCodeGroup/Jose's analyzer rules, its encoding and buffer bans and its build guards at `v0.8.1`,
each as a copy of this repository's own whose messages cite this record, and adds a guard of the direction of
NCodeGroup/Jose ADR-1592 decision 2.**

1. **Analyzer.** `analyzers/NCode.Secrets.Analyzers` and its tests are NCodeGroup/Jose's `NCode.Jose.Analyzers` and
   tests: `netstandard2.0`, never packed, and loaded by `Directory.Build.props` into every project but themselves. The
   rules keep their numbers with the prefix `NCS`: `NCS0001`, `NCS0002`, `NCS0003` and `NCS0006`, and `.editorconfig`
   turns `NCS0006` off under `tests/`. The family's own assemblies are `NCode.Secrets` and those whose names start
   with it and a dot.
2. **Lists.** `BannedSymbols.Encoding.txt` binds every project, and `BannedSymbols.Buffers.txt` every project whose
   name does not end `.Tests`, as NCodeGroup/Jose's do. NCodeGroup/Jose's property-bag and Unix-time lists are not
   carried: no project here references `NCode.PropertyBag`, and the Unix-time list's remedy is a reader of NCode.Jose.
3. **Guards.** `Directory.Build.targets` carries `RejectLoggingGeneratorReplacement`, `RequireRuntimeBand` and
   `RequirePackingFollowsFolder`, so `src/` holds only packages, each with its own readme and description.
   `build/NCode.Secrets.Boundary.targets` carries the allowed-package check, with the packages of NCodeGroup/Jose
   ADR-1592 decision 2 and each provider's service SDK in its own package alone, and the namespace check.
4. **Direction.** `RequireNCodeSecretsDirection` fails every project, tests included, that references a project or
   package named `NCode.Jose`, `NCode.Jwk`, `NCode.Jwt`, `NCode.Cose` or `NCode.Cwt`, or a name that starts with one of
   them and a dot, in any letter case.
5. **Band pins.** `Directory.Packages.props` pins each .NET release package the product references at one patch of the
   target framework's band, the newest past the cooldown
   ([project-template ADR-0009](project-template/0009-new-dependency-versions-wait-a-cooldown.md)), and
   `.github/dependabot.yml` ignores semver-major updates of `Microsoft.Extensions.*` and every update of
   `Microsoft.CodeAnalysis.CSharp`, which moves only with the SDK whose compiler loads the analyzers.
6. **Proved by a check.** `build/Test-BuildGuards.ps1` passes and refuses fixture projects for each guard, and
   `build/gate.ps1` runs it before `build/dod.ps1`.

## Options considered

- **A shared package of NCode's analyzers and lists.** Rejected: none exists, and it needs a repository and a release
  line of its own.
- **NCodeGroup/Jose's files read from its repository.** Rejected: a build here would depend on another repository's
  default branch.
- **The conventions in prose only.** Rejected: the key model builds clean under the analyzers, and review misses what
  they catch.
- **Copies of this repository's own (chosen).**

## Consequences

- The copies stay in step with NCodeGroup/Jose's by hand.
- A shipping package takes a dependency by adding one line to the allowed list, reviewed as such.
- Smell: an `NCJ` rule ID here, a guard message that cites a record of NCodeGroup/Jose, or a reference to a package of
  NCode.Jose.

## References

- [NCodeGroup/Jose ADR-1549][jose-1549] — the analyzer rules, the lists and the allowed-package check
- [NCodeGroup/Jose ADR-1559][jose-1559] and [NCodeGroup/Jose ADR-1589][jose-1589] — the logging-generator,
  runtime-band and packing-folder guards, and the package descriptions
- [NCodeGroup/Jose ADR-1592][jose-1592] — the key model as the product NCode.Secrets, and its direction
- [ADR-1593](1593-the-key-models-code-arrives-as-a-copy-of-ncodegroup-jose-at-a-release-tag-and-its-history-stays-there.md):
  The key model's code arrives as a copy of NCodeGroup/Jose at a release tag, and its history stays there
  — the copy at `v0.8.1`
- [Directory.Build.targets](../../Directory.Build.targets),
  [build/NCode.Secrets.Boundary.targets](../../build/NCode.Secrets.Boundary.targets),
  [build/Test-BuildGuards.ps1](../../build/Test-BuildGuards.ps1) and [build/gate.ps1](../../build/gate.ps1)
- [#5](https://github.com/NCodeGroup/Secrets/issues/5) (this decision)

[jose-1549]: https://github.com/NCodeGroup/Jose/blob/v0.8.1/docs/decisions/1549-the-product-carries-identitys-banned-api-lists-four-analyzer-rules-and-allowed-package-check-as-copies-of-its-own.md
[jose-1559]: https://github.com/NCodeGroup/Jose/blob/v0.8.1/docs/decisions/1559-the-product-carries-identitys-logging-generator-runtime-band-and-packing-folder-guards-and-drops-its-opentelemetry-guard.md
[jose-1589]: https://github.com/NCodeGroup/Jose/blob/v0.8.1/docs/decisions/1589-every-package-carries-a-description-of-its-own-and-the-packing-folder-guard-refuses-one-without.md
[jose-1592]: https://github.com/NCodeGroup/Jose/blob/v0.8.1/docs/decisions/1592-the-key-model-is-the-product-ncode-secrets-in-a-repository-of-its-own-and-a-keys-json-web-key-form-is-ncode-joses.md
