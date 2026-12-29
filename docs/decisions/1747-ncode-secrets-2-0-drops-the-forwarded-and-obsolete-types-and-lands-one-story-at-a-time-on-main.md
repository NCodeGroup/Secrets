# 1747. NCode.Secrets 2.0 drops the forwarded and obsolete types, and lands one story at a time on main

- **Status:** Accepted
- **Date:** 2026-12-29
- **Deciders:** NCode Group
- **Amends:** 1713, 1719, 1721

## Context

ADR-1713 decision 3 and ADR-1721 decision 2 forward seven moved types from `NCode.Secrets` to the contracts package,
and ADR-1719 decision 2 marks `KeySizesUtility` and `SecretKeyExtensions.Validate<T>` obsolete, each until a major
version, as ADR-1608 requires. ADR-1744 to ADR-1746 change the remote-key contracts, which is that major version. Its
stories merge to `main` one at a time, and project-template ADR-0934 lets only the plan that releases a major version
carry a `Release:` line. After 2.0.0 each contract can only grow until 3.0, so 2.0 drops everything it means to drop.

## Decision

**NCode.Secrets 2.0 removes the forwarded types, the obsolete size checks and the provider contract; `version.json`
names 2.0.0 from its first breaking story on; package validation passes through reviewed suppressions until the
release; and no release candidate or 1.x line is planned.**

1. **Removals.** `src/NCode.Secrets/AssemblyInfo.cs` drops its `TypeForwardedTo` for `SymmetricSecretKeyExtensions`,
   `MlDsaParameterSets`, `MlKemParameterSets`, `SlhDsaParameterSets`, `SecretKeyMaterialProtectorExtensions`,
   `SecretKeyCriteriaExtensions` and `SecretKeyCollectionExtensions`, which stay in `NCode.Secrets.Abstractions`.
   `KeySizesUtility` and `SecretKeyExtensions.Validate<T>` go. `IRemoteKeyProvider`, `IRemoteKeyProviderCatalog`,
   `RemoteKeyBinding.Provider` and `RemoteKeyResolution.Provider` go (ADR-1744), and the vendor types become internal
   (ADR-1746). No other member goes: the descriptor types named after a provider, such as
   `RemoteKeyProviderDescriptor`, describe data that a source publishes and keep their names.
2. **Version.** The first story that breaks the API, [#261](https://github.com/NCodeGroup/Secrets/issues/261), sets
   `version.json`'s `version` to 2.0.0, which moves the assembly version to 2.0.0.0, since `assemblyVersion` has
   `major` precision. It carries no `Release:` line, nor does [#262](https://github.com/NCodeGroup/Secrets/issues/262).
   [#264](https://github.com/NCodeGroup/Secrets/issues/264) removes what decision 1 lists outside the remote-key
   contracts, writes the upgrade guide, tries NCode.Jose and NCode.Identity against local packs, and carries
   `Release: v2.0.0`.
3. **Package validation.** The baseline stays 1.16.0 until 2.0.0 is on nuget.org. Each story that breaks a package
   writes the package's `CompatibilitySuppressions.xml` with `ApiCompatGenerateSuppressionFile=true`, reviewed like its
   `PublicAPI` diff, whose `*REMOVED*` lines `version.json`'s major version allows. `NCode.Secrets.KeyRing` sets no
   baseline and needs none. Once `raise-baseline.yml` raises the baseline to 2.0.0, `./build/Update-Baseline.ps1`
   removes those suppressions (project-template ADR-0150).
4. **No release candidate.** The trial against local packs in
   [#264](https://github.com/NCodeGroup/Secrets/issues/264) tests what a candidate would; project-template ADR-0934
   lets a person still make one by hand.
5. **No 1.x line.** NCode.Identity takes 2.0 before its first release and NCode.Jose moves to it, so no protected
   branch takes 1.x fixes. 1.16.0 stays on nuget.org, and a fix 1.x needs is a branch a person makes from `v1.16.0`.

This amends ADR-1713 decision 3, ADR-1719 decision 2 and ADR-1721 decision 2: 2.0.0 is the major version they wait
for.

## Options considered

- **Keep the forwards and the obsolete checks in 2.0.** Rejected: they would wait for 3.0, and the release that
  breaks callers anyway is the one to drop them in.
- **Set 2.0.0 in the release story alone.** Rejected: a `*REMOVED*` line under a minor version is ADR-1608's smell,
  and a build of `main` between the stories would carry a 1.x version with a broken API.
- **A branch for 2.0 merged once.** Rejected: each story's review and gate run against `main`, and a long branch
  drifts from it.
- **A release candidate on nuget.org.** Rejected: no consumer outside NCode Group waits for one, and the trial
  covers the two that matter.
- **Removals now, the version from the first breaking story, suppressions until the release (chosen).**

## Consequences

- Between the first breaking story and the release, `main` builds 2.0.0 prereleases that nuget.org never sees.
- A caller compiled against a moved type's old assembly, or calling the obsolete checks, fails on 2.0; the upgrade
  guide names each such type.
- Smell: a `TypeForwardedTo` or an `[Obsolete]` in `src` at 2.0.0, a `CompatibilitySuppressions.xml` after the
  baseline reaches 2.0.0, or a `Release:` line before [#264](https://github.com/NCodeGroup/Secrets/issues/264).

## References

- ADR-1713, ADR-1719 and ADR-1721, which this record amends
- ADR-1608, ADR-1744, ADR-1745 and ADR-1746
- Project-template ADR-0150 and ADR-0934
