# 1608. The public API is stable from 1.0.0, its members that name an experimental .NET type included

- **Status:** Accepted
- **Date:** 2026-12-12
- **Deciders:** NCode Group

## Context

Each package records its public API in its `PublicAPI.Shipped.txt` and `PublicAPI.Unshipped.txt`, and the build
fails on a change they don't list. Version 1.0.0 is the first stable release, from which the packages follow
Semantic Versioning, as
[project-template ADR-0131](project-template/0131-public-api-is-tracked-and-evolves-compatibly.md) and
[project-template ADR-0136](project-template/0136-packages-follow-semantic-versioning-and-the-assembly-version-moves-only-with-the-major.md)
say. These facts bear on what it promises:

- **The API grows by additions.** Every line of the packages' `PublicAPI.Unshipped.txt` files at the `v0.10.0`
  tag is in them at `v0.14.1`, which adds 46 lines. Read on 2026-12-12 by comparing the files at both tags.
- **Four .NET types it names are experimental.** .NET marks `SlhDsa`, `SlhDsaAlgorithm`, `CompositeMLDsa` and
  `CompositeMLDsaAlgorithm` `[Experimental]` (`SYSLIB5006`) as whole types, in the current LTS and in the release
  after it. Members of `SlhDsaSecretKey`, `CompositeMlDsaSecretKey` and `ISecretKeyFactory` name them and take no
  `[Experimental]` attribute of their own, as ADR-1597 decision 6 and ADR-1605 decision 8 say, and a caller that
  names one of the types suppresses `SYSLIB5006` itself.
- **NCode.Jose depends on an early version.** NCode.Jose 0.9.0, the newest version on nuget.org, depends on
  NCode.Secrets.Abstractions 0.1.0. Read on 2026-12-12.

## Decision

**Version 1.0.0 promises the whole public API of every package under Semantic Versioning, the members that name an
experimental .NET type included.**

1. **What ships.** The release moves every `PublicAPI.Unshipped.txt` entry into its package's
   `PublicAPI.Shipped.txt`. A minor or patch release only adds to the API, and a break waits for a new major
   version, as [api-compatibility.md](../api-compatibility.md) says.
2. **Experimental .NET types.** A member that names `SlhDsa`, `SlhDsaAlgorithm`, `CompositeMLDsa` or
   `CompositeMLDsaAlgorithm` keeps no `[Experimental]` attribute and is part of the promise. A change .NET makes
   to one of those types that breaks such a member ships in a new major version of NCode.Secrets.
3. **No attribute later.** An `[Experimental]` attribute added to a shipped member stops the build of a caller
   that doesn't suppress its diagnostic, so it is a break too, and waits for a new major version.

## Options considered

- **Mark the members that name an experimental .NET type `[Experimental]`, under a diagnostic of their own.**
  Rejected: a caller of such a member names the .NET type and suppresses `SYSLIB5006` already, and the mark
  would leave SLH-DSA and composite ML-DSA keys outside the promise of a stable release.
- **Stay below 1.0.0 until NCode.Jose takes the current API.** Rejected: the API grows only by additions from
  0.10.0 on, and a break that NCode.Jose's upgrade needs ships in a new major version.
- **The whole API, promised (chosen).**

## Consequences

- A caller relies on every member of a 1.x package, SLH-DSA and composite ML-DSA keys included.
- A .NET release that removes `[Experimental]` from those types changes nothing here but the `SYSLIB5006`
  suppressions, which can go; one that changes a member those keys name makes the next release a major one.
- Package validation compares each release with the last one on nuget.org once
  `.github/workflows/raise-baseline.yml` sets the baseline
  ([project-template ADR-0147](project-template/0147-packages-are-validated-against-the-last-published-package.md),
  [project-template ADR-0150](project-template/0150-a-workflow-raises-the-package-validation-baseline-after-each-release.md)).
- Smell: a `*REMOVED*` line in a `PublicAPI.Unshipped.txt` while `version.json` names a minor or patch release.

## References

- [ADR-1597](1597-ml-kem-and-slh-dsa-keys-are-key-types-of-their-own-created-through-the-key-factory-as-an-akp-key-is.md):
  ML-KEM and SLH-DSA keys are key types of their own, created through the key factory as an AKP key is
- [ADR-1605](1605-composite-ml-dsa-keys-are-a-key-type-of-their-own-created-through-the-key-factory-and-refused-where-the-platform-lacks-their-combination.md):
  Composite ML-DSA keys are a key type of their own, created through the key factory and refused where the platform
  lacks their combination
- [api-compatibility.md](../api-compatibility.md) and each package's `PublicAPI.Shipped.txt`
- [NCode.Jose 0.9.0 on nuget.org](https://www.nuget.org/packages/NCode.Jose/0.9.0)
