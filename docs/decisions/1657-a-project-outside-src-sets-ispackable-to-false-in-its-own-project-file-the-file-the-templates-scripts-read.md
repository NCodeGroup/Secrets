# 1657. A project outside src/ sets IsPackable to false in its own project file, the file the template's scripts read

- **Status:** Superseded by 1707
- **Date:** 2026-12-14
- **Deciders:** NCode Group
- **Amends:** 1594

## Context

Every top-level folder outside `src/` sets `IsPackable` to `false` in its `Directory.Build.props`, and
`RequirePackingFollowsFolder` in `Directory.Build.targets` refuses a project there that packs
([ADR-1594](1594-the-product-carries-ncode-joses-analyzer-rules-banned-api-lists-and-build-guards-as-copies-of-its-own.md)
decision 3). The project template's scripts don't evaluate MSBuild: each reads a project file's own text, and counts
the project as a package unless its name ends in `.Tests` or that text sets `IsPackable` to `false`.

- [build/Update-Baseline.ps1](../../build/Update-Baseline.ps1), which the baseline job of
  [publish.yml](../../.github/workflows/publish.yml) runs once a stable release is published, waits for nuget.org to
  list each such package at that release's version, and fails after 30 minutes when one is never listed.
- [.template/Test-Readme.ps1](../../.template/Test-Readme.ps1), which CI runs, asks each such package for a readme
  that opens with the template's package header, whose target framework badge links to the package's nuget.org page.

A project that takes `IsPackable` from its folder's `Directory.Build.props` alone isn't packed, yet these scripts
count it as a package: for `analyzers/NCode.Secrets.Analyzers`, the baseline job of each publication waits for a
package nuget.org never lists, and fails ([#112](https://github.com/NCodeGroup/Secrets/issues/112)). The scripts are
the template's, and template updates replace them.

## Decision

**A project outside `src/` whose name doesn't end in `.Tests` sets `<IsPackable>false</IsPackable>` in its own project
file, beside its folder's `Directory.Build.props`, and `RequirePackingFollowsFolder` refuses one that doesn't.**

1. **The declaration.** `analyzers/NCode.Secrets.Analyzers` and `tests/NCode.Secrets.AotSmoke` set it, each with a
   comment that says why. A project whose name ends in `.Tests` needs none: every script skips it by its name.
2. **The guard.** `RequirePackingFollowsFolder` reads the project file's text and fails a project outside `src/`,
   other than a `.Tests` one, whose text doesn't hold `<IsPackable>false</IsPackable>`. `build/Test-BuildGuards.ps1`
   proves it with a fixture that takes `IsPackable` false from a property, which it refuses, and a `.Tests` fixture
   that does the same, which it passes.

This amends ADR-1594 decision 3, whose guard reads only the evaluated `IsPackable`. The guard is this repository's
own: NCodeGroup/Jose's copy at `v0.8.1` doesn't carry it.

## Options considered

- **Have the scripts read `IsPackable` as MSBuild evaluates it.** Rejected here: the scripts are the template's, and a
  change to them reaches this repository only through a template update;
  [NCodeGroup/project-template#1348](https://github.com/NCodeGroup/project-template/issues/1348) asks the template
  for it.
- **Set it in `analyzers/NCode.Secrets.Analyzers` alone, with no guard.** Rejected: the next project outside `src/`,
  such as a benchmark, would fail the same way, and nothing would say so before a publication's baseline job fails.
- **Set it in each project file and refuse a project without it (chosen).**

## Consequences

- A project outside `src/` repeats the `IsPackable` its folder sets, with a comment that says why.
- The baseline job waits for the packages `publish.yml` publishes, and for no other project.
- A record that amends this one can drop the declarations and the guard once the template's scripts read `IsPackable`
  as MSBuild evaluates it.
- Smell: a baseline job that waits for a project nuget.org never lists, or a package readme for a project that isn't
  packed.

## References

- [ADR-1594](1594-the-product-carries-ncode-joses-analyzer-rules-banned-api-lists-and-build-guards-as-copies-of-its-own.md):
  The product carries NCode.Jose's analyzer rules, banned-API lists and build guards as copies of its own
- [Directory.Build.targets](../../Directory.Build.targets) and
  [build/Test-BuildGuards.ps1](../../build/Test-BuildGuards.ps1)
- [build/Update-Baseline.ps1](../../build/Update-Baseline.ps1) and
  [.template/Test-Readme.ps1](../../.template/Test-Readme.ps1)
- [NCodeGroup/project-template#1348](https://github.com/NCodeGroup/project-template/issues/1348)
- [#112](https://github.com/NCodeGroup/Secrets/issues/112) (this decision)
