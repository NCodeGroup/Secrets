# 1707. A project outside src/ takes IsPackable from its folder alone, since the template's scripts read it through MSBuild

- **Status:** Accepted
- **Date:** 2026-12-18
- **Deciders:** NCode Group
- **Supersedes:** 1657
- **Amends:** 1668

## Context

Every top-level folder outside `src/` sets `IsPackable` to `false` in its `Directory.Build.props`, and
`RequirePackingFollowsFolder` in `Directory.Build.targets` refuses a project there that MSBuild evaluates as packable
([ADR-1594](1594-the-product-carries-ncode-joses-analyzer-rules-banned-api-lists-and-build-guards-as-copies-of-its-own.md)
decision 3).
[ADR-1657](1657-a-project-outside-src-sets-ispackable-to-false-in-its-own-project-file-the-file-the-templates-scripts-read.md)
adds a rule for scripts of the project template that read only a project file's own text: each project outside
`src/` whose name doesn't end in `.Tests` repeats `<IsPackable>false</IsPackable>` in its own project file, and
`RequirePackingFollowsFolder` refuses one whose text doesn't hold it. Its consequences name what ends the rule: the
template's scripts reading `IsPackable` as MSBuild evaluates it.

At the template version `.copier-answers.yml` pins, each script that decides whether a project is a package skips a
project whose name ends in `.Tests` and reads the others' `IsPackable` with
`dotnet msbuild <project> -getProperty:IsPackable`, so a project that a `Directory.Build.props` turns off is no package
([NCodeGroup/project-template#1348](https://github.com/NCodeGroup/project-template/issues/1348)):

- [build/Update-Baseline.ps1](../../build/Update-Baseline.ps1), which the baseline job of
  [publish.yml](../../.github/workflows/publish.yml) runs and which waits for nuget.org to list each package;
- [.template/Test-Readme.ps1](../../.template/Test-Readme.ps1), which the Definition of Done runs and which asks each
  package for a readme;
- [build/Update-PublicApi.ps1](../../build/Update-PublicApi.ps1), which records each package's public API.

With the declarations removed from the project files outside `src/` that hold one, the read of
`build/Update-Baseline.ps1` counts only the projects under `src/` as packages, and `.template/Test-Readme.ps1`
passes. [.template/Update-Project.ps1](../../.template/Update-Project.ps1) still reads a project file's text, but
only to look its package up on nuget.org during a template update, and it skips a project nuget.org doesn't list, as
nuget.org lists none of the projects outside `src/`.

## Decision

**A project outside `src/` takes `IsPackable` from its top-level folder's `Directory.Build.props` alone, and
`RequirePackingFollowsFolder` judges a project outside `src/` only by the `IsPackable` MSBuild evaluates.**

1. **No declaration.** `analyzers/NCode.Secrets.Analyzers`, `benchmarks/NCode.Secrets.Benchmarks`,
   `tests/NCode.Secrets.AotSmoke` and `tests/NCode.Secrets.Fuzz` don't set `IsPackable` in their own project files.
   This amends
   [ADR-1668](1668-key-material-access-protection-and-lookup-are-benchmarked-in-a-project-nothing-runs-against-a-committed-baseline.md)
   decision 1, whose benchmark project file repeats its folder's `IsPackable`.
2. **No text guard.** `RequirePackingFollowsFolder` doesn't read a project file's text, and
   `build/Test-BuildGuards.ps1` proves that it passes a project outside `src/` that takes `IsPackable` false from a
   property, as from its folder's `Directory.Build.props`.

## Options considered

- **Keep the declarations and the guard.** Rejected: they serve a reading no script of the template makes, and every
  project outside `src/` repeats a setting its folder already makes.
- **Keep the declarations and drop the guard.** Rejected: a repeat that nothing reads and nothing checks drifts with
  the first project that leaves it out.
- **Drop both (chosen).**

## Consequences

- A project added outside `src/` needs nothing in its own project file to stay out of the packages, the baseline job
  and the readme check.
- A template update looks each project outside `src/` up on nuget.org, finds none, and goes on.
- Smell: a baseline job that waits for a project nuget.org never lists, or a package readme asked of a project that
  isn't packed, says that a template script reads the project file's text again.

## References

- [ADR-1594](1594-the-product-carries-ncode-joses-analyzer-rules-banned-api-lists-and-build-guards-as-copies-of-its-own.md):
  The product carries NCode.Jose's analyzer rules, banned-API lists and build guards as copies of its own, decision 3
- [ADR-1657](1657-a-project-outside-src-sets-ispackable-to-false-in-its-own-project-file-the-file-the-templates-scripts-read.md),
  which this record supersedes
- [ADR-1668](1668-key-material-access-protection-and-lookup-are-benchmarked-in-a-project-nothing-runs-against-a-committed-baseline.md):
  Key material access, protection and lookup are benchmarked in a project nothing runs, against a committed baseline,
  decision 1, which this record amends
- [Directory.Build.targets](../../Directory.Build.targets) and
  [build/Test-BuildGuards.ps1](../../build/Test-BuildGuards.ps1)
- [NCodeGroup/project-template#1348](https://github.com/NCodeGroup/project-template/issues/1348)
- [#164](https://github.com/NCodeGroup/Secrets/issues/164) (this decision)
