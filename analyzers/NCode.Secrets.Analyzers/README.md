<!-- template:package-header -->
# NCode.Secrets.Analyzers

[![CI](https://github.com/NCodeGroup/Secrets/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Secrets/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FSecrets%2Fmain%2Fanalyzers%2FNCode.Secrets.Analyzers%2FNCode.Secrets.Analyzers.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Secrets.Analyzers#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-secrets.ncode.io-512BD4)](https://secrets.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Secrets)](https://github.com/NCodeGroup/Secrets/blob/main/LICENSE.txt)
<!-- /template:package-header -->

The repository's own Roslyn analyzers. Every project of NCode.Secrets but this one and its tests loads them at build time,
and no package ships them
([ADR-1594](../../docs/decisions/1594-the-product-carries-ncode-joses-analyzer-rules-banned-api-lists-and-build-guards-as-copies-of-its-own.md)):

- `NCS0001` fails the build on a field an auto-property could replace.
- `NCS0002` fails the build on an own async method that returns `Task` where `ValueTask` fits, and `NCS0003` on one
  that doesn't take a `CancellationToken` last.
- `NCS0006` fails the build on a call, an await or an object creation nested in another call's arguments, in
  production code only.
- `NCS0007` fails the build on a test, a method with xUnit's `[Fact]` or `[Theory]`, that returns early where the
  platform lacks a capability, such as through `if (!MLDsa.IsSupported) return;`, which counts it as passed: it calls
  `Assert.SkipUnless`, `Assert.SkipWhen` or `Assert.Skip` instead, so it reports as skipped
  ([ADR-1606](../../docs/decisions/1606-a-test-is-skipped-where-the-platform-lacks-what-it-needs-and-ci-requires-each-post-quantum-algorithm-its-runner-has.md)).

Their tests are in `tests/NCode.Secrets.Analyzers.Tests`.
