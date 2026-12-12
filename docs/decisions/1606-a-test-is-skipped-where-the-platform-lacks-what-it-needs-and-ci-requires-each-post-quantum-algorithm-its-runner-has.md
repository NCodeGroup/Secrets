# 1606. A test is skipped where the platform lacks what it needs, and CI requires each post-quantum algorithm its runner has

- **Status:** Accepted
- **Date:** 2026-12-11
- **Deciders:** NCode Group
- **Amends:** 1590, 1594, 1597

## Context

A post-quantum key works only where the platform's cryptography has its algorithm, which `MLDsa.IsSupported`,
`MLKem.IsSupported` and `SlhDsa.IsSupported` tell
([ADR-1597](1597-ml-kem-and-slh-dsa-keys-are-key-types-of-their-own-created-through-the-key-factory-as-an-akp-key-is.md)).
A test that returns early where its algorithm is missing counts as passed, so a run can't tell a platform that ran the
test from one that didn't, and no job fails when its runner lacks an algorithm. These forces shape the answer:

- **CI's report.** CI's run on `main` at `8cf250d` reported 1,620 tests passed and none skipped. Read on 2026-12-11
  from [#48](https://github.com/NCodeGroup/Secrets/issues/48).
- **The runners.** `ubuntu-latest` is Ubuntu 26.04 with OpenSSL 3.5.5, which has ML-DSA, ML-KEM and SLH-DSA.
  `windows-latest` is Windows Server 2025, which has ML-DSA and ML-KEM from its November 2025 update and no SLH-DSA.
  Read on 2026-12-11 from #48 and
  [.NET cross-platform cryptography](https://learn.microsoft.com/dotnet/standard/security/cross-platform-cryptography#post-quantum-cryptography).
- **The test framework.** xUnit v2 decides a skip before the test runs. xUnit v3 has `Assert.Skip`,
  `Assert.SkipUnless` and `Assert.SkipWhen`, and on VSTest, which `build/dod.ps1` runs, a test they skip reports as
  skipped with its reason, as `NotExecuted` in a TRX file. With the packages `Directory.Packages.props` pins, 281 of
  the 939 tests of `NCode.Secrets.Tests` report as skipped on Windows 11 with `NCODE_SECRETS_REQUIRED_ALGORITHMS`
  unset: 277 post-quantum tests, most of them SLH-DSA's, each of which counts as passed where it returns early, and
  the 4 cases of `RequiredAlgorithmsTests`. Experiment run on 2026-12-11.
- **The template's test projects.** A test project on xUnit v3 references `xunit.v3.mtp-off`, with
  `xunit.runner.visualstudio` and `Microsoft.NET.Test.Sdk`, and builds as an executable, as
  `.github/instructions/csharp-tests.instructions.md` says.

## Decision

**A test that needs what the platform lacks reports as skipped, with its reason, and each CI job fails when its
platform lacks a post-quantum algorithm the job names.**

1. **xUnit v3.** Every test project runs on xUnit v3 through VSTest, as the template's test conventions write it.
2. **Skipped, with a reason.** A test that needs an algorithm calls `Assert.SkipUnless` with its `IsSupported`, and a
   test of the refusal where an algorithm is missing calls `Assert.SkipWhen`. Each reason names the algorithm and what
   the test needs; `NCode.Secrets.Tests` keeps them in `PostQuantumSkipReasons`.
3. **No early return.** `NCS0007`, a rule of `analyzers/NCode.Secrets.Analyzers`, fails the build on a method with
   `[Fact]` or `[Theory]` that returns from an `if` without an `else` whose condition reads a member named
   `Is…Supported`, or from a `catch` of `PlatformNotSupportedException`.
4. **Required algorithms.** `RequiredAlgorithmsTests` reads `NCODE_SECRETS_REQUIRED_ALGORITHMS`, a comma-separated
   list of `ML-DSA`, `ML-KEM` and `SLH-DSA`. It fails for each algorithm the list names that the platform lacks, and
   for a name that is none of the three, and skips where the variable names none, as on a developer's machine.
5. **What each job requires.** `.github/workflows/ci.yml` sets the variable to `ML-DSA,ML-KEM,SLH-DSA` on the Linux
   job's gate and to `ML-DSA,ML-KEM` on the Windows job's tests, and the Windows job uploads its TRX files as
   `test-results-windows`, beside the Linux job's `test-results`.

This amends
[ADR-1590](1590-an-akp-key-is-created-through-the-key-factory-as-an-rsa-or-elliptic-curve-key-is.md)'s consequence
that its tests no-op where `MLDsa.IsSupported` is false, ADR-1597's consequence that each test asserts the refusal
where the platform lacks the algorithm, which such a test does as one skipped elsewhere, and
[ADR-1594](1594-the-product-carries-ncode-joses-analyzer-rules-banned-api-lists-and-build-guards-as-copies-of-its-own.md)
decision 1, whose analyzer carries `NCS0007` beside the rules it copies.

## Options considered

- **Early returns, counted in a log line.** Rejected: the run still reports each test as passed, and no check reads
  the log.
- **A custom fact attribute that sets `Skip` from `IsSupported`.** Rejected: each algorithm and its refusal need an
  attribute of their own, the check sits apart from the test, and the template's conventions take test projects to
  xUnit v3, whose asserts skip from inside the test with the reason beside the check.
- **Fail CI on any skipped test.** Rejected: the Windows job has no SLH-DSA, so its SLH-DSA tests skip by design, and
  on each platform the refusal tests of the algorithms it has skip.
- **A script that reads each job's test report for the skipped algorithms.** Rejected: a test that reads one variable
  fails the job, and a developer's run too, with no script to keep beside the workflow.
- **xUnit v3, skipped tests, a rule against early returns and a required list per job (chosen).**

## Consequences

- A run on a platform without an algorithm lists that algorithm's tests as skipped, each with its reason, and counts
  as passed only tests that ran.
- The refusal tests of an algorithm skip where the platform has it: on Linux those of ML-KEM and SLH-DSA, and on
  Windows those of ML-KEM.
- A job whose runner image loses an algorithm fails in `RequiredAlgorithmsTests` until the workflow's list or the
  image changes.
- A test of another capability, such as SHAKE256, skips the same way, and `NCS0007` refuses its early return too.
- Smell: a `#pragma warning disable NCS0007`, or a skip reason that doesn't say what the test needs.

## References

- [ADR-1590](1590-an-akp-key-is-created-through-the-key-factory-as-an-rsa-or-elliptic-curve-key-is.md),
  [ADR-1594](1594-the-product-carries-ncode-joses-analyzer-rules-banned-api-lists-and-build-guards-as-copies-of-its-own.md)
  and
  [ADR-1597](1597-ml-kem-and-slh-dsa-keys-are-key-types-of-their-own-created-through-the-key-factory-as-an-akp-key-is.md)
- [PlatformEarlyReturnAnalyzer.cs](../../analyzers/NCode.Secrets.Analyzers/PlatformEarlyReturnAnalyzer.cs),
  [RequiredAlgorithmsTests.cs](../../tests/NCode.Secrets.Tests/RequiredAlgorithmsTests.cs) and
  [ci.yml](../../.github/workflows/ci.yml)
- [What's new in xUnit v3](https://xunit.net/docs/getting-started/v3/whats-new)
- [#48](https://github.com/NCodeGroup/Secrets/issues/48) (this decision)
