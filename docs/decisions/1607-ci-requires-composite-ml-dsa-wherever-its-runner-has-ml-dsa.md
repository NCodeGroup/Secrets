# 1607. CI requires composite ML-DSA wherever its runner has ML-DSA

- **Status:** Accepted
- **Date:** 2026-12-11
- **Deciders:** NCode Group
- **Amends:** 1606

## Context

Each CI job names in `NCODE_SECRETS_REQUIRED_ALGORITHMS` the post-quantum algorithms its runner has, and
`RequiredAlgorithmsTests` fails the job where the platform lacks one, whose own tests report as skipped
([ADR-1606](1606-a-test-is-skipped-where-the-platform-lacks-what-it-needs-and-ci-requires-each-post-quantum-algorithm-its-runner-has.md)).
ADR-1606's list names `ML-DSA`, `ML-KEM` and `SLH-DSA`. The tests of composite ML-DSA keys
([ADR-1605](1605-composite-ml-dsa-keys-are-a-key-type-of-their-own-created-through-the-key-factory-and-refused-where-the-platform-lacks-their-combination.md))
skip where `CompositeMLDsa.IsSupported` is false, so without a name of its own in the list, a runner that lacks
composite ML-DSA reports them as skipped and no job fails. These facts decide which jobs require it:

- **.NET builds composite ML-DSA on the platform's ML-DSA.** In the LTS the test projects target,
  `CompositeMLDsa.IsSupported` is the platform's ML-DSA support, on Windows and on Linux alike, and a combination is
  supported where its ML-DSA parameter set is and its traditional algorithm is RSA, or ECDSA on P-256, P-384 or
  P-521. Read on 2026-12-11 from dotnet/runtime's sources at the tag the References link.
- **Both runners have ML-DSA.** `ubuntu-latest` has OpenSSL 3.5.5, and `windows-latest` is Windows Server 2025 with
  its November 2025 update, which has ML-DSA and ML-KEM, as ADR-1606 records. Microsoft's announcement of that update
  names Windows Server 2025 among the platforms with ML-DSA. Read on 2026-12-11.
- **Microsoft's support table lags.** The .NET cross-platform cryptography page, updated on 2026-12-08, lists
  composite ML-DSA on Windows for "Windows 11 Insiders (Latest)" alone, and only its four combinations with ECDSA on
  P-256 or P-384, as it lists ML-DSA itself on Windows for Insiders alone, which Windows Server 2025 has. Read on
  2026-12-11.
- **A Windows machine agrees with the sources.** On Windows 11 version 26H1, with the runtime of the LTS the test
  projects target, `CompositeMLDsa.IsSupported` is true and `CompositeMLDsa.IsAlgorithmSupported` is true for 13 of the
  eighteen combinations, all but the two Ed25519, the Ed448 and the two brainpool ones, as the sources' rule gives.
  Experiment run on 2026-12-11.

## Decision

**`NCODE_SECRETS_REQUIRED_ALGORITHMS` also takes `Composite-ML-DSA`, which `RequiredAlgorithmsTests` checks with
`CompositeMLDsa.IsSupported`, and both CI jobs require it.**

1. **The name.** `RequiredAlgorithmsTests` reads `Composite-ML-DSA` beside `ML-DSA`, `ML-KEM` and `SLH-DSA`, fails
   for it where `CompositeMLDsa.IsSupported` is false, and fails for a name that is none of the four.
2. **Both jobs.** `.github/workflows/ci.yml` sets the variable to `ML-DSA,ML-KEM,SLH-DSA,Composite-ML-DSA` on the
   Linux job's gate and to `ML-DSA,ML-KEM,Composite-ML-DSA` on the Windows job's tests.

This amends ADR-1606 decisions 4 and 5, whose list names three algorithms.

## Options considered

- **Leave composite ML-DSA out of the list.** Rejected: a runner without it reports the composite tests as skipped,
  and no job fails.
- **Require it on Linux alone.** Rejected: Microsoft's table names no Windows Server for composite ML-DSA, but .NET
  builds it on the ML-DSA the Windows job already requires, so a Windows job without it lacks what its platform
  should have.
- **Check one combination, such as `MLDSA65-ECDSA-P256-SHA512`, with `CompositeMLDsa.IsAlgorithmSupported`.**
  Rejected: in the LTS the test projects target, a combination of RSA, or of ECDSA on P-256, P-384 or P-521, is
  supported wherever `CompositeMLDsa.IsSupported` is true, and each composite test already checks the combination it
  names.
- **`Composite-ML-DSA`, checked with `CompositeMLDsa.IsSupported`, on both jobs (chosen).**

## Consequences

- A job whose runner lacks composite ML-DSA fails in `RequiredAlgorithmsTests`, beside the failure for `ML-DSA`
  where the runner lacks ML-DSA too.
- A .NET release that builds composite ML-DSA on the platform's own implementation, such as CNG's, can support it
  apart from ML-DSA: the Windows job then fails until the workflow's list or the image changes, as ADR-1606 says of
  any algorithm.
- Smell: a composite ML-DSA test reported as skipped by the Linux or the Windows job.

## References

- [ADR-1605](1605-composite-ml-dsa-keys-are-a-key-type-of-their-own-created-through-the-key-factory-and-refused-where-the-platform-lacks-their-combination.md):
  Composite ML-DSA keys are a key type of their own, created through the key factory and refused where the platform
  lacks their combination
- [ADR-1606](1606-a-test-is-skipped-where-the-platform-lacks-what-it-needs-and-ci-requires-each-post-quantum-algorithm-its-runner-has.md):
  A test is skipped where the platform lacks what it needs, and CI requires each post-quantum algorithm its runner has
- [RequiredAlgorithmsTests.cs](../../tests/NCode.Secrets.Tests/RequiredAlgorithmsTests.cs) and
  [ci.yml](../../.github/workflows/ci.yml)
- dotnet/runtime's sources, at the tag read on 2026-12-11:
  [CompositeMLDsaImplementation.Windows.cs](https://github.com/dotnet/runtime/blob/v10.0.16/src/libraries/Common/src/System/Security/Cryptography/CompositeMLDsaImplementation.Windows.cs),
  [CompositeMLDsaImplementation.OpenSsl.cs](https://github.com/dotnet/runtime/blob/v10.0.16/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/CompositeMLDsaImplementation.OpenSsl.cs)
  and
  [CompositeMLDsaManaged.cs](https://github.com/dotnet/runtime/blob/v10.0.16/src/libraries/Common/src/System/Security/Cryptography/CompositeMLDsaManaged.cs)
- [.NET cross-platform cryptography](https://learn.microsoft.com/dotnet/standard/security/cross-platform-cryptography#composite-ml-dsa)
  and
  [Microsoft's announcement](https://techcommunity.microsoft.com/blog/microsoft-security-blog/post-quantum-cryptography-apis-now-generally-available-on-microsoft-platforms/4469093)
- [#67](https://github.com/NCodeGroup/Secrets/issues/67) (this decision)
