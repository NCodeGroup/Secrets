# 1667. Key material imports are fuzzed with SharpFuzz and libFuzzer, and only a documented failure refuses an input

- **Status:** Accepted (amended by 1724)
- **Date:** 2026-12-14
- **Deciders:** NCode Group

## Context

NCode.Secrets reads key material a host doesn't control: PEM, PKCS#8, SubjectPublicKeyInfo, certificates and PKCS#12
through `ISecretKeyFactory` and each key type's descriptor, the SubjectPublicKeyInfo a key management service returns
for a remote key
([ADR-1575](1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md),
[ADR-1604](1604-a-remote-key-is-also-an-ml-dsa-slh-dsa-or-ml-kem-key-and-an-ml-kem-key-decapsulates-through-an-operation-of-its-own.md)),
and files and text through the configuration loader
([ADR-1596](1596-a-protected-key-is-imported-through-the-key-factory-and-its-family-is-read-from-its-pem-label-or-pkcs8-algorithm.md),
[ADR-1598](1598-keys-listed-in-configuration-load-as-the-host-starts-and-reload-on-change-and-an-entry-the-model-refuses-fails-the-load.md)).
Each import documents how it refuses an input: a `CryptographicException`, a `NotSupportedException`, its
`PlatformNotSupportedException` included, or an `ArgumentException`, and the loader an `InvalidOperationException`
with a fixed reason. The tests check the inputs someone thought of. These forces shape how the rest are found:

- **.NET has a coverage-guided fuzzer.** SharpFuzz instruments .NET assemblies and runs a target under libFuzzer
  through libfuzzer-dotnet, a small native bridge built from one C++ file, on Linux.
- **The hosted fuzzing services don't take .NET.** ClusterFuzzLite supports C, C++, JVM languages, Go, Python, Rust
  and Swift (its README, read 2026-12-14).
- **No private key is committed.** A seed corpus of keys would hold private key armor, which `AGENTS.md` forbids in any
  committed file.
- **A finding can be a vulnerability.** [SECURITY.md](../../SECURITY.md) sends one to a private security advisory,
  while a public repository's workflow runs and artifacts are public.

## Decision

**Each entry point that reads untrusted key material is a SharpFuzz target that libFuzzer runs for a fixed time, on a
schedule and on a pull request that changes the harness; an input fails its target when the import throws anything but
its documented failure, takes more than 10 seconds or allocates more than 1 GiB.**

1. **The harness.** `tests/NCode.Secrets.Fuzz`, a console project the build compiles and nothing packs
   ([ADR-1657](1657-a-project-outside-src-sets-ispackable-to-false-in-its-own-project-file-the-file-the-templates-scripts-read.md)),
   runs a target under libFuzzer, replays saved inputs through one, writes the seed corpus or lists the targets. It
   references SharpFuzz, and `.config/dotnet-tools.json` pins the `sharpfuzz` tool at the same version.
2. **The targets.** `pem`, `pkcs8`, `spki`, `certificate` and `pkcs12` read one format of any key family;
   `configuration` starts a host whose one configured key the input holds; `rsa`, `ecc`, `symmetric`, `ml-dsa`,
   `slh-dsa`, `ml-kem` and `composite-ml-dsa` read one key kind in every format the key factory reads; `remote` reads
   a SubjectPublicKeyInfo as the public key of a remote RSA, elliptic-curve, ML-DSA, ML-KEM and SLH-DSA key, each
   bound to a fixed mapping row of its kind and to a provider that reaches no service.
3. **A finding.** A target ignores a `CryptographicException`, a `NotSupportedException` and an `ArgumentException` of
   that exact type, so an `ArgumentOutOfRangeException` from a slice is a finding. The `configuration` target ignores
   an `OptionsValidationException` and the loader's refusals, except the one whose reason is "it cannot be loaded",
   which names an exception the loader doesn't expect. libFuzzer fails an input that runs more than 10 seconds, and
   `DOTNET_GCHeapHardLimit` turns an allocation past 1 GiB into an `OutOfMemoryException`.
4. **The seeds.** The harness generates the seed corpus each run, as the tests build their keys: a key of each kind the
   platform supports in each format its targets read, a certificate and a PKCS#12 file. A target whose kind the
   platform lacks has no seeds, and the script fails it.
5. **The runs.** `build/Invoke-Fuzz.ps1` builds libfuzzer-dotnet from its source at a pinned commit whose SHA-256 it
   checks, publishes the harness, instruments `NCode.Secrets.dll` and `NCode.Secrets.Abstractions.dll`, and fuzzes one
   target for a number of seconds. `.github/workflows/fuzz.yml` runs every target for 300 seconds each day and for 60
   seconds on a pull request that changes the harness, the script, the tool's pin, the workflow, the `install-dotnet`
   action it runs or the script that action runs, on `ubuntu-latest`, and keeps a failing input as an artifact for 14
   days.
6. **A finding's path.** A finding is reduced with libFuzzer's `-minimize_crash`, reported as an issue, or privately as
   a security advisory when it is a vulnerability, whose run artifact is then deleted, and fixed with a regression test
   that imports the reduced input.

## Options considered

- **AFL through SharpFuzz.** Rejected: it needs AFL built from source on the runner, and libFuzzer's bridge is one C++
  file clang builds.
- **Property tests with FsCheck in the test projects.** Rejected: they generate inputs without coverage feedback, run
  in every build, and need a fixed budget small enough for the gate.
- **ClusterFuzzLite.** Rejected: it doesn't run a .NET target.
- **Committed seed files.** Rejected: they would hold private keys, and generated ones serve as well.
- **SharpFuzz and libFuzzer in a scheduled workflow (chosen).**

## Consequences

- Each target runs with one command on Linux, and on any platform in the Linux image `AGENTS.md` names.
- Only the key model's assemblies are instrumented, so libFuzzer's coverage feedback reaches the key model's own code
  and mutates the inputs of the .NET libraries it calls without guidance.
- A scheduled run tests the default branch's newest commit, so a finding there holds an agent's landing as
  [project-template ADR-0067](project-template/0067-a-failed-run-on-a-merge-commit-stops-the-line.md) says, until it is
  fixed or a re-run passes.
- A new entry point that reads key material adds a target, its seeds and its row in the workflow's matrix.
- Smell: a target that catches an exception its entry point doesn't document, or a committed seed file.

## References

- [tests/NCode.Secrets.Fuzz](../../tests/NCode.Secrets.Fuzz/README.md), [build/Invoke-Fuzz.ps1](../../build/Invoke-Fuzz.ps1)
  and [fuzz.yml](../../.github/workflows/fuzz.yml)
- [SharpFuzz](https://github.com/Metalnem/sharpfuzz) and [libfuzzer-dotnet](https://github.com/Metalnem/libfuzzer-dotnet)
- [ClusterFuzzLite](https://github.com/google/clusterfuzzlite)
- [#104](https://github.com/NCodeGroup/Secrets/issues/104) (this decision)
