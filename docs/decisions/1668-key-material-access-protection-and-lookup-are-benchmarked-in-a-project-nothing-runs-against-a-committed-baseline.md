# 1668. Key material access, protection and lookup are benchmarked in a project nothing runs, against a committed baseline

- **Status:** Accepted (amended by 1706, 1707)
- **Date:** 2026-12-14
- **Deciders:** NCode Group

## Context

Every signature and decryption with a local key rents the key's unprotected material and returns it, which unprotects
it from the in-memory protection
([ADR-1540](1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md));
and a host resolves the key from a key collection, by its key id or as the current key at an instant
([ADR-1595](1595-every-asymmetric-key-says-whether-it-holds-its-private-half-and-a-collections-current-key-is-the-active-match-that-activated-last.md)).
A change to any of them changes the cost of every operation, and only a measurement says by how much. These forces
shape where the measurements live:

- **A measurement needs a Release build outside a test host.** BenchmarkDotNet refuses a Debug build, and the tests
  run under the test host.
- **Shared runners are noisy.** A number from a CI runner varies with its neighbours, so it proves nothing about a
  change.
- **A key kind runs only where the platform has it.** The .NET cryptography on a Windows development machine lacks
  SLH-DSA, and the Linux image `AGENTS.md` names has every key kind.
- **NCodeGroup/Jose measures its primitives the same way**
  ([NCodeGroup/Jose ADR-1556](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1556-primitives-are-benchmarked-in-a-project-the-build-compiles-and-nothing-runs.md)).

## Decision

**The operations every signature and decryption pays for are measured in a BenchmarkDotNet project that the build
compiles and nothing runs, and a full run of it on one documented machine is committed as the baseline.**

1. **The project.** `benchmarks/NCode.Secrets.Benchmarks`, a console project listed in the solution.
   `benchmarks/Directory.Build.props` imports the root `Directory.Build.props` and sets `IsPackable` to `false`, which
   the project file repeats
   ([ADR-1657](1657-a-project-outside-src-sets-ispackable-to-false-in-its-own-project-file-the-file-the-templates-scripts-read.md)),
   and the project references the .NET release's packages that BenchmarkDotNet brings at an older band, so they stay
   on the target framework's band.
2. **The benchmarks.** `KeyMaterialBenchmarks` rents and returns a key's unprotected material for each key kind;
   `ProtectionBenchmarks` protects and unprotects 32 bytes, 1 KiB and 4 KiB; `KeyCreationBenchmarks` generates and
   imports a key of each kind; and `KeyLookupBenchmarks` resolves a key by its key id and by date from a collection of
   10, 100 and 1,000 keys. A benchmark of a key kind covers the kinds the platform supports, and every class reports
   allocations.
3. **Nothing runs them.** The build compiles them, so a change that breaks one fails the build; no test and no
   workflow runs them. `dotnet run -c Release` in the project folder runs every benchmark, and `--job Dry` runs each
   once, as a smoke check, exiting 1 when one fails.
4. **The baseline.** `benchmarks/NCode.Secrets.Benchmarks/Baseline/` holds the GitHub-flavored report of each class
   from one full run in the Linux image `AGENTS.md` names, which has every key kind, with BenchmarkDotNet's header of
   the machine, the operating system and the runtime. A change that optimizes one of these operations quotes the
   before and after tables from one machine, and records a new baseline when it moves one.

## Options considered

- **Benchmarks in a test project.** Rejected: they would run under the test host in a Debug build, which
  BenchmarkDotNet refuses.
- **Running the benchmarks in CI.** Rejected: shared runners give numbers that vary with their neighbours.
- **A baseline from a Windows machine.** Rejected: it lacks SLH-DSA, so one key kind would have no number.
- **A project nothing runs, with a committed baseline from the Linux image (chosen).**

## Consequences

- A regression shows only when someone runs the benchmarks and compares with the baseline, never as a failed check.
- The baseline's numbers hold for its machine alone: a comparison runs both sides on one machine.
- A new key kind or operation on this path adds its benchmark, and the next baseline records it.
- Smell: a baseline whose header names another machine than the run it is compared with, or a benchmark the build
  doesn't compile.

## References

- [benchmarks/NCode.Secrets.Benchmarks](../../benchmarks/NCode.Secrets.Benchmarks/README.md)
- [NCodeGroup/Jose ADR-1556](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1556-primitives-are-benchmarked-in-a-project-the-build-compiles-and-nothing-runs.md)
- [#105](https://github.com/NCodeGroup/Secrets/issues/105) (this decision)
