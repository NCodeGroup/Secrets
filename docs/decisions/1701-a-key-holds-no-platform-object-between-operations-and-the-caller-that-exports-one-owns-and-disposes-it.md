# 1701. A key holds no platform object between operations, and the caller that exports one owns and disposes it

- **Status:** Accepted (amended by 1702)
- **Date:** 2026-12-17
- **Deciders:** NCode Group
- **Amends:** 1540

## Context

A key that holds private material keeps it protected in memory and unprotects it for each use
([ADR-1540](1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md)).
An asymmetric key is used through a platform object, an `RSA`, `ECDsa`, `ECDiffieHellman`, `MLDsa`, `MLKem`, `SlhDsa`
or `CompositeMLDsa`, which its export method returns. A private key's export unprotects its PKCS#8 into a sensitive
rental, imports it into a fresh platform object and zeroes the rental, so a caller pays for the import on every
operation. These forces shape whether a key may keep that object between operations:

- **The import costs as much as the operation, or more.** In NCodeGroup/Jose's benchmark baseline, on one Windows
  machine, exporting a private key into a fresh platform object takes 470 µs for RSA-2048 and 612 µs for P-256, while
  signing with an object held across operations takes 300 µs and 125 µs, and a signature that exports its key takes
  770 µs and 805 µs. In this repository's baseline, on one Linux machine
  ([ADR-1668](1668-key-material-access-protection-and-lookup-are-benchmarked-in-a-project-nothing-runs-against-a-committed-baseline.md)),
  exporting a private key and disposing the object takes 286 µs for RSA-2048 and 30 µs for P-256. Each number holds
  for its own machine alone.
- **A platform object holds the plaintext.** It keeps a copy of the private material for as long as it is alive, in
  memory the platform's cryptographic library owns, outside the protection that ADR-1540 decision 1 gives the key's
  own material. ADR-1540 decision 2 leaves that copy open while the object is alive for an operation.
- **A key has no end of life to dispose an object at.** Neither `SecretKey` nor a key collection is `IDisposable`.
  When the configuration a host loads keys from changes, the configured keys' source publishes the keys it loads and
  drops the ones before, which a signature in flight may still use
  ([ADR-1598](1598-keys-listed-in-configuration-load-as-the-host-starts-and-reload-on-change-and-an-entry-the-model-refuses-fails-the-load.md)).
- **The caller of an export disposes what it returns.** Every call of an export in this repository's packages, such as
  a key's own `ExportSubjectPublicKeyInfo`, and in NCodeGroup/Jose's packages, such as its RSA and elliptic-curve
  signature algorithms, disposes the object when its operation ends.
- **A key is shared across threads.** One key serves every operation that resolves it, and the .NET API reference of
  `RSA` and of `ECDsa` says nothing of one instance used by several threads at once (read 2026-12-17), so one object
  shared by concurrent operations needs a lock or a pool.

## Decision

**A key keeps no platform object between operations: each export imports the key's material into a fresh platform
object, which belongs to its caller, and the caller disposes it. A caller that keeps an exported object across
operations keeps its plaintext copy alive for as long as it holds it, outside the in-memory protection.**

1. **Each export is a fresh object.** Every export method of every asymmetric key, `ExportRSA()`, `ExportECDsa()`,
   `ExportECDiffieHellman()`, `ExportMLDsa()`, `ExportMLKem()`, `ExportSlhDsa()` and `ExportCompositeMLDsa()`, of a
   private key, a public key and a remote key alike, imports the key's material into a fresh platform object on each
   call. No key, key collection or key factory keeps one or hands the same one out twice, and `SecretKey` is not
   `IDisposable`.
2. **The caller owns it.** The object an export returns belongs to its caller, which disposes it; the key never
   disposes it, reuses it or keeps a reference to it. Each export method's documentation says so.
3. **A caller that holds one.** The caller decides how long it keeps the object. Kept across operations, such as by a
   signer that signs a batch with one key, it saves the import on each operation after the first, and its plaintext
   copy stays in the platform's memory, where a dump, a crash report or a swap file can hold it, until the caller
   disposes it. ADR-1540 decision 2's limit covers that copy for as long as the caller holds the object, and the caller
   alone decides whether several threads use it at once.
4. **The guidance.** The documentation tells a caller to dispose the object as soon as the operation is done, and
   names what a caller that keeps it longer takes on.

## Options considered

- **A key keeps its platform object for its lifetime, behind a host's opt-in.** Rejected: the plaintext copy then
  lives as long as the key, in every dump of the process, which ADR-1540 rejects for plaintext in buffers; a key would
  have to be disposable, and every source of keys would have to dispose the keys it drops on a reload without
  disposing one a signature in flight still uses; every caller, which disposes the object it exports, would need
  another method that lends the object instead; and one object shared by concurrent operations needs a lock that
  serializes them or a pool of objects, each with a plaintext copy of its own.
- **A key keeps its platform object for a short time after its last use.** Rejected: it shortens the plaintext's life
  without bounding it by an operation, and keeps the disposal, lending and concurrency costs of the option above, with
  a timer besides.
- **Each export imports a fresh object, which its caller owns and disposes (chosen).** The import's cost stays on every
  operation, and the key keeps ADR-1540's bound: its plaintext is outside the protection only while a caller holds an
  object it exported.

## Consequences

- An operation with a local RSA or elliptic-curve key pays for the import each time, and the benchmarks of ADR-1668
  measure that cost; a change that lowers it quotes their before and after tables.
- A caller that needs the throughput holds the exported object under its own disposal and accepts its plaintext copy
  for that long. A host that wants neither the import nor the copy in its process uses a remote key, whose key
  management service holds its private half
  ([ADR-1575](1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md)).
- Smell: a key type that keeps a platform object in a field or a property, a `SecretKey` that implements
  `IDisposable`, or an export that returns an object an earlier call returned.

## References

- [ADR-1540](1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md):
  A secret key's private material stays encrypted in memory under a per-process AES-GCM key behind the key model's seam
  — the in-memory protection this record amends
- [ADR-1598](1598-keys-listed-in-configuration-load-as-the-host-starts-and-reload-on-change-and-an-entry-the-model-refuses-fails-the-load.md):
  Keys listed in configuration load as the host starts and reload on change, and an entry the model refuses fails the
  load
  — keys reload when their configuration changes
- [ADR-1668](1668-key-material-access-protection-and-lookup-are-benchmarked-in-a-project-nothing-runs-against-a-committed-baseline.md):
  Key material access, protection and lookup are benchmarked in a project nothing runs, against a committed baseline
  — the benchmarks and their baseline
- `src/NCode.Secrets.Abstractions/KeyMaterial/SecretKeyMaterialProtectorExtensions.cs` — `UnprotectPkcs8PrivateKey`,
  the import an RSA or elliptic-curve key's export makes
- `src/NCode.Secrets/Keys/DefaultRsaSecretKey.cs` and `src/NCode.Secrets/Keys/DefaultEccSecretKey.cs` — the exports of
  a private RSA and elliptic-curve key
- `benchmarks/NCode.Secrets.Benchmarks/Baseline/NCode.Secrets.Benchmarks.KeyMaterialBenchmarks-report-github.md`
  — this repository's numbers
- [NCodeGroup/Jose's benchmark baseline](https://github.com/NCodeGroup/Jose/blob/5328bd413347384e6aed23bb734702aac6ea9df9/benchmarks/NCode.Jose.Benchmarks/BASELINE.md)
  — the `AsymmetricKeyBenchmarks` table, read 2026-12-17
- [RSA](https://learn.microsoft.com/dotnet/api/system.security.cryptography.rsa) and
  [ECDsa](https://learn.microsoft.com/dotnet/api/system.security.cryptography.ecdsa) — the .NET API reference, read
  2026-12-17
- [NCodeGroup/Jose#389](https://github.com/NCodeGroup/Jose/issues/389) — where the import's cost was measured
- [#139](https://github.com/NCodeGroup/Secrets/issues/139) (this decision)
