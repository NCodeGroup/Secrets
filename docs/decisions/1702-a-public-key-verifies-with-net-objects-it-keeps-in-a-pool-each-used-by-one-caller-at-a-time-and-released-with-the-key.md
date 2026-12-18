# 1702. A public key verifies with .NET objects it keeps in a pool, each used by one caller at a time and released with the key

- **Status:** Accepted (amended by 1706)
- **Date:** 2026-12-17
- **Deciders:** NCode Group
- **Amends:** 1701

## Context

A key that holds only its public half, such as a partner's elliptic-curve or ML-DSA key, exists to verify signatures,
and a host verifies with one such key many times, often for many requests at once. Its `ExportECDsa()` or
`ExportMLDsa()` imports the public half into a new .NET object on every call, and the caller disposes that object after
one verification. These forces shape how a key verifies without that import:

- **The import costs more than the verification.** NCodeGroup/Jose's `AsymmetricKeyBenchmarks` measured, on Windows,
  about 460 µs to import a P-256 `SubjectPublicKeyInfo` into a new `ECDsa` and about 100 µs for the verification
  itself ([NCodeGroup/Jose#389](https://github.com/NCodeGroup/Jose/issues/389), read 2026-12-17).
  `PublicKeyVerificationBenchmarks` in `benchmarks/NCode.Secrets.Benchmarks` measures both paths here, and its baseline,
  from one run in the Linux image `AGENTS.md` names, is committed in that project's `Baseline` folder, as
  [ADR-1668](1668-key-material-access-protection-and-lookup-are-benchmarked-in-a-project-nothing-runs-against-a-committed-baseline.md)
  decision 4 asks.
- **A .NET asymmetric algorithm object is not thread safe.** `RSA`, `ECDsa` and the others don't document their
  instance members as safe to call at once, and the .NET maintainers answer that using them concurrently leads to
  incorrect behavior ([dotnet/runtime#138651](https://github.com/dotnet/runtime/issues/138651), read 2026-12-17).
- **A key is not disposable.** `SecretKey` doesn't implement `IDisposable`, and adding it to a shipped base class has
  every caller's analyzers ask it to dispose the keys it holds, a break that waits for a new major version
  ([ADR-1608](1608-the-public-api-is-stable-from-1-0-0-its-members-that-name-an-experimental-dotnet-type-included.md)).
- **An export's caller owns what it returns.** `ExportECDsa()` and `ExportMLDsa()` return a new object that the
  caller disposes, so they can't hand out an object the key keeps.
- **Public material holds no secret.** An object made from a public half holds nothing beyond the public key, so it
  needs no zeroing when it is released.
- **ADR-1701 says a key keeps no platform object between operations.** Its decision 1 has every export of a private, a
  public and a remote key import a fresh object, and its Smell line names a key type that keeps a platform object in a
  field, which it wrote for the plaintext copy of private material that such an object holds
  ([ADR-1701](1701-a-key-holds-no-platform-object-between-operations-and-the-caller-that-exports-one-owns-and-disposes-it.md)).
  An object made from a public half alone holds no private material to leave outside the in-memory protection.

## Decision

**`EccSecretKey`, `RsaSecretKey`, `AkpSecretKey`, `SlhDsaSecretKey` and `CompositeMlDsaSecretKey` verify a signature
themselves, through `VerifyData`, and a key that holds only its public half keeps the .NET objects it verifies with in a
pool of its own, each object used by one caller at a time and released with the key.**

This record amends
[ADR-1701](1701-a-key-holds-no-platform-object-between-operations-and-the-caller-that-exports-one-owns-and-disposes-it.md):
a key that holds its private half still keeps no platform object between operations, and every export, on every key,
still returns a new object its caller owns and disposes. A key made from a public half alone, and a remote key, keep
objects that hold only public material, to verify with, and no export returns one of them, so ADR-1701 decision 1's rule
that a key keeps no object and its Smell line apply to an object made from private material, which this record never
allows.

1. **The member.** `EccSecretKey.VerifyData(data, signature, hashAlgorithm)` verifies an IEEE P1363 signature, as
   `ECDsa.VerifyData` does; `RsaSecretKey.VerifyData(data, signature, hashAlgorithm, padding)` verifies an RSA
   signature, as `RSA.VerifyData` does; and the `VerifyData(data, signature, context)` of `AkpSecretKey`,
   `SlhDsaSecretKey` and `CompositeMlDsaSecretKey` verifies an ML-DSA, SLH-DSA or composite ML-DSA signature, as
   `MLDsa.VerifyData`, `SlhDsa.VerifyData` and `CompositeMLDsa.VerifyData` do. Each is virtual, and its default body,
   in `NCode.Secrets.Abstractions`, where
   [ADR-1603](1603-the-key-models-helpers-live-in-ncode-secrets-and-every-await-in-its-packages-takes-configureawait-false.md)
   decision 1 puts a virtual member's default body, verifies with a new object that it disposes: an elliptic-curve or
   RSA key exports its `ECDsa` or `RSA`, and an AKP, SLH-DSA or composite ML-DSA key imports its public half alone, so
   verifying never unprotects such a key's private half. A key that holds its private half keeps that default, so no
   plaintext copy of its private material outlives one call.
2. **The pool.** `PublicEccSecretKey`, `PublicRsaSecretKey`, `PublicAkpSecretKey`, `PublicSlhDsaSecretKey` and
   `PublicCompositeMlDsaSecretKey` override `VerifyData` to lease an object from a `PublicKeyPool<T>` and verify with
   it; disposing the lease returns the object, also when the verification throws. The pool hands out a kept object
   when one is free and imports a new one when none is, so two verifications at once never share an object, and it
   keeps at most as many objects as the machine has processors, disposing each one returned beyond that. A remote key,
   whose private half a key management service holds, keeps its public half locally, and `RemoteEccSecretKey`,
   `RemoteRsaSecretKey`, `RemoteAkpSecretKey` and `RemoteSlhDsaSecretKey` override `VerifyData` the same way, with a
   pool of objects imported from that public half: a verification makes no call to the service, so the telemetry of
   remote key calls
   ([ADR-1599](1599-remote-key-calls-are-traced-and-measured-through-one-static-activity-source-and-meter-and-no-secret-reaches-telemetry.md))
   records none.
3. **Release.** The key never disposes the objects its pool keeps: they hold only public material, and each holds its
   native key in a safe handle, whose finalizer releases it once the key, and with it the pool, is collected.
4. **Exports.** `ExportECDsa()`, `ExportRSA()`, `ExportMLDsa()`, `ExportSlhDsa()` and `ExportCompositeMLDsa()` return a
   new object that the caller disposes, on a public key as on any other, so a caller that needs the .NET object itself
   keeps that contract.

## Options considered

- **One kept object behind a lock.** Rejected: each verification with a key waits for the one before it, so a host
  that verifies many tokens with its one current key verifies them one at a time.
- **One kept object shared without a lock.** Rejected: the .NET objects are not thread safe
  ([dotnet/runtime#138651](https://github.com/dotnet/runtime/issues/138651)).
- **A thread-local object per key.** Rejected: a `ThreadLocal<T>` keeps an object for every thread that ever verified
  with the key and must itself be disposed, which a key can't do.
- **Make `SecretKey` disposable.** Rejected: a break of the shipped API (ADR-1608), and a public key's objects hold
  nothing that a dispose must zero.
- **Return the kept object from `ExportECDsa()`.** Rejected: its callers dispose what it returns.
- **Microsoft.Extensions.ObjectPool.** Rejected: a dependency of every consumer for a pool of a few lines, whose
  policy object adds nothing here.
- **A pool per public key, released with the key (chosen).**

## Consequences

- A verification with a public key pays the import once for each object its pool creates, not once per call.
- A host keeps up to one .NET object per processor for each public or remote key it verifies with, until it drops the
  key and the collector finalizes their handles.
- ADR-1701's smell, a key type that keeps a platform object in a field, doesn't apply to a pool of objects made from a
  public half alone; it applies to an object made from private material and to a pool that hands out an object an
  export returned.
- Signing, and verifying with a key that holds its private half, export a new object per call. A remote key verifies
  with its pool, as a public key does, and its service signs.
- Smell: a pool that hands one object to two callers at once, or a kept object made from private material.

## References

- [ADR-1701](1701-a-key-holds-no-platform-object-between-operations-and-the-caller-that-exports-one-owns-and-disposes-it.md): the record this one amends.
- [src/NCode.Secrets/Keys/PublicKeyPool.cs](../../src/NCode.Secrets/Keys/PublicKeyPool.cs)
- [ADR-1603](1603-the-key-models-helpers-live-in-ncode-secrets-and-every-await-in-its-packages-takes-configureawait-false.md):
  the contracts package holds a virtual member's default body.
- [ADR-1668](1668-key-material-access-protection-and-lookup-are-benchmarked-in-a-project-nothing-runs-against-a-committed-baseline.md):
  the benchmarks and their baseline.
- [ADR-1599](1599-remote-key-calls-are-traced-and-measured-through-one-static-activity-source-and-meter-and-no-secret-reaches-telemetry.md):
  the telemetry of remote key calls, which a verification makes none of.
- [#138](https://github.com/NCodeGroup/Secrets/issues/138) (this decision)
