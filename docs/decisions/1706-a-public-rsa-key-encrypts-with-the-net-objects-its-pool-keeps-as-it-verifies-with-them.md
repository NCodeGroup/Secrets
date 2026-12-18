# 1706. A public RSA key encrypts with the .NET objects its pool keeps, as it verifies with them

- **Status:** Accepted
- **Date:** 2026-12-18
- **Deciders:** NCode Group
- **Amends:** 1668, 1702

## Context

A host that encrypts to an RSA key, such as a JSON Web Encryption whose `RSA-OAEP-256` key management wraps a content
encryption key to a recipient, holds the recipient's public half alone: a key made from a public half, or a remote key
whose private half a key management service holds. Its `ExportRSA()` imports that public half into a new `RSA` on every
call, and the caller disposes that object after one encryption. These forces shape how such a key encrypts without
that import:

- **The import is a large part of the encryption.** Planning NCode.Jose's use of the objects a key keeps
  ([NCodeGroup/Jose#422](https://github.com/NCodeGroup/Jose/issues/422)) found the import left in each `RSA-OAEP-256`
  encryption. NCodeGroup/Jose's committed benchmark baseline, from one run on an AMD Ryzen 7 9800X3D under Windows 11,
  measures about 8.6 µs to import an RSA-2048 public key into a new `RSA` and about 21.7 µs for a whole `RSA-OAEP-256`
  JSON Web Encryption, which pays for that import once
  ([BASELINE.md](https://github.com/NCodeGroup/Jose/blob/0bd465a2558d3df85926c7be2c8ad9a71bb41056/benchmarks/NCode.Jose.Benchmarks/BASELINE.md),
  its `AsymmetricKeyBenchmarks` and `JweBenchmarks` tables, read 2026-12-18). `PublicKeyEncryptionBenchmarks` in
  `benchmarks/NCode.Secrets.Benchmarks` measures both paths here, and its report, from a run of that class alone in
  the Linux image `AGENTS.md` names, is committed in that project's `Baseline` folder, as decision 4 says.
- **Such a key keeps `RSA` objects already.** A key made from a public half alone, and a remote RSA key, keep a pool of
  `RSA` objects ([src/NCode.Secrets/Keys/PublicKeyPool.cs](../../src/NCode.Secrets/Keys/PublicKeyPool.cs)) made from
  their public half, each used by one caller at a time, to verify with
  ([ADR-1702](1702-a-public-key-verifies-with-net-objects-it-keeps-in-a-pool-each-used-by-one-caller-at-a-time-and-released-with-the-key.md)
  decision 2).
- **Encryption needs the public half alone.** An `RSA` made from a public half encrypts as it verifies and holds
  nothing beyond the public key, which is why ADR-1702 lets a key keep it. ADR-1702 lets a key keep such objects to
  verify with, and says nothing of encryption.
- **An export's caller owns what it returns.** `ExportRSA()` returns a new object that the caller disposes
  ([ADR-1701](1701-a-key-holds-no-platform-object-between-operations-and-the-caller-that-exports-one-owns-and-disposes-it.md)),
  so it can't hand out an object the key keeps.
- **NCodeGroup/Jose encrypts through `RSA.Encrypt`.** Its `RsaOaepKeyManagementAlgorithm.WrapKey` exports the key's
  `RSA` and calls its `Encrypt(ReadOnlySpan<byte>, Span<byte>, RSAEncryptionPadding)`, which writes the encrypted
  content key into the caller's buffer.

The encryption benchmark's report meets one more force.
[ADR-1668](1668-key-material-access-protection-and-lookup-are-benchmarked-in-a-project-nothing-runs-against-a-committed-baseline.md)
decision 4 has the `Baseline` folder hold each benchmark class's report from one full run, and its five other reports
name an Intel Core i7-10700K, while the encryption benchmark's report names an AMD Ryzen 7 9800X3D. A full run on one
machine would replace those five reports, and with them the figures that the 1.7.0 release notes quote from
`PublicKeyVerificationBenchmarks`' report, which came from a run of that class alone.

## Decision

**`RsaSecretKey` encrypts with its public half itself, through `Encrypt`, and a key that holds only its public half,
as a remote RSA key does, encrypts with the `RSA` objects of the pool it verifies with.**

This record amends
[ADR-1702](1702-a-public-key-verifies-with-net-objects-it-keeps-in-a-pool-each-used-by-one-caller-at-a-time-and-released-with-the-key.md):
an RSA key made from a public half alone, and a remote RSA key, also encrypt with the objects they keep to verify
with. Those objects still hold only public material, one caller uses each at a time, and no export returns one of
them. It also amends ADR-1668 decision 4, as decision 4 below says, so that a benchmark class's report may come from
a run of its own.

1. **The member.** `RsaSecretKey.Encrypt(data, destination, padding)` encrypts the data with the key's public half and
   returns the number of bytes it writes, as `RSA.Encrypt(ReadOnlySpan<byte>, Span<byte>, RSAEncryptionPadding)` does.
   It is virtual, and its default body, in `NCode.Secrets.Abstractions`, exports the key's `RSA` through `ExportRSA()`
   and disposes it, as `VerifyData`'s default body does (ADR-1702 decision 1). A key that holds its private half keeps
   that default, so no object made from its private material outlives one call.
2. **The pool.** `PublicRsaSecretKey` and `RemoteRsaSecretKey` override `Encrypt` to lease an `RSA` from the
   `PublicKeyPool<RSA>` they verify with and encrypt with it; disposing the lease returns the object, also when the
   encryption throws. One pool serves both operations, so a key keeps no more objects than ADR-1702 decision 2 lets
   it. A remote key encrypts with the public half it holds: an encryption makes no call to the service, so the
   telemetry of remote key calls
   ([ADR-1599](1599-remote-key-calls-are-traced-and-measured-through-one-static-activity-source-and-meter-and-no-secret-reaches-telemetry.md))
   records none, and it refuses no row, as a verification refuses none:
   [ADR-1575](1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md)
   decision 4 binds the operations the service makes, and the key's `Use`, which the resolver takes from its row,
   says which keys a consumer encrypts to.
3. **Exports.** `ExportRSA()` returns a new object that its caller disposes, on every key, as ADR-1701 and ADR-1702
   decision 4 say.
4. **The baseline.** The `Baseline` folder of `benchmarks/NCode.Secrets.Benchmarks` holds each benchmark class's
   report from a run in the Linux image `AGENTS.md` names, and a class's report may come from a run of that class
   alone, so two reports may name different machines in their headers. A change that adds or moves a benchmark
   records the reports of the classes it adds or moves and leaves the others as they are, and a comparison still
   runs both sides on one machine, the one the report's header names.

## Options considered

- **Callers keep exporting an `RSA` for each encryption.** Rejected: each encryption pays the import, about two
  fifths of an `RSA-OAEP-256` JSON Web Encryption in NCodeGroup/Jose's baseline.
- **A second pool, for encryption.** Rejected: it doubles the objects a key keeps for no gain, since an `RSA` made
  from a public half encrypts and verifies alike and one caller uses it at a time either way.
- **A member that lends a pooled `RSA` to a callback.** Rejected: the callback can keep the object past its lease,
  while the pool hands it to another caller, and the .NET objects are not thread safe
  ([dotnet/runtime#138651](https://github.com/dotnet/runtime/issues/138651)).
- **`TryEncrypt`, which returns `false` for a short buffer.** Rejected: NCodeGroup/Jose calls `RSA.Encrypt`, which
  throws for a short buffer, and the member mirrors it as `VerifyData` mirrors `RSA.VerifyData`.
- **A pool on a key that holds its private half.** Rejected: ADR-1701 has such a key keep no platform object between
  operations, and ADR-1702 decision 1 keeps it on the default body; this record changes only the keys that keep a
  pool.
- **A remote key that encrypts through its service.** Rejected: a call costs a round trip for an operation its public
  half does locally, as it verifies locally.
- **`Encrypt` on `RsaSecretKey`, served by the pool a public or remote key verifies with (chosen).**

## Consequences

- An encryption with a public or remote RSA key pays the import once for each object its pool creates, not once per
  call, so NCodeGroup/Jose's `RsaOaepKeyManagementAlgorithm.WrapKey` can encrypt through `Encrypt` instead of
  `ExportRSA()`.
- A key that holds its private half encrypts with an `RSA` it exports for the one call, made from its private
  material, as it verifies.
- A remote RSA key whose row signs encrypts all the same, and nothing decrypts what it encrypted, since the key
  decrypts only as a decryption row says; a consumer picks the keys it encrypts to by their `Use`.
- Smell: an encryption that exports an `RSA` from a public or remote key whose `Encrypt` serves it, or a second pool
  on one key.

## References

- [ADR-1702](1702-a-public-key-verifies-with-net-objects-it-keeps-in-a-pool-each-used-by-one-caller-at-a-time-and-released-with-the-key.md):
  the record this one amends.
- [ADR-1701](1701-a-key-holds-no-platform-object-between-operations-and-the-caller-that-exports-one-owns-and-disposes-it.md):
  every export returns a new object its caller owns.
- [ADR-1575](1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md):
  a remote key acts only as its row's kind.
- [ADR-1599](1599-remote-key-calls-are-traced-and-measured-through-one-static-activity-source-and-meter-and-no-secret-reaches-telemetry.md):
  the telemetry of remote key calls, which an encryption makes none of.
- [ADR-1668](1668-key-material-access-protection-and-lookup-are-benchmarked-in-a-project-nothing-runs-against-a-committed-baseline.md):
  the benchmarks and their baseline, whose decision 4 this record amends.
- [src/NCode.Secrets/Keys/PublicKeyPool.cs](../../src/NCode.Secrets/Keys/PublicKeyPool.cs)
- [NCodeGroup/Jose's benchmark baseline](https://github.com/NCodeGroup/Jose/blob/0bd465a2558d3df85926c7be2c8ad9a71bb41056/benchmarks/NCode.Jose.Benchmarks/BASELINE.md)
  — the `AsymmetricKeyBenchmarks` and `JweBenchmarks` tables, read 2026-12-18
- [NCodeGroup/Jose#422](https://github.com/NCodeGroup/Jose/issues/422) — where the import left in an encryption was
  found
- [#157](https://github.com/NCodeGroup/Secrets/issues/157) (this decision)
