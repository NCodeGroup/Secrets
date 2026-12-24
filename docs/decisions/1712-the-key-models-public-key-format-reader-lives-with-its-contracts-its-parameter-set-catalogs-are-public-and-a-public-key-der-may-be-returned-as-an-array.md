# 1712. The key model's public-key format reader lives with its contracts, its parameter-set catalogs are public, and a public key's DER may be returned as an array

- **Status:** Accepted (amended by 1713)
- **Date:** 2026-12-24
- **Deciders:** NCode Group
- **Amends:** 1603
- **Supersedes:** project-template ADR-0112, in part: its rule that an API writes binary output into a caller-supplied
  writer instead of returning a new `byte[]`, for a public key's DER read or exported for a caller that keeps it

## Context

A key type descriptor in another package, such as NCode.Jose's EdDSA one, reads a `PUBLIC KEY` PEM, imports a
`SubjectPublicKeyInfo` and names the post-quantum parameter sets, as the key model's own descriptors do. These forces
shape where that code lives and what shape it takes:

- **Copies in each package.** The key model's descriptors and NCode.Jose each found a `PUBLIC KEY` PEM, compared its
  label and decoded its base64, and NCode.Jose lists the ML-DSA parameter-set names in its own copy, because the key
  model's catalogs are internal (#219, #220).
- **Where helpers live.**
  [ADR-1603](1603-the-key-models-helpers-live-in-ncode-secrets-and-every-await-in-its-packages-takes-configureawait-false.md)
  (The key model's helpers live in NCode.Secrets, and every await in its packages takes ConfigureAwait(false))
  decision 1 keeps the contracts package to the contracts, their own members and the rules they define over their own
  data, and decision 2 puts a helper that composes a contract with work of its own in NCode.Secrets. A provider
  package references the contracts package alone, and a descriptor in another package implements a contract of it.
  `AsymmetricSecretKey`'s certificate hash and SPKI exports and `SecretKeyImportParameters.FromSubjectPublicKeyInfo`
  are members of a contract that read its own data, which decision 1 allows; a reader of PEM text is not.
- **Closed catalogs.** FIPS 203, 204 and 205 close the ML-KEM, ML-DSA and SLH-DSA parameter sets, and the BCL's
  `MLKemAlgorithm`, `MLDsaAlgorithm` and `SlhDsaAlgorithm` name each. A catalog over them is data a caller can't get
  wrong, and once public it is API that
  [ADR-1608](1608-the-public-api-is-stable-from-1-0-0-its-members-that-name-an-experimental-dotnet-type-included.md)
  (The public API is stable from 1.0.0, its members that name an experimental .NET type included) keeps until a
  major version.
- **Arrays for a caller that keeps them.** Project-template
  [ADR-0112](project-template/0112-binary-data-uses-spans-pooled-buffers-and-cleared-secrets.md) (Binary data uses
  spans, caller-owned writers, pooled buffers, and cleared secrets) decision 1 writes binary output into a
  caller-supplied writer instead of returning a new `byte[]`. A public key's DER holds no secret, and the key model's
  callers store it, compare it in a test or hand it to a .NET API that takes an array; each wrote the same
  writer-then-copy wrapper (#219).

## Decision

**`PublicKeyPem`, the reader of a `PUBLIC KEY` PEM, lives in the contracts package beside the members that import and
export a key's `SubjectPublicKeyInfo`; the ML-DSA, ML-KEM and SLH-DSA parameter-set catalogs are public; and a member
that reads or exports a public key's DER may return a `byte[]` beside a span or writer form.**

1. **The reader lives with the contracts.** `PublicKeyPem` in `NCode.Secrets.KeyMaterial` of
   `NCode.Secrets.Abstractions` finds a `PUBLIC KEY` PEM, checks its label and decodes its DER, and holds no key
   material and rents no buffer, so a descriptor in any package that references the contracts reads a PEM as the key
   model's do. This amends ADR-1603 decision 1, whose list of what the contracts package holds gains the format reader
   of the public keys its contracts import and export.
2. **The SPKI hash and comparison stay in NCode.Secrets.** `TryComputeSubjectPublicKeyInfoHash` and `HasSamePublicKey`
   rent a buffer and compose two keys, so they stay helpers of NCode.Secrets, as ADR-1595 decisions 4 and 6 place them;
   `TryComputeCertificateHash` reads only the key's own certificate, so it is a member of `AsymmetricSecretKey`.
3. **The catalogs are public.** `MlDsaParameterSets`, `MlKemParameterSets` and `SlhDsaParameterSets` in
   `NCode.Secrets.KeyTypes` list their algorithm's BCL parameter sets and find one by name, and the ML-DSA and ML-KEM
   ones by public key size. A parameter set a FIPS revision adds is appended to its catalog, which no caller's code
   breaks.
4. **A public key's DER may be an array.** A member that reads or exports a public key's DER for a caller that keeps
   it, `PublicKeyPem.ReadSubjectPublicKeyInfo(string)` and `AsymmetricSecretKey.ExportSubjectPublicKeyInfo()`, may
   return a `byte[]` beside a span or writer form of the same data. Code that reads the DER only during a call, such
   as a hash, a comparison or a remote key provider's read of a PEM, uses the writer form or rents, as ADR-0112
   decision 2 says.
5. **The reader names its own parameter.** It refuses a malformed PEM or another label with an `ArgumentException`
   whose `ParamName` is `pem`, and a descriptor passes that exception on, as the RSA, elliptic-curve and ML-DSA
   descriptors' refusal names their own helper's parameter.

## Options considered

- **`PublicKeyPem` in NCode.Secrets.** Rejected: a provider package and a descriptor in another package would
  reference the implementation package for a dozen lines, or keep their copies.
- **Keep the ML-KEM and SLH-DSA catalogs internal, or expose a lookup by name alone.** Rejected: NCode.Jose and a
  descriptor in another package need the same names and sizes, and a lookup without the list makes each caller keep
  the list again.
- **Writer and span forms alone.** Rejected: every caller that keeps the DER writes the same wrapper again, which is
  the copy #219 removes.
- **Translate the reader's `ParamName` in each descriptor.** Rejected: each call site gains a catch and a rethrow, or
  the public reader gains a parameter for its caller's parameter name, and `pem` already names the PEM text the caller
  passed inside its parameters.
- **The reader with the contracts, public catalogs and array forms beside the writer forms (chosen).**

## Consequences

- NCode.Jose's EdDSA descriptor reads a `PUBLIC KEY` PEM and names a parameter set from the key model's packages, and
  drops its copies.
- The three catalogs and both array forms are public API until a major version; a new parameter set is an addition.
- An exception from a descriptor's PEM import may name `pem`, a parameter the caller didn't pass.
- Smell: a public member of the contracts package that rents a buffer or holds key material, a `byte[]` member that
  returns a secret or has no span or writer form beside it, or code that takes the array form and drops it within the
  call.

## References

- `src/NCode.Secrets.Abstractions/KeyMaterial/PublicKeyPem.cs` — the reader
- `src/NCode.Secrets.Abstractions/KeyTypes/MlDsaParameterSets.cs`, `MlKemParameterSets.cs` and
  `SlhDsaParameterSets.cs` — the catalogs
- [ADR-1595](1595-every-asymmetric-key-says-whether-it-holds-its-private-half-and-a-collections-current-key-is-the-active-match-that-activated-last.md):
  Every asymmetric key says whether it holds its private half, and a collection's current key is the active match that
  activated last — where the SPKI hash lives
- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) and
  [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final), NIST
