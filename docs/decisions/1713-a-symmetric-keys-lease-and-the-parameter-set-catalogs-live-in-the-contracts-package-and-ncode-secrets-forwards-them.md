# 1713. A symmetric key's lease and the parameter-set catalogs live in the contracts package, and NCode.Secrets forwards them

- **Status:** Accepted (amended by 1719, 1747)
- **Date:** 2026-12-24
- **Deciders:** NCode Group
- **Amends:** 1603, 1712

## Context

NCode.Jose's packages reference `NCode.Secrets.Abstractions` and never `NCode.Secrets`, as NCodeGroup/Jose ADR-1592
decision 2 says, so a public type of `NCode.Secrets` is out of their reach. Four such types are ones they need:

- **The parameter-set catalogs.**
  [ADR-1712](1712-the-key-models-public-key-format-reader-lives-with-its-contracts-its-parameter-set-catalogs-are-public-and-a-public-key-der-may-be-returned-as-an-array.md)
  (The key model's public-key format reader lives with its contracts, its parameter-set catalogs are public, and a
  public key's DER may be returned as an array) decision 3 makes `MlDsaParameterSets`, `MlKemParameterSets` and
  `SlhDsaParameterSets` public in `NCode.Secrets`. Each lists closed data, the parameter sets FIPS 203, 204 and 205
  define, through the BCL's algorithm types, and reads nothing but that data: it rents no buffer and holds no key
  material. NCode.Jose keeps its own copy of the names ([NCodeGroup/Jose#508](https://github.com/NCodeGroup/Jose/issues/508)).
- **A symmetric key's lease.** `SymmetricSecretKeyExtensions.RentPrivateKey` writes a `SymmetricSecretKey`'s bytes
  into a sensitive buffer from NCode.Buffers and returns the lease that zeroes them.
  [ADR-1603](1603-the-key-models-helpers-live-in-ncode-secrets-and-every-await-in-its-packages-takes-configureawait-false.md)
  (The key model's helpers live in NCode.Secrets, and every await in its packages takes ConfigureAwait(false))
  decision 2 puts a helper that rents a buffer in `NCode.Secrets`, so NCode.Jose's symmetric algorithms export the
  key into a buffer they rent themselves ([NCodeGroup/Jose#505](https://github.com/NCodeGroup/Jose/issues/505)). The lease composes one member of the contract,
  `ExportPrivateKey`, with NCode.Buffers, which the contracts package depends on already (ADR-1603 decision 3), and
  the bytes it holds are the ones `ExportPrivateKey` hands any caller.
- **Shipped API.** NCode.Secrets 1.12.0 ships the four types, and
  [ADR-1608](1608-the-public-api-is-stable-from-1-0-0-its-members-that-name-an-experimental-dotnet-type-included.md)
  (The public API is stable from 1.0.0, its members that name an experimental .NET type included) keeps public API
  until a major version. A type that moves to another assembly breaks each caller compiled against the old one
  unless the old assembly forwards it with `[assembly: TypeForwardedTo]`, and package validation, which compares
  each package with its published baseline, fails a type that leaves a package without a forward (CP0001).

## Decision

**`MlDsaParameterSets`, `MlKemParameterSets`, `SlhDsaParameterSets` and `SymmetricSecretKeyExtensions` live in
`NCode.Secrets.Abstractions`, in the namespaces they have in `NCode.Secrets`, and `NCode.Secrets` forwards each to
it.**

1. **The catalogs are contract data.** A catalog of closed parameter sets is data the contracts define, which
   ADR-1603 decision 1's list of what the contracts package holds gains, beside the `PublicKeyPem` that ADR-1712
   decision 1 adds. This amends ADR-1712 decision 3, which places the catalogs in `NCode.Secrets`.
2. **A symmetric key's lease lives with its key.** `RentPrivateKey` rents a sensitive buffer, exports the key's own
   bytes into it and returns the lease that zeroes them, composing only `SymmetricSecretKey`'s member with
   NCode.Buffers. This amends ADR-1603 decision 2: a helper that rents a sensitive buffer for a key's own export,
   and composes nothing but that key's members with NCode.Buffers, lives with the key in the contracts package.
   Every other helper decision 2 names, one that protects, unprotects or imports key material, checks a key against
   an algorithm's sizes or composes two keys, stays in `NCode.Secrets`.
3. **NCode.Secrets forwards each moved type.** Its `AssemblyInfo.cs` holds an `[assembly: TypeForwardedTo]` for
   each, so code compiled against `NCode.Secrets` 1.12.0 or earlier finds the types in the contracts package. Its
   `PublicAPI.Shipped.txt` lists each moved member with the analyzer's suffix
   `(forwarded, contained in NCode.Secrets.Abstractions)`, which records a move, not a removal: the change that
   releases the move runs `Update-PublicApi.ps1 -Release`, which folds the `*REMOVED*` lines and the forwarded lines
   into that file, and the contracts package's `PublicAPI.Shipped.txt` lists the moved members. A type that moves out of `NCode.Secrets` later takes the same forward.

## Options considered

- **Keep the types in NCode.Secrets and let NCode.Jose reference it.** Rejected: NCodeGroup/Jose ADR-1592 decision 2
  keeps NCode.Jose's packages on the contracts, so the host chooses the implementation.
- **Copies in NCode.Jose.** Rejected: two lists of a FIPS's parameter sets can drift, and a copy of the lease is a
  second piece of code that must zero a key's bytes.
- **New types in the contracts package beside the old ones.** Rejected: two public types with one name in one
  namespace collide for a caller that references both packages, and new names leave two APIs for one job.
- **Move the types without a forward.** Rejected: it breaks each caller compiled against 1.12.0, which package
  validation refuses and ADR-1608 allows only in a major version.
- **Move the four types to the contracts package and forward them (chosen).**

## Consequences

- NCode.Jose's packages call `RentPrivateKey` and name a parameter set from the contracts package, and drop their
  copies.
- A caller's source and binaries stay valid: the namespaces stay, the forwards keep compiled code working, and a
  project that references `NCode.Secrets` references the contracts package too.
- The contracts package holds one public static class that rents a buffer, `SymmetricSecretKeyExtensions`.
- Smell: a helper in the contracts package that rents a buffer for anything but its key's own export, protects,
  unprotects or imports key material, or composes two keys; or a public type that leaves `NCode.Secrets` without a
  `TypeForwardedTo`.

## References

- `src/NCode.Secrets.Abstractions/Keys/SymmetricSecretKeyExtensions.cs` — the lease
- `src/NCode.Secrets.Abstractions/KeyTypes/MlDsaParameterSets.cs`, `MlKemParameterSets.cs` and
  `SlhDsaParameterSets.cs` — the catalogs
- `src/NCode.Secrets/AssemblyInfo.cs` — the forwards
- [Type forwarding in the common language runtime](https://learn.microsoft.com/dotnet/standard/assembly/type-forwarding),
  Microsoft Learn, read on 2026-12-24
- [#228](https://github.com/NCodeGroup/Secrets/issues/228), this decision, and [NCodeGroup/Jose#505](https://github.com/NCodeGroup/Jose/issues/505) and [#508](https://github.com/NCodeGroup/Jose/issues/508), which
  need it
