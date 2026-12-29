# 1719. The key material protector's helpers live with the protector, and the algorithm-size checks are obsolete

- **Status:** Accepted (amended by 1747)
- **Date:** 2026-12-25
- **Deciders:** NCode Group
- **Amends:** 1603, 1713

## Context

A key type protects and unprotects its private material through `ISecretKeyMaterialProtector`, the seam
[ADR-1540](1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md)
(A secret key's private material stays encrypted in memory under a per-process AES-GCM key behind the key model's
seam) defines. `SecretKeyMaterialProtectorExtensions` holds the sequences that do it safely: `Protect` returns a
plaintext's protected form, `RentUnprotected` and `Unprotect<TWriter>` unprotect it into a sensitive buffer that is
zeroed after use, and `UnprotectPkcs8PrivateKey<T>` imports a PKCS#8 private key from its protected form. Each
composes only the protector's contract with NCode.Buffers and the BCL.

- **Where the protector's helpers are.**
  [ADR-1603](1603-the-key-models-helpers-live-in-ncode-secrets-and-every-await-in-its-packages-takes-configureawait-false.md)
  (The key model's helpers live in NCode.Secrets, and every await in its packages takes ConfigureAwait(false))
  decision 2 puts a helper that protects, unprotects or imports key material in `NCode.Secrets`, and
  [ADR-1713](1713-a-symmetric-keys-lease-and-the-parameter-set-catalogs-live-in-the-contracts-package-and-ncode-secrets-forwards-them.md)
  (A symmetric key's lease and the parameter-set catalogs live in the contracts package, and NCode.Secrets forwards
  them) decision 2 keeps it there. NCode.Jose's packages reference `NCode.Secrets.Abstractions` and never
  `NCode.Secrets`, as NCodeGroup/Jose ADR-1592 decision 2 says, so a key type of NCode.Jose writes the sequence
  itself or copies it; its OKP key type copies it ([NCodeGroup/Jose#500](https://github.com/NCodeGroup/Jose/issues/500)).
  The contracts package references NCode.Buffers already (ADR-1603 decision 3).
- **The algorithm-size checks.** `SecretKeyExtensions.Validate<T>` checks a key's type and its size against an
  algorithm's `KeySizes`, through `KeySizesUtility.IsLegalSize`. No code in the library calls either. The sizes
  an algorithm accepts are declared by the library that implements the algorithm, which checks a key against
  them itself, and a copy of that check in the key model invites further copies.
- **Shipped API.** NCode.Secrets 1.13.0 ships these types, and
  [ADR-1608](1608-the-public-api-is-stable-from-1-0-0-its-members-that-name-an-experimental-dotnet-type-included.md)
  (The public API is stable from 1.0.0, its members that name an experimental .NET type included) keeps public API
  until a major version. ADR-1713 decision 3 forwards a type that moves out of `NCode.Secrets`.

## Decision

**`SecretKeyMaterialProtectorExtensions` lives in `NCode.Secrets.Abstractions`, in `NCode.Secrets.KeyMaterial`,
and `NCode.Secrets` forwards it; `SecretKeyExtensions.Validate<T>` and `KeySizesUtility` are obsolete, and the
next major version removes them.**

1. **The protector's helpers live with the protector.** `SecretKeyMaterialProtectorExtensions`, with its four
   members `Protect`, `RentUnprotected`, `Unprotect<TWriter>` and `UnprotectPkcs8PrivateKey<T>`, lives in the
   contracts package, in the namespace of `ISecretKeyMaterialProtector`. This amends ADR-1603 decision 2 and
   ADR-1713 decision 2: a helper that protects, unprotects or imports key material through
   `ISecretKeyMaterialProtector`, and composes only that contract with NCode.Buffers and the BCL, lives with the
   protector in the contracts package. A helper that composes two keys stays in `NCode.Secrets`. `NCode.Secrets`
   forwards the type with `[assembly: TypeForwardedTo]` in its `AssemblyInfo.cs` and records the move in its
   public API files, as ADR-1713 decision 3 says.
2. **The algorithm-size checks are obsolete.** `SecretKeyExtensions.Validate<T>`, the `KeySizesUtility` class and
   both of its `IsLegalSize` overloads carry `[Obsolete]`, with a message that points to the algorithm library's
   own key check. They keep working through every 1.x version, as ADR-1608 requires, and the next major version
   removes them. No new helper that checks a key against an algorithm's sizes joins the key model.

## Options considered

- **Keep the protector's helpers in NCode.Secrets.** Rejected: a key type in a library that references only the
  contracts copies a sequence that must zero plaintext, and each copy is one more place it can go wrong.
- **New helpers in the contracts package beside the old ones.** Rejected: two public types with one name in one
  namespace collide for a caller that references both packages.
- **Move the type without a forward.** Rejected: it breaks each caller compiled against 1.13.0, which package
  validation refuses and ADR-1608 allows only in a major version.
- **Move the size checks to the contracts package too.** Rejected: the algorithm libraries declare and check their
  own sizes, so the move would keep an API that nothing in the library calls.
- **Remove the size checks now.** Rejected: ADR-1608 allows a removal only in a major version.
- **Move the protector's helpers with a forward, and obsolete the size checks (chosen).**

## Consequences

- A key type in a library that references only the contracts package protects and unprotects its material with
  the helpers the built-in key types call, and NCode.Jose drops its copy.
- A caller's source and binaries stay valid: the namespace stays, the forward keeps compiled code working, and a
  project that references `NCode.Secrets` references the contracts package too.
- A caller of `Validate<T>` or `IsLegalSize` sees warning CS0618, an error where warnings are errors, until it
  checks the key with its algorithm library or suppresses the warning.
- The contracts package holds two public static classes that rent a buffer: `SymmetricSecretKeyExtensions` and
  `SecretKeyMaterialProtectorExtensions`.
- Smell: a helper in the contracts package that composes two keys or checks a key against an algorithm's sizes; a
  new caller of `Validate<T>` or `KeySizesUtility` in the library; or either still public in a major version
  after 1.x.

## References

- `src/NCode.Secrets.Abstractions/KeyMaterial/SecretKeyMaterialProtectorExtensions.cs` — the protector's helpers
- `src/NCode.Secrets/AssemblyInfo.cs` — the forward
- `src/NCode.Secrets/KeyMaterial/SecretKeyExtensions.cs` and `KeySizesUtility.cs` — the obsolete size checks
- [#235](https://github.com/NCodeGroup/Secrets/issues/235), this decision, and
  [NCodeGroup/Jose#500](https://github.com/NCodeGroup/Jose/issues/500), which needs it
