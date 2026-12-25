# 1603. The key model's helpers live in NCode.Secrets, and every await in its packages takes ConfigureAwait(false)

- **Status:** Accepted (amended by 1712, 1713, 1719 and 1721)
- **Date:** 2026-12-11
- **Deciders:** NCode Group
- **Supersedes:** project-template ADR-0133, in part: its rule that an abstractions package holds no helper logic, for
  the members of `NCode.Secrets.Abstractions`' own types and the rules its records define over their own data

## Context

The key model is a contracts package, `NCode.Secrets.Abstractions`, an implementation package, `NCode.Secrets`, and
three remote key provider packages that reference the contracts package alone
([ADR-1569](1569-each-key-management-service-has-a-remote-key-provider-package-whose-client-is-its-public-seam.md)).
These forces shape what the contracts package holds and how the packages await:

- **Helpers that act on a contract from outside it.** Four public static classes compose a contract's members with
  work of their own. `SecretKeyMaterialProtectorExtensions` rents sensitive buffers, protects and unprotects key
  material and imports a PKCS#8 private key into an `AsymmetricAlgorithm`. `SecretKeyTypeDescriptorExtensions` rents a
  buffer writer and calls two members of a key type's descriptor to import a public key. `SecretKeyExtensions` and
  `KeySizesUtility` check a key's type and size against an algorithm's `KeySizes`. No other package of the product
  calls them, and `NCode.Secrets` calls the protector's: its keys unprotect their private material through them
  ([ADR-1540](1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md)).
- **The template's rule and the model's own.** Project-template
  [ADR-0133](project-template/0133-abstractions-are-framework-free-and-tiered.md) keeps an abstractions package to
  interfaces, options, value types, constants and exceptions, with no helper logic,
  [ADR-0132](project-template/0132-implementation-packages-depend-only-on-abstractions.md)
  has an implementation package reference only abstractions packages, so a provider package takes the contracts
  package alone, and
  [ADR-1595](1595-every-asymmetric-key-says-whether-it-holds-its-private-half-and-a-collections-current-key-is-the-active-match-that-activated-last.md)
  decision 6 puts the key model's helpers that choose, compare and generate keys in `NCode.Secrets`.
- **Members of the contracts themselves.** The abstract key types carry members every key of their kind has, such as
  `AsymmetricSecretKey.ExportSubjectPublicKeyInfoPem`. `EccCurveDomain.ContainsPoint` checks a point against its own
  curve. `KeyLifecycle` and `KeyMetadataExtensions` are the one window rule of
  [ADR-1579](1579-a-key-signs-and-encrypts-only-in-its-active-window-and-verifies-and-decrypts-only-in-its-validity-window.md)
  decision 2 over the instants `KeyMetadata` carries, `SecretKeyExpiresWhenComparer` orders keys by their expiry, and
  `RemoteKeyDescriptorCatalogExtensions` reads a remote-key catalog's own `Providers`
  ([ADR-1568](1568-a-remote-key-provider-is-described-by-data-and-reads-signs-and-decrypts-by-key-identifier.md)).
- **NCode.Buffers in the contract.** `GeneratedSecretKeyMaterial.SecretMaterial` is an NCode.Buffers `Secret<char>`
  ([ADR-1572](1572-a-generated-symmetric-key-is-revealed-once-as-base64url-text-in-a-secret-that-its-caller-disposes.md)),
  `AsymmetricSecretKey.ExportSubjectPublicKeyInfoPem` writes through its buffer writer, and `EccCurveDomain.FromHex`
  reads its hexadecimal text encoding.
- **Awaits in a library.** The implementation and provider packages await their own calls and each key management
  service's client. The packages are libraries: `ISecretKeyFactory`, `IRemoteKeyResolver` and the remote key
  providers are services that any application resolves from its container, a WPF, Windows Forms or .NET MAUI
  application's included, whose UI thread has a `SynchronizationContext`. Microsoft's ConfigureAwait FAQ says that
  general-purpose library code uses `ConfigureAwait(false)` and that application code does not, and code analysis rule
  CA2007, which flags an await without `ConfigureAwait`, is meant for libraries and is off by default (both read on
  2026-12-11).

## Decision

**`NCode.Secrets.Abstractions` holds the key model's contracts and the rules they define over their own data; a helper
that acts on a contract from outside it is a public static class of `NCode.Secrets`, in the contract's namespace; and
every `await` under `src/` takes `ConfigureAwait(false)`, which CA2007 enforces.**

1. **What the contracts package holds.** Interfaces, the abstract key types and their own members, a virtual member's
   default body included, data and value types and the members that read only their own data, constants, exceptions,
   and the rules the contracts define over their own data: `KeyLifecycle`, `KeyMetadataExtensions`,
   `SecretKeyExpiresWhenComparer` and `RemoteKeyDescriptorCatalogExtensions`. Each reads the contract it belongs to and
   nothing else, and holds no key material.
2. **Where the helpers live.** A helper that composes a contract's members with work of its own, such as renting a
   buffer, protecting, unprotecting or importing key material, or checking a key against an algorithm's sizes, is a
   public static class of `NCode.Secrets` in the namespace of the contract it serves, as ADR-1595 decision 6 places
   its helpers: `SecretKeyMaterialProtectorExtensions`, `SecretKeyExtensions` and `KeySizesUtility` in
   `NCode.Secrets.KeyMaterial`, and `SecretKeyTypeDescriptorExtensions` in `NCode.Secrets.KeyTypes`. A caller's `using`
   directives name the same namespaces whichever package declares a type.
3. **The contracts package depends on NCode.Buffers.** Its own types need it: `Secret<char>` is part of
   `GeneratedSecretKeyMaterial`'s contract (ADR-1572), and `AsymmetricSecretKey` and `EccCurveDomain` use its buffer
   writer and its text encoding. Project-template ADR-0133 lets an abstractions package carry the dependencies its own
   types need.
4. **Every await under `src/` takes `ConfigureAwait(false)`.** Each `await` in the implementation and provider
   packages, in a lambda included, continues on the thread pool and not on the caller's synchronization context.
   `.editorconfig` sets CA2007 to `error` for `src/**/*.cs`, so an await without it fails the build. Code under
   `tests/`, the site's samples included, awaits as application code does, without it.

## Options considered

- **Keep the helpers in the contracts package and record the exception.** Rejected: the protector's helpers hold a
  key's plaintext in buffers they rent, which is the work of the implementation behind the seam (ADR-1540), and a
  contracts package with helpers gives every consumer of the contracts code it did not ask for, as project-template
  ADR-0133 says.
- **Take every method body out of the contracts package.** Rejected: an abstract key type's members are what every key
  of its kind has, and ADR-1579 makes `KeyLifecycle` the one window rule that every record carrying the instants
  shares, so a remote key provider package, which references the contracts package alone, can judge a key by it too.
- **A utility package for the helpers, as project-template ADR-0133 offers.** Rejected: one more package for four
  classes that only the implementation and the key model's callers use, and a caller that chooses keys references
  `NCode.Secrets` for ADR-1595's helpers.
- **The contracts package without NCode.Buffers.** Rejected: `GeneratedSecretKeyMaterial` reveals a generated key's
  material once in a `Secret<char>` its caller disposes (ADR-1572), and a `string` in its place can never be zeroed.
- **No `ConfigureAwait`, with the packages declared host-only.** Rejected: nothing limits the packages to ASP.NET Core
  or the generic host, which install no synchronization context, and a UI application that blocks on a call
  deadlocks on the captured context.
- **`ConfigureAwait(false)` on the public entry points alone.** Rejected: each await captures the context on its own,
  so one await without it, inside a helper or a lambda, resumes on the caller's context.
- **The contracts and their own rules in the contracts package, the helpers in `NCode.Secrets`, and
  `ConfigureAwait(false)` on every await, enforced by CA2007 (chosen).**

## Consequences

- A consumer that checks a key's type and size with `Validate<T>` or `IsLegalSize`, or imports a public key with
  `ImportPublicKey`, references `NCode.Secrets`. A package that contributes a key type holding private material calls
  the protector's helpers from `NCode.Secrets`, or the four members of `ISecretKeyMaterialProtector` itself.
- The contracts package's public API lists no helper class, and the site's API map shows the four helpers under
  `NCode.Secrets`.
- A UI application that awaits a call into the packages resumes on its UI thread, while the packages' own
  continuations run on the thread pool.
- Smell: a public static class in `NCode.Secrets.Abstractions` whose members rent a buffer or act on key material, or
  an `await` under `src/` behind a `#pragma` or a suppression of CA2007.

## References

- `src/NCode.Secrets.Abstractions/KeyMaterial/SecretKeyMaterialProtectorExtensions.cs`,
  `src/NCode.Secrets/KeyMaterial/SecretKeyExtensions.cs` and `KeySizesUtility.cs`, and
  `src/NCode.Secrets/KeyTypes/SecretKeyTypeDescriptorExtensions.cs` — the helpers
- `.editorconfig` — CA2007 for `src/**/*.cs`
- [ConfigureAwait FAQ](https://devblogs.microsoft.com/dotnet/configureawait-faq/), Microsoft .NET Blog, read on
  2026-12-11
- [CA2007: Do not directly await a Task](https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/ca2007),
  read on 2026-12-11
- [Project-template ADR-0132](project-template/0132-implementation-packages-depend-only-on-abstractions.md) and
  [ADR-0133](project-template/0133-abstractions-are-framework-free-and-tiered.md)
- [#10](https://github.com/NCodeGroup/Secrets/issues/10), this decision, and the review threads of
  [#7](https://github.com/NCodeGroup/Secrets/pull/7) that raised it
