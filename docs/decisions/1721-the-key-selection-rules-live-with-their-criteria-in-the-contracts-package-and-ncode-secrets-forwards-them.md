# 1721. The key selection rules live with their criteria in the contracts package, and NCode.Secrets forwards them

- **Status:** Accepted (amended by 1747)
- **Date:** 2026-12-25
- **Deciders:** NCode Group
- **Amends:** 1595, 1603

## Context

A consumer of the key model chooses keys by the rules of
[ADR-1595](1595-every-asymmetric-key-says-whether-it-holds-its-private-half-and-a-collections-current-key-is-the-active-match-that-activated-last.md)
(Every asymmetric key says whether it holds its private half, and a collection's current key is the active match
that activated last). `SecretKeyCriteriaExtensions.Matches` is the one rule that matches a key against a
`SecretKeyCriteria`, and `SecretKeyCollectionExtensions` filters a sequence of keys by it: `Match` by the criteria
alone, `GetActive` and `GetValid` by the criteria and a lifecycle window, and `TryGetCurrent` returns the active
match that activated last.

- **Where the rules are.** ADR-1595 decision 6 puts both classes in `NCode.Secrets`, in `NCode.Secrets.Collections`,
  and gives the contracts package only the data, `SecretKeyCriteria`, while
  [#10](https://github.com/NCodeGroup/Secrets/issues/10) was open.
  [ADR-1603](1603-the-key-models-helpers-live-in-ncode-secrets-and-every-await-in-its-packages-takes-configureawait-false.md)
  (The key model's helpers live in NCode.Secrets, and every await in its packages takes ConfigureAwait(false)),
  which settles #10, has the contracts package hold its contracts and the rules they define over their own data,
  such as `KeyLifecycle` and `KeyMetadataExtensions`, and rejects a utility package in part because a caller that
  chooses keys references `NCode.Secrets` for ADR-1595's helpers.
- **What the rules read.** `Matches` reads a key's `KeyId`, `KeyType` and `Metadata`, and whether it is a
  `SymmetricSecretKey`, an `IRemoteSecretKey` or an `AsymmetricSecretKey` whose `HasPrivateKey` holds. The filters
  call `Matches` and `KeyMetadataExtensions.IsActive` and `IsExpired`, the window rule of
  [ADR-1579](1579-a-key-signs-and-encrypts-only-in-its-active-window-and-verifies-and-decrypts-only-in-its-validity-window.md)
  (A key signs and encrypts only in its active window, and verifies and decrypts only in its validity window).
  Every one of these types is in `NCode.Secrets.Abstractions`. Neither class rents a buffer, holds key material or
  calls another class of `NCode.Secrets`, and no other code of the library calls them.
- **Who needs them.** NCode.Jose's packages reference `NCode.Secrets.Abstractions` and never `NCode.Secrets`, as
  NCodeGroup/Jose ADR-1592 decision 2 says, and NCodeGroup/Jose ADR-1720 keeps no copy of a key-model helper in
  them, so NCode.Jose filters keys by use, algorithm and lifecycle by hand
  ([NCodeGroup/Jose#501](https://github.com/NCodeGroup/Jose/issues/501)). The remote key provider packages, which
  reference the contracts package alone
  ([ADR-1569](1569-each-key-management-service-has-a-remote-key-provider-package-whose-client-is-its-public-seam.md)),
  can't call the rules either.
- **Shipped API.** NCode.Secrets ships both classes from 0.2.0 on, and
  [ADR-1608](1608-the-public-api-is-stable-from-1-0-0-its-members-that-name-an-experimental-dotnet-type-included.md)
  (The public API is stable from 1.0.0, its members that name an experimental .NET type included) keeps public API
  until a major version.
  [ADR-1713](1713-a-symmetric-keys-lease-and-the-parameter-set-catalogs-live-in-the-contracts-package-and-ncode-secrets-forwards-them.md)
  (A symmetric key's lease and the parameter-set catalogs live in the contracts package, and NCode.Secrets
  forwards them) decision 3 forwards a type that moves out of `NCode.Secrets`, as
  [ADR-1719](1719-the-key-material-protectors-helpers-live-with-the-protector-and-the-algorithm-size-checks-are-obsolete.md)
  (The key material protector's helpers live with the protector, and the algorithm-size checks are obsolete) does
  for the protector's helpers.

## Decision

**`SecretKeyCriteriaExtensions` and `SecretKeyCollectionExtensions` live in `NCode.Secrets.Abstractions`, in
`NCode.Secrets.Collections` beside `SecretKeyCriteria`, and `NCode.Secrets` forwards both.**

1. **The selection rules are rules the contracts define over their own data.** `Matches` and the filters `Match`,
   `GetActive`, `GetValid` and `TryGetCurrent` read only the contracts' types and their own data, as `KeyLifecycle`
   and `KeyMetadataExtensions` do, so ADR-1603 decision 1's list of what the contracts package holds gains both
   classes. This amends ADR-1595 decision 6, which places them in `NCode.Secrets`. What they decide, the matching
   rule of ADR-1595 decision 2 and the filters and current key of its decision 3, stays as it is.
2. **NCode.Secrets forwards both.** Its `AssemblyInfo.cs` holds an `[assembly: TypeForwardedTo]` for each class,
   and its public API files record the move, as ADR-1713 decision 3 says, so code compiled against an
   `NCode.Secrets` that declares them finds them in the contracts package, which is what a type forward is for
   ([Type forwarding in the common language runtime](https://learn.microsoft.com/dotnet/standard/assembly/type-forwarding)).
   [#241](https://github.com/NCodeGroup/Secrets/issues/241) moves the classes and adds the forwards.
3. **ADR-1595's other helpers stay in `NCode.Secrets`.** `AsymmetricSecretKeyExtensions`, which hashes and compares
   keys' public halves, and `SecretKeyGenerationExtensions` and `SecretKeyTypeCatalogExtensions`, which generate key
   material into a sensitive buffer, are helpers that ADR-1603 decision 2 keeps there.

## Options considered

- **Keep the rules in NCode.Secrets, and have consumers that select keys reference it.** Rejected: NCodeGroup/Jose
  ADR-1592 decision 2 keeps NCode.Jose's packages on the contracts, so the host chooses the implementation, and the
  remote key provider packages reference the contracts alone (ADR-1569).
- **A copy of the rules in each consumer.** Rejected: ADR-1595 decision 2 makes `Matches` the one rule every filter
  calls, and two copies of the current key's tie-break can drift until two hosts sign with different keys;
  NCodeGroup/Jose ADR-1720 keeps no copy of a key-model helper.
- **Members of `SecretKeyCriteria` or `ISecretKeyCollection` in place of the extension classes.** Rejected: they
  give two APIs for one job beside the shipped classes, which ADR-1608 keeps until a major version.
- **Classes of the same names in the contracts package beside the shipped ones.** Rejected: two public types with
  one name in one namespace collide for a caller that references both packages.
- **Move `SecretKeyCriteriaExtensions` alone.** Rejected: a consumer of the contracts would still filter keys and
  choose the current key by hand, where ADR-1595 decision 3 gives every host the same choice.
- **Move the classes without a forward.** Rejected: it breaks each caller compiled against an `NCode.Secrets` that
  declares them, which package validation refuses and ADR-1608 allows only in a major version.
- **Move both classes to the contracts package and forward them (chosen).**

## Consequences

- A library that references only the contracts package, such as NCode.Jose or a remote key provider, chooses keys
  by the rule every host shares, and NCode.Jose drops its hand-written filters.
- A caller's source and binaries stay valid: the namespace stays, the forwards keep compiled code working, and a
  project that references `NCode.Secrets` references the contracts package too.
- A consumer that only chooses keys needs the contracts package alone.
- Smell: a selection rule in the contracts package that reads anything but the contracts' own types, rents a buffer
  or generates key material; a second rule that matches keys against criteria; or a public type that leaves
  `NCode.Secrets` without a `TypeForwardedTo`.

## References

- `SecretKeyCriteria`, `SecretKeyCriteriaExtensions` and `SecretKeyCollectionExtensions`, in the
  `NCode.Secrets.Collections` namespace — the criteria and the rules
- `src/NCode.Secrets/AssemblyInfo.cs` — the forwards
- [Type forwarding in the common language runtime](https://learn.microsoft.com/dotnet/standard/assembly/type-forwarding),
  Microsoft Learn, read on 2026-12-25
- [#236](https://github.com/NCodeGroup/Secrets/issues/236), this decision, and
  [NCodeGroup/Jose#501](https://github.com/NCodeGroup/Jose/issues/501), which needs it
