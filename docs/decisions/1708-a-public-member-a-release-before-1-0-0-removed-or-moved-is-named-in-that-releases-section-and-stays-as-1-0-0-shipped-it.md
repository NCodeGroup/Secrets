# 1708. A public member a release before 1.0.0 removed or moved is named in that release's section, and stays as 1.0.0 shipped it

- **Status:** Accepted (amended by 1709)
- **Date:** 2026-12-19
- **Deciders:** NCode Group

## Context

This project's `AGENTS.md` says `pre-release: untracked` at every tag through v1.1.0 and `pre-release: tracked` from
v1.2.0. An untracked project's changelog describes the product as it is and names no removed member
([project-template ADR-0015](project-template/0015-a-pre-release-project-describes-the-product-as-it-is.md) decision
2), so the sections of 0.10.0 and 0.11.0 name neither change. `CHANGELOG.md` holds a section for each release below
1.0.0 from v1.6.1, written from that release's entries. Two public API changes of those releases have no entry that
says what changes (the packages' `PublicAPI` files at each tag, read on 2026-12-19):

- **`AzureKeyVaultKeyId.IsOnHostEndingWith`.** `NCode.Secrets.AzureKeyVault` holds it from 0.1.0 to 0.9.1, and 0.10.0
  removes it. No code or test of the packages calls it. In 0.9.1 it returns `true` for any absolute URI, an `http`
  one included, whose host ends with one of the suffixes, compared without regard to case, and a suffix without a
  leading dot matches inside a label, as `vault.azure.net` does in `contosovault.azure.net`. An application that
  checks a key reference's host with it copies its body instead
  ([#173](https://github.com/NCodeGroup/Secrets/issues/173)).
- **`SecretKeyTypeDescriptorExtensions.ImportPublicKey`.** 0.11.0 moves it, with
  `SecretKeyMaterialProtectorExtensions`, `SecretKeyExtensions` and `KeySizesUtility`, from
  `NCode.Secrets.Abstractions` to `NCode.Secrets`, in the same namespaces
  ([ADR-1603](1603-the-key-models-helpers-live-in-ncode-secrets-and-every-await-in-its-packages-takes-configureawait-false.md)
  decision 2), and 0.11.0's section says where the four classes are, not that they move. A library that references
  `NCode.Secrets.Abstractions` alone imports a public key by calling `ImportPublicKeyMaterial` and
  `DeserializeKeyMaterial` itself ([#174](https://github.com/NCodeGroup/Secrets/issues/174)): NCodeGroup/Jose's
  packages each hold an internal copy of the class for it, and
  [NCodeGroup/Jose ADR-1610](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1610-the-packages-copy-the-key-models-helpers-they-call-and-only-a-key-type-an-algorithm-accepts-needs-a-projection.md)
  chooses those copies and rejects moving the helpers into the contracts package, which would reverse ADR-1603
  (read on 2026-12-19).
- **The API is promised from 1.0.0.** 1.0.0 promises its whole public API, and a minor or patch release only adds
  to it
  ([ADR-1608](1608-the-public-api-is-stable-from-1-0-0-its-members-that-name-an-experimental-dotnet-type-included.md)).
  1.0.0 holds no `IsOnHostEndingWith`, and holds `ImportPublicKey` in `NCode.Secrets`.

## Decision

**A public member that a release below 1.0.0 removed or moved is named in that release's section of `CHANGELOG.md`,
with what a caller uses in its place, and the API stays as 1.0.0 shipped it: `AzureKeyVaultKeyId.IsOnHostEndingWith`
stays removed, and `ImportPublicKey` stays in `NCode.Secrets`.**

1. **The entry goes in the section of the release that made the change.** It goes under `### Removed` for a removed
   member and `### Changed` for a moved one, in the section of the first release whose tag lacks the member where
   it was, starts with `**Breaking:**` and says what a caller does instead, so a reader who upgrades across that
   release finds it in the sections between the two versions. It is never an entry file in `changelog.d/`, whose
   entries a later release publishes as changes it makes.
2. **`IsOnHostEndingWith` stays removed.** 0.10.0's section names it, with the check a caller makes in its place:
   `AzureKeyVaultKeyId.IsKeyId`, which accepts only the HTTPS identifier of a key, then the identifier's host
   compared with each suffix, each starting with a dot, without regard to case.
3. **`ImportPublicKey` stays in `NCode.Secrets`.** `ISecretKeyTypeDescriptor` has no default `ImportPublicKey`, and
   ADR-1603 decision 2 holds. 0.11.0's section names the move of the four helper classes, and the two calls a
   library that references `NCode.Secrets.Abstractions` alone makes to import a public key.

## Options considered

- **Restore `IsOnHostEndingWith` as 0.9.1 has it.** Rejected: it accepts an `http` URI with any path, and a suffix
  without a leading dot matches a look-alike host, so an allow-list built on it has a gap that ADR-1608 would
  promise for every 1.x release.
- **Restore it with a stricter check, HTTPS key identifiers and suffixes that start with a dot.** Rejected: the same
  name answers `false` where 0.9.1 answers `true`, so code that upgrades from 0.9.1 changes behavior without a
  compile error, and no code of the packages calls it, so every 1.x release keeps a member that stands in for a
  dozen lines of a caller's own.
- **A default `ImportPublicKey` on `ISecretKeyTypeDescriptor`.** Rejected: its body rents a buffer and imports key
  material, which ADR-1603 decision 2 gives to a public static class of `NCode.Secrets`, and NCodeGroup/Jose
  ADR-1610 weighs the same move for its copies and rejects it.
- **The entries in an entry file of `changelog.d/`.** Rejected: the next release would publish them as changes it
  makes, while a reader who upgrades from 0.9.1 looks for them in the sections of 0.10.0 and 0.11.0.
- **Each change named in the section of the release that made it, and the API as 1.0.0 shipped it (chosen).**

## Consequences

- A reader who upgrades from 0.9.1 or earlier finds both changes, and what replaces each, in the sections of 0.10.0
  and 0.11.0.
- An application that checks the host of a Key Vault key identifier against an allow-list writes the check itself,
  from 0.10.0's entry.
- A library that references `NCode.Secrets.Abstractions` alone writes the import of a public key itself, or
  references `NCode.Secrets`.
- Smell: a public API line that a tag below 1.0.0 holds and 1.0.0 doesn't, whose removal no section names, such as
  the AKP, ML-KEM and SLH-DSA key type descriptors that 0.10.0 makes internal.

## References

- `CHANGELOG.md`, the sections of 0.10.0 and 0.11.0
- `src/NCode.Secrets.AzureKeyVault/AzureKeyVaultKeyId.cs` and
  `src/NCode.Secrets/KeyTypes/SecretKeyTypeDescriptorExtensions.cs`
- [ADR-1603](1603-the-key-models-helpers-live-in-ncode-secrets-and-every-await-in-its-packages-takes-configureawait-false.md),
  [ADR-1608](1608-the-public-api-is-stable-from-1-0-0-its-members-that-name-an-experimental-dotnet-type-included.md)
  and [project-template ADR-0015](project-template/0015-a-pre-release-project-describes-the-product-as-it-is.md)
- [NCodeGroup/Jose ADR-1610](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1610-the-packages-copy-the-key-models-helpers-they-call-and-only-a-key-type-an-algorithm-accepts-needs-a-projection.md)
- [#173](https://github.com/NCodeGroup/Secrets/issues/173) and [#174](https://github.com/NCodeGroup/Secrets/issues/174)
