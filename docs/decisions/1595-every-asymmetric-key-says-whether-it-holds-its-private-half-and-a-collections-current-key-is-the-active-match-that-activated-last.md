# 1595. Every asymmetric key says whether it holds its private half, and a collection's current key is the active match that activated last

- **Status:** Accepted (amended by 1721)
- **Date:** 2026-12-11
- **Deciders:** NCode Group

## Context

A consumer of the key model chooses keys: the key that signs a token now, the keys that verify it, the keys a host
publishes, the key a `kid` names. These forces shape how the model helps it choose:

- **A public key looks like a private one.** An ML-DSA (AKP) key says whether it holds its private key, but an RSA or
  elliptic-curve key made from a public key, a certificate without its private key, or a key management service's
  public half has the same type as one that signs, so a caller can't tell which can sign without trying.
- **Each consumer filters by hand.** Without a shared rule, each one compares `use`, `alg` and the lifecycle instants
  itself, and two consumers drift, against the one window rule of
  [ADR-1579](1579-a-key-signs-and-encrypts-only-in-its-active-window-and-verifies-and-decrypts-only-in-its-validity-window.md).
- **A rollover leaves several keys active.** A successor activates before its predecessor retires, so more than one
  key can sign at an instant, and every host has to pick the same one.
- **Keys are compared by their public half.** Pinning, deduplication and checking that a stored key matches a
  certificate all compare public halves, which an asymmetric key exports as its `SubjectPublicKeyInfo` (SPKI) DER.
- **Generation takes three calls.** A key type's descriptor validates, generates and deserializes in separate calls,
  and its `GenerateKeyMaterial` checks less than its `ValidateGeneration` does.
- **Where logic belongs is open.** Whether the contracts package holds logic is an open question
  ([#10](https://github.com/NCodeGroup/Secrets/issues/10)).

## Decision

**Every asymmetric key says whether it holds its private half; one rule matches a key against criteria; and of the
matches in their active window, the current key is the one that activated last.**

1. **`HasPrivateKey` on every asymmetric key.** `AsymmetricSecretKey.HasPrivateKey` is abstract. It is `true` for a key
   made from private material, and `false` for one made from a public key or a certificate without its private key,
   and for a remote key (`IRemoteSecretKey`), whose key management service holds its private half.
2. **One matching rule.** `SecretKeyCriteria` holds optional criteria: `KeyId`, `KeyType`, `Use`, `Algorithm` and
   `RequirePrivateKey`. `SecretKeyCriteriaExtensions.Matches` is the rule, and every filter calls it. Values compare
   ordinally. A key matches a `KeyId` or `KeyType` only when it has that value. A key whose `use` or `alg` is unset
   matches any requested `Use` or `Algorithm`, since RFC 7517 §4.2 and §4.4 read an absent value as any compatible
   one. `RequirePrivateKey` matches a symmetric key, an asymmetric key whose `HasPrivateKey` holds, and a remote key.
3. **The lifecycle filters and the current key.** `SecretKeyCollectionExtensions` filters any sequence of keys, such
   as an `ISecretKeyCollection`, keeping its order: `Match` by the criteria alone, `GetActive` by the criteria and the
   active window, and `GetValid` by the criteria and the validity window, each judged by `KeyLifecycle` through
   `KeyMetadataExtensions`. `TryGetCurrent` returns the active match whose `ActivatesWhen` is latest, where a key
   without one activated first, and of matches that activated at the same instant, the first in the sequence. A
   successor so takes over at its activation on every host, without waiting for its predecessor to retire.
4. **A public half is identified by its SPKI DER.**
   `AsymmetricSecretKeyExtensions.TryComputeSubjectPublicKeyInfoHash` hashes the SPKI DER with the caller's hash
   algorithm, such as the SHA-256 of an RFC 7469 pin, into a span the caller supplies, as
   [ADR-0112](project-template/0112-binary-data-uses-spans-pooled-buffers-and-cleared-secrets.md) asks of binary
   output, and `HasSamePublicKey` compares two keys' SPKI DER byte for byte, whatever holds their private halves.
5. **One call generates a key.** `SecretKeyGenerationExtensions.GenerateKey` on a descriptor calls its
   `ValidateGeneration` first and throws `ArgumentException` with its reason, then generates the material into a
   buffer rented as sensitive and deserializes it, so the key's private material is protected in memory as
   [ADR-1540](1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md)
   requires. `SecretKeyTypeCatalogExtensions.GenerateKey` finds the descriptor by key type and refuses an
   unregistered one with `ArgumentException`.
6. **The helpers live in `NCode.Secrets`.** The extension classes of decisions 2 to 5 are public static classes of
   `NCode.Secrets`; the contracts package gets only the data, `SecretKeyCriteria`, and the abstract member that
   decision 1 adds. Where the contracts package's existing helpers belong stays with #10.

## Options considered

- **A `HasPrivateKey` only on AKP keys, or a type test for the private classes.** Rejected: the private and public
  classes are internal, and a caller would test each family differently.
- **A key with an unset `use` or `alg` matching nothing.** Rejected: RFC 7517 reads an absent value as any, and a key
  built in code without them could then never be chosen by use.
- **The current key as the first active match.** Rejected: it hands over only when the caller orders by activation,
  and `DefaultSecretKeyCollection` orders by expiry, so two hosts holding the same keys in different orders would sign
  with different keys.
- **The current key as the active match that expires last.** Rejected: a successor with a shorter validity would
  never take over until its predecessor retired.
- **A hash of the certificate, or of the raw key.** Rejected: a key without a certificate has none, and raw key
  encodings differ by family, while every asymmetric key exports its SPKI DER.
- **The helpers in the contracts package.** Rejected while #10 is open: a type with logic there would add to what
  that decision covers.

## Consequences

- A signer asks for `TryGetCurrent(new SecretKeyCriteria { Use = "sig", Algorithm = alg, RequirePrivateKey = true },
  now, out var key)`, and a verifier for `GetValid`, and both follow ADR-1579 without comparing instants.
- A key type registered by another package implements `HasPrivateKey` when its key is asymmetric.
- Smell: a comparison of a key's `Use`, `Algorithm` or instants outside `Matches` and `KeyLifecycle`, or a signing path
  that chooses among active keys by order alone.

## References

- `src/NCode.Secrets.Abstractions/Keys/AsymmetricSecretKey.cs` — `HasPrivateKey`
- `src/NCode.Secrets.Abstractions/Collections/SecretKeyCriteria.cs` — the criteria
- `src/NCode.Secrets.Abstractions/Collections/SecretKeyCriteriaExtensions.cs` — the matching rule
- `src/NCode.Secrets.Abstractions/Collections/SecretKeyCollectionExtensions.cs` — the filters and the current key
- `src/NCode.Secrets/Keys/AsymmetricSecretKeyExtensions.cs` — the public half's hash and comparison
- `src/NCode.Secrets/KeyTypes/SecretKeyGenerationExtensions.cs` and `SecretKeyTypeCatalogExtensions.cs` — one-call
  generation
- [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517) §4.2 and §4.4, and [RFC 7469](https://www.rfc-editor.org/rfc/rfc7469) §2.4
- [#13](https://github.com/NCodeGroup/Secrets/issues/13), the story; [#10](https://github.com/NCodeGroup/Secrets/issues/10), the open placement decision
