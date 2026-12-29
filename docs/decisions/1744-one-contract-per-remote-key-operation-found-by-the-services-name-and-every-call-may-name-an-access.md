# 1744. One contract per remote-key operation, found by the service's name, and every call may name an access

- **Status:** Accepted
- **Date:** 2026-12-29
- **Deciders:** NCode Group
- **Amends:** 1568, 1577, 1578, 1599, 1604, 1656

## Context

ADR-1568 decision 1 makes `IRemoteKeyProvider` the one contract of a key management service, and ADR-1604 decision 6
adds decapsulation to it. Beside `Name` it holds ten operations, and a service that lacks one throws
`NotSupportedException`: Azure Key Vault for key agreement and decapsulation, Google Cloud KMS for key agreement, the
key ring for decapsulation. Adding an operation, such as wrapping a key (ADR-1745), breaks every implementation.
Creating, listing, retagging and destroying keys need other permissions than using a key, and other code calls them:
a host's sweep or import, not a signature. NCode.Identity reaches a key through an identity that a tenant grants,
which no request can name.

NCode.Secrets 2.0 changes these contracts once (ADR-1747). A prototype that is never merged declared the contracts
below, implemented them in the four provider packages, and compiled NCode.Jose's and NCode.Identity's callers against
them (NCodeGroup/Secrets#263).

## Decision

**Each operation of a key management service is a contract of its own, found by the service's name; managing keys is
a contract the key ring doesn't implement; and every request that names a key may name the access that reaches it.**

1. **The contracts.** `NCode.Secrets.Abstractions`, namespace `NCode.Secrets.RemoteKeys`, declares
   `IRemoteKeyService`, with `Name` and decision 5's checks, and these contracts, which extend it:
   `IRemotePublicKeyReader` (`GetPublicKeyAsync`), `IRemoteKeySigner` (`SignAsync`), `IRemoteKeyDecryptor`
   (`DecryptAsync`), `IRemoteKeyAgreement` (`DeriveSharedSecretAsync`), `IRemoteKeyDecapsulator` (`DecapsulateAsync`),
   `IRemoteKeyManager` (decision 3) and ADR-1745's `IRemoteKeyWrapper`. Each member keeps its 1.x signature and rules.
   A service implements the contracts of the operations it has, and none throws `NotSupportedException`: a missing
   operation is a missing contract, and a new operation is a new contract, which breaks no implementation.
2. **One catalog.** `IRemoteKeyServiceCatalog` replaces `IRemoteKeyProviderCatalog`. `TryGetServices(name, out
   services)` gives a sealed `RemoteKeyServices`: `Name`, a required `PublicKeyReader`, and `Signer`, `Decryptor`,
   `KeyAgreement`, `Decapsulator` and `Manager`, each null when the service lacks it. `TryGetWrapper(name, out
   wrapper)` finds a registered wrapper. The catalog fails at construction, as ADR-1568 decision 4 has it fail, on a
   name that isn't lowercase letters and digits, on a name registered twice for one contract, on a contract whose
   `Name` isn't its service's, and on a descriptor whose service has no public-key reader. `RemoteKeyBinding.Services`
   and `RemoteKeyResolution.Services` replace their `Provider`, so a remote key reaches each operation through its
   binding, and the key model holds no service provider.
3. **Managing keys.** `IRemoteKeyManager` holds `CreateKeyAsync`, `ListKeysAsync`, `RetagKeyAsync`,
   `DestroyKeyAsync` and `IsInLocation`, with ADR-1568 decisions 6 to 9's and ADR-1577's rules. AWS KMS, Azure Key
   Vault and Google Cloud KMS implement it; the key ring doesn't, since it creates, lists and destroys no key
   (ADR-1710). The catalog's extension `TryGetManager(name, out manager)` finds it, and finds none for the key ring,
   so a sweep or an import passes over the key ring's keys. ADR-1568 decision 7's check of `CreatesKeys` still comes
   first.
4. **Access.** A sealed `RemoteKeyAccess` holds a required `Identity`, an optional `Binding` and a required
   `SessionName`. The host derives `Binding` on the server from the owner it acts for, such as a tenant, and never
   takes it from a request's input, so no owner names the binding of another. `RemotePublicKeyRequest`,
   `RemoteSignatureRequest`, `RemoteDecryptionRequest`, `RemoteKeyAgreementRequest`, `RemoteDecapsulationRequest`,
   ADR-1745's `RemoteKeyWrapRequest` and `RemoteKeyBinding` have an `Access`, which a binding passes to each request it
   makes. A null access is the host's own credentials, as in 1.x. Each cloud service takes on the identity as ADR-1745
   decision 4 says, for every operation; the key ring throws `ArgumentException` for a request that names an access.
   Creation and listing name no key and take the host's own credentials. No identity, binding or session name reaches
   telemetry.
5. **Checks without a call.** `TryValidateKeyId(keyId, out failure)` and `TryValidateIdentity(identity, out failure)`
   check syntax alone, make no call, and on `false` give a message that says what is wrong and holds no secret.
   `TryGetLocation(keyId, out location)` gives the region an AWS KMS key's ARN names or the location a Google Cloud
   KMS key's name names; Azure Key Vault and the key ring give `false`, since their identifiers name neither. They
   answer what a caller used the vendor identifier types for (ADR-1746).
6. **Telemetry per contract.** The operations ADR-1599 decision 2 and ADR-1656 record keep their names and tags. The
   recording decorator becomes one per contract, around each contract the catalog holds, so each call is recorded once
   whichever contract it goes through.

What becomes of each member of `IRemoteKeyProvider`:

| 1.x member | 2.0 |
|---|---|
| `Name` | `IRemoteKeyService.Name` |
| `GetPublicKeyAsync` | `IRemotePublicKeyReader` |
| `SignAsync` | `IRemoteKeySigner` |
| `DecryptAsync` | `IRemoteKeyDecryptor` |
| `DeriveSharedSecretAsync` | `IRemoteKeyAgreement` |
| `DecapsulateAsync` | `IRemoteKeyDecapsulator` |
| `CreateKeyAsync`, `ListKeysAsync`, `RetagKeyAsync`, `DestroyKeyAsync`, `IsInLocation` | `IRemoteKeyManager` |

This amends ADR-1568 decisions 1, 4 and 7, ADR-1577 decisions 1 to 3, which now describe `IRemoteKeyManager`,
ADR-1578 decision 1, whose resolution holds `Services`, ADR-1599 decision 2, ADR-1604 decision 6, whose
decapsulation is `IRemoteKeyDecapsulator` and which no longer throws `NotSupportedException`, and ADR-1656
decision 1, whose `RecordingRemoteKeyProvider` becomes the per-contract decorator.

## Options considered

- **Keep `IRemoteKeyProvider` and add wrapping beside it.** Rejected: the next operation breaks every implementation
  again, and a service that lacks an operation still throws.
- **One interface that returns operation objects, such as `TryGetSigner`.** Rejected: it finds the same contracts as
  the catalog does, but each service writes the lookup, and a new operation still adds a member to the interface.
- **Managing keys in the same contract as using them.** Rejected: the key ring would throw for five members, and code
  that signs would hold a contract that destroys.
- **An access on wrapping alone.** Rejected: a key a tenant grants is signed or decrypted with as well, and adding
  the access to the other requests later breaks them again.
- **Checks that return only `true` or `false`.** Rejected by the prototype: NCode.Identity's key wrapper reports why
  it refuses a key identifier or an identity.
- **One contract per operation, a catalog by name, and an access on every request (chosen).**

## Consequences

- The prototype changed the design in five ways: the checks give a failure message; a binding holds the bundle of a
  service's contracts, not one contract; management is found through `TryGetManager`, and the key ring has none;
  wrapping and unwrapping share one request type (ADR-1745); and the telemetry decorator is one per contract.
- NCode.Jose's library code reaches a service only through `IRemoteSecretKey` and a binding's reference and
  algorithm, so it compiles unchanged; its tests mock a contract, such as `IRemoteKeySigner`, instead of
  `IRemoteKeyProvider`. NCode.Identity's sweep, import, destroyer and key generator call `IRemoteKeyManager`.
- A test of a service runs each contract the service implements; a test double implements only the contracts it
  needs.
- Smell: a provider that throws `NotSupportedException`, a contract that declares two operations, or an operation
  that a caller reaches by casting one contract to another.

## References

- ADR-1568, ADR-1577, ADR-1578, ADR-1599, ADR-1604 and ADR-1656, which this record amends
- ADR-1710, the key ring
- ADR-1745, ADR-1746 and ADR-1747, the rest of NCode.Secrets 2.0's design
- NCodeGroup/Secrets#263, whose pull request says what the prototype found
