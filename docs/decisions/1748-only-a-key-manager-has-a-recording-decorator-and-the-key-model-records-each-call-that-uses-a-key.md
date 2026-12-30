# 1748. Only a key manager has a recording decorator, and the key model records each call that uses a key

- **Status:** Accepted (amended by 1750)
- **Date:** 2026-12-29
- **Deciders:** NCode Group
- **Amends:** 1744

## Context

ADR-1744 decision 6 makes the recording decorator one per contract, around each contract the service catalog holds,
so that each call is recorded once whichever contract it goes through. ADR-1599 decision 2 and ADR-1604 record
`get_public_key`, `sign`, `decrypt`, `derive_shared_secret` and `decapsulate` where the key model calls the service:
`IRemoteKeyResolver.ReadKeyAsync`, `RemoteKeySigning` and `RemoteKeyDecryption`, through `RemoteKeyOperation.RunAsync`,
from after the check of the binding's row to the checked result. A public half that the resolver refuses, or a result
length that the key model refuses, is the recorded call's outcome. A decorator around `IRemotePublicKeyReader`,
`IRemoteKeySigner`, `IRemoteKeyDecryptor`, `IRemoteKeyAgreement` or `IRemoteKeyDecapsulator` sees neither check, and
beside the key model's recording it records each of those calls a second time. ADR-1656 and ADR-1669 give the 1.x
`RecordingRemoteKeyProvider` key creation, destruction, retagging and listing alone; it forwards every other member
unrecorded.

## Decision

**The service catalog puts a recording decorator around each key manager alone; the key model records each call that
uses a key; and a call that a host makes to one of the other contracts by itself is not recorded.**

1. **Managing keys.** `DefaultRemoteKeyServiceCatalog` holds each registered `IRemoteKeyManager` behind the internal
   `RecordingRemoteKeyManager`, so the manager that `RemoteKeyServices.Manager` and `TryGetManager` give records
   `create_key`, `destroy_key`, `retag_key` and `list_keys` as ADR-1656 and ADR-1669 have them. It forwards `Name`, the
   checks of ADR-1744 decision 5 and `IsInLocation` unrecorded.
2. **Using a key.** The catalog holds the public-key reader, signer, decryptor, key agreement and decapsulator as they
   are registered, with no decorator. The resolver records `get_public_key`, `RemoteKeySigning` records `sign`, and
   `RemoteKeyDecryption` records `decrypt`, `derive_shared_secret` and `decapsulate`, as ADR-1599 decision 2 and
   ADR-1604 have them, so each call a remote key makes is recorded once, with the outcome of its checks.
3. **Calls that aren't recorded.** A call that a host makes straight to one of those five contracts, taken from
   `RemoteKeyServices` rather than through a remote key, records nothing, as a call through the 1.x provider that
   `TryGetProvider` gives records nothing for those operations. The checks of ADR-1744 decision 5 make no call and
   record nothing.
4. **Wrapping.** ADR-1745's wrapper is called by a host, not by a remote key, so the key model records none of its
   calls; this record leaves how `wrap_key` and `unwrap_key` are recorded under ADR-1745 decision 8 to the code that
   builds the wrapper.

Operation names, tags and outcomes are unchanged. This amends ADR-1744 decision 6.

## Options considered

- **A decorator around each contract, beside the key model's recording.** Rejected: each call a remote key makes is
  recorded twice, once without the outcome of the key model's checks.
- **A decorator around each contract, and no recording in the key model.** Rejected: a public half or a result length
  that the key model refuses is recorded as a success, and the recorded call no longer ends at the checked result.
- **A decorator around the manager, and the key model's recording for the rest (chosen).** Each call is recorded once,
  as in 1.x.

## Consequences

- Telemetry is the same as in 1.x: a host that signs, decrypts or reads a public key through a remote key sees the
  call recorded, and one that calls a contract itself records it itself, if it wants it recorded.
- Smell: a call recorded twice, a key model call to a service that records nothing, or a decorator around a contract
  other than `IRemoteKeyManager`.

## References

- ADR-1744, which this record amends
- ADR-1599, ADR-1604, ADR-1656 and ADR-1669, which record the operations
- ADR-1745, the wrapper
- [#261](https://github.com/NCodeGroup/Secrets/issues/261), which builds the contracts
