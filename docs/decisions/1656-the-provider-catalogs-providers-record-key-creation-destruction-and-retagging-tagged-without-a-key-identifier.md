# 1656. The provider catalog's providers record key creation, destruction and retagging, tagged without a key identifier

- **Status:** Accepted (amended by 1669, 1744)
- **Date:** 2026-12-13
- **Deciders:** NCode Group
- **Amends:** 1599

## Context

[ADR-1599](1599-remote-key-calls-are-traced-and-measured-through-one-static-activity-source-and-meter-and-no-secret-reaches-telemetry.md)
records each call a remote key or `IRemoteKeyResolver` makes to a key management service through
`RemoteKeyOperation`, as one span, one count and one duration tagged with the provider's name, the operation, the
algorithm of the binding's row, the outcome and `error.type`.
[ADR-1604](1604-a-remote-key-is-also-an-ml-dsa-slh-dsa-or-ml-kem-key-and-an-ml-kem-key-decapsulates-through-an-operation-of-its-own.md)
adds `decapsulate`. `IRemoteKeyProvider.CreateKeyAsync`, `DestroyKeyAsync` and `RetagKeyAsync` run outside it, so a
host sees no span or measurement of them, while NCode.Jose leaves every remote key call to NCode.Secrets
([NCodeGroup/Jose ADR-1637](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1637-each-token-and-cryptographic-operation-records-one-duration-histogram-and-one-span-tagged-with-its-algorithm-and-outcome.md)
decision 8). These forces shape where they are recorded:

- **No code of this repository calls them.** A host does, such as its job that destroys the keys a listing returns
  ([ADR-1577](1577-a-remote-key-provider-lists-only-its-configured-locations-keys-retags-a-key-by-its-identifier-and-destroys-keys-recoverably.md)),
  through the provider that `IRemoteKeyProviderCatalog.TryGetProvider` returns or a `RemoteKeyResolution` holds.
- **A provider package references only `NCode.Secrets.Abstractions`.** The meter and the activity source are static
  members of `NCode.Secrets` (ADR-1599 decision 5), an implementation package references no other
  ([project-template ADR-0132](project-template/0132-implementation-packages-depend-only-on-abstractions.md)), and no
  production assembly reaches another's internals
  ([project-template ADR-0104](project-template/0104-no-cross-assembly-internalsvisibleto.md)).
- **No row names the key.** `CreateKeyAsync` takes a request whose `Algorithm` is the row of the key it creates;
  `DestroyKeyAsync` and `RetagKeyAsync` take the key's identifier and, for a retag, a deployment, and reading the key's
  row would be another call to the service.
- **ADR-1599 rejects a decorator around each registered provider**, because it sees no refusal the resolver makes after
  a call and no call through a provider the catalog doesn't hold.

## Decision

**The provider catalog holds each registered provider behind a recording provider that forwards every member and
records each `CreateKeyAsync`, `DestroyKeyAsync` and `RetagKeyAsync` as one span, one count and one duration under
ADR-1599's names, tagged with the provider's name, the operation, the outcome, `error.type` for an outcome other than
`success` and, for a created key alone, the algorithm of its row.**

1. **The seam.** `DefaultRemoteKeyProviderCatalog` holds each registered provider behind a
   `RecordingRemoteKeyProvider`, so the provider that `TryGetProvider` returns, and the one that a
   `RemoteKeyResolution` and a remote key's binding hold, is that recording provider. It records these three calls
   alone and forwards every other member as it is, so each call ADR-1599 decision 2 lists stays recorded once, where
   the key model calls `RemoteKeyOperation`. This amends ADR-1599 decision 2.
2. **The operations.** `create_key`, `destroy_key` and `retag_key`, named after the provider's methods as ADR-1599's
   operations are. One recorded call is one call of the provider's method, from after the recording provider's checks
   of its arguments to its return, whatever requests it makes to the service.
3. **The tags.** The provider's name is the registered provider's `Name`, bounded by the registered providers.
   `create_key` carries the algorithm of the request's row, bounded as a binding's row is. `destroy_key` and
   `retag_key` carry no algorithm tag, since the call names its key by its identifier alone, and never a placeholder
   such as `_OTHER`, which names a value outside the vocabulary. No tag, span name or event carries the key's
   identifier, the created key's identifier, the deployment, the group, the owner or the secret's identifier. This
   amends ADR-1599 decision 4.
4. **The outcome** is ADR-1599 decision 3's. A null argument throws `ArgumentNullException` before any call and
   records nothing.

## Options considered

- **Recording inside each provider.** Rejected: a provider package would reference `NCode.Secrets` for its meter, which
  project-template ADR-0132 rules out, or a public recording member would join `NCode.Secrets.Abstractions`, which
  [ADR-1603](1603-the-key-models-helpers-live-in-ncode-secrets-and-every-await-in-its-packages-takes-configureawait-false.md)
  keeps for contracts; and a host's own provider would record nothing.
- **A recording interface in `NCode.Secrets.Abstractions` that each provider takes.** Rejected: a public contract kept
  stable from 1.0.0
  ([ADR-1608](1608-the-public-api-is-stable-from-1-0-0-its-members-that-name-an-experimental-dotnet-type-included.md)),
  a constructor change in each provider, and still nothing from a host's own provider that doesn't take it.
- **Recording at the call sites.** Rejected: no call site is in this repository; a host's own code makes the calls.
- **A recording provider in the catalog for these three calls (chosen).** ADR-1599's reasons against a decorator don't
  hold for them: no check of the resolver follows them, and a host reaches a provider for them through the catalog or
  the resolver, which hold the recording provider.

## Consequences

- A host's code that creates, destroys or retags keys through the catalog or the resolver sees each call, for the
  built-in providers and its own alike, with no code in the provider.
- The provider that the catalog, the resolver and a binding hold is the recording provider, not the registered
  instance: code that compares it with the registered instance, or tests its type, sees another object.
- A provider that a host resolves from the service container or builds itself records none of these calls.
- A catalog that a host registers in place of `DefaultRemoteKeyProviderCatalog` records these calls only if it records
  them itself, since the recording provider is internal to `NCode.Secrets`.
- `ListKeysAsync` records nothing under this record;
  [#106](https://github.com/NCodeGroup/Secrets/issues/106) records a listing.
- A change to an operation or a tag changes [metrics.md](../metrics.md) and this record's tests in the same pull
  request.
- Smell: a provider package that references `NCode.Secrets`, a tag that carries a key identifier or a deployment, or a
  call that the recording provider records and a call site of the key model records again.

## References

- [ADR-1599](1599-remote-key-calls-are-traced-and-measured-through-one-static-activity-source-and-meter-and-no-secret-reaches-telemetry.md),
  which this record amends
- [ADR-1577](1577-a-remote-key-provider-lists-only-its-configured-locations-keys-retags-a-key-by-its-identifier-and-destroys-keys-recoverably.md):
  A remote key provider lists only its configured location's keys, retags a key by its identifier, and destroys keys
  recoverably
  — creating, retagging and destroying keys
- [project-template ADR-0132](project-template/0132-implementation-packages-depend-only-on-abstractions.md) and
  [project-template ADR-0104](project-template/0104-no-cross-assembly-internalsvisibleto.md) — the package boundaries
- `src/NCode.Secrets/RemoteKeys/RecordingRemoteKeyProvider.cs`,
  `src/NCode.Secrets/RemoteKeys/DefaultRemoteKeyProviderCatalog.cs` and
  `src/NCode.Secrets/RemoteKeys/RemoteKeyOperation.cs`
- [#102](https://github.com/NCodeGroup/Secrets/issues/102) (this decision)
