# 1669. The provider catalog's providers record each key listing as one call, without an algorithm

- **Status:** Accepted
- **Date:** 2026-12-14
- **Deciders:** NCode Group
- **Amends:** 1599, 1656

## Context

[ADR-1599](1599-remote-key-calls-are-traced-and-measured-through-one-static-activity-source-and-meter-and-no-secret-reaches-telemetry.md)
records each call to a key management service as one span, one count and one duration, tagged with the provider's
name, the operation, the algorithm, the outcome and `error.type`, and
[ADR-1656](1656-the-provider-catalogs-providers-record-key-creation-destruction-and-retagging-tagged-without-a-key-identifier.md)
records key creation, destruction and retagging through the recording provider that the provider catalog holds each
registered provider behind. `IRemoteKeyProvider.ListKeysAsync` runs outside both, so a host's job that reclaims keys
([ADR-1577](1577-a-remote-key-provider-lists-only-its-configured-locations-keys-retags-a-key-by-its-identifier-and-destroys-keys-recoverably.md))
sees no span or measurement of its listings, while NCode.Jose leaves every remote key call to NCode.Secrets
([NCodeGroup/Jose ADR-1637](https://github.com/NCodeGroup/Jose/blob/main/docs/decisions/1637-each-token-and-cryptographic-operation-records-one-duration-histogram-and-one-span-tagged-with-its-algorithm-and-outcome.md)
decision 8). These forces shape how a listing is recorded:

- **A listing is lazy and pages through its service.** `ListKeysAsync` returns an `IAsyncEnumerable<RemoteKeyListing>`
  that makes no request until it is read, then requests a page of keys, and for some services each key's tags, as its
  reader asks for more. AWS KMS reads 1,000 keys a page, and Azure Key Vault and Google Cloud KMS page inside their SDKs.
- **The recording provider sees listings, not requests.** A provider package references only
  `NCode.Secrets.Abstractions`
  ([project-template ADR-0132](project-template/0132-implementation-packages-depend-only-on-abstractions.md)), so the
  meter in `NCode.Secrets` reaches a provider's calls only through the recording provider, which sees each read of a
  listing and never the request behind it.
- **A listing has no row.** It returns keys of every row its location holds, and each listing names no algorithm.
- **The reader controls the pace.** Between two listings, the reader's own work runs, such as destroying a key.

## Decision

**The recording provider records each listing as one call of the operation `list_keys`, from the request for its first
listing to its end, tagged with the provider's name and the outcome and, for an outcome other than `success`,
`error.type`, and with no algorithm tag.**

1. **One recorded call is the whole listing.** The call starts when the listing is first read and ends when it ends,
   when it throws, or when its reader stops reading it and disposes it. It counts once, and its duration and its span
   cover every page it reads and the reader's work between listings. A listing that is never read records nothing, and
   a null request throws `ArgumentNullException` before any call and records nothing. This amends ADR-1656 decision 1,
   which records only creation, destruction and retagging.
2. **The algorithm tag is absent.** A listing carries no `ncode.secrets.remote_key.algorithm` tag, as a
   `destroy_key` or `retag_key` call carries none, and never a placeholder such as `_OTHER`. This amends ADR-1599
   decision 4.
3. **The outcome** is ADR-1599 decision 3's: `success` for a listing that ends or that its reader stops reading,
   `canceled` for an `OperationCanceledException` once the reader's token is canceled, `refused` for a
   `RemoteKeyRefusedException` and `failure` for any other exception, with `error.type` its full type name and never
   its message.
4. **The tags hold nothing from the listings.** No tag, span name or event carries a listed key's identifier, its
   group, its owner, its secret's identifier or the request's deployment.

## Options considered

- **Each page request as one call.** Rejected: only the provider sees its requests, so each provider package would
  record them itself, which needs the meter in `NCode.Secrets` that ADR-1656 keeps out of the provider packages, and a
  host's own provider would record nothing.
- **Each read of a listing as one call.** Rejected: most reads return a listing a page already holds, so the count
  would be the number of keys, not of calls to the service.
- **The algorithm of each listed key's row.** Rejected: a listing returns keys of many rows, and a listing names none.
- **The whole listing as one call, without an algorithm (chosen).** The recording provider sees its start and its end,
  for the built-in providers and a host's own alike.

## Consequences

- A host sees how many listings its jobs run, how long each takes and how each ends, for every provider the catalog
  holds.
- A listing's duration includes the reader's work between listings, so a slow reader lengthens it; a host that needs
  the service's own latency reads its SDK's telemetry.
- A listing's count says nothing of how many pages or keys it read.
- A change to the operation or its tags changes [metrics.md](../metrics.md) and this record's tests in the same pull
  request.
- Smell: a provider package that records its own page requests, or a listing tagged with an algorithm.

## References

- [ADR-1599](1599-remote-key-calls-are-traced-and-measured-through-one-static-activity-source-and-meter-and-no-secret-reaches-telemetry.md):
  Remote key calls are traced and measured through one static activity source and meter, and no secret reaches
  telemetry, which this record amends
- [ADR-1656](1656-the-provider-catalogs-providers-record-key-creation-destruction-and-retagging-tagged-without-a-key-identifier.md):
  The provider catalog's providers record key creation, destruction and retagging, tagged without a key identifier,
  which this record amends
- `src/NCode.Secrets/RemoteKeys/RecordingRemoteKeyProvider.cs` and `src/NCode.Secrets/RemoteKeys/RemoteKeyTelemetry.cs`
- [#106](https://github.com/NCodeGroup/Secrets/issues/106) (this decision)
