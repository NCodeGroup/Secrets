# 1750. A remote-key capability is found by its contract type, from registered contracts

- **Status:** Accepted
- **Date:** 2026-12-30
- **Deciders:** NCode Group
- **Amends:** 1744, 1745, 1746, 1748

## Context

ADR-1744 makes each operation of a key management service a contract that extends `IRemoteKeyService`. Services differ
in the contracts they have: AWS KMS reads, signs, decrypts, agrees, decapsulates, manages and wraps; Azure Key Vault
lacks key agreement and decapsulation, Google Cloud KMS key agreement; the key ring manages and wraps nothing. Some
operations exist at one vendor alone, such as Azure Key Vault's secure key release or Google Cloud KMS's raw
encryption, and others at some vendors only, such as MAC signing at AWS KMS and Google Cloud KMS.

A host registers each role apart so that its identity holds only the permissions of that role: a host that only wraps
registers no public-key reader and no descriptor, and one that only signs registers no wrapper (ADR-1745). The catalog
checks every registration when it is built, and every call to a service is recorded once on ADR-1599's span, counter
and histogram (ADR-1748). The recording code lives in `NCode.Secrets`; provider packages reference only
`NCode.Secrets.Abstractions`. Every package but Google Cloud KMS is trim- and AOT-compatible (ADR-1654).

A bag with a property per contract and a catalog with a lookup per registration shape are a closed set: a contract that
one vendor alone has can't be added from that vendor's package, since it changes the vendor-neutral bag, the catalog,
its checks and its internal recording. The library already learns open vocabularies from registered descriptors that a
catalog checks once: key types from `ISecretKeyTypeDescriptor` (ADR-1560), curves from `EccCurveSpecification`, and
rows from `IRemoteKeyDescriptorSource`.

## Decision

**A caller finds a capability by its contract type, `TryGet<TContract>(name)`, in the one bag the catalog keeps per
service; the package that declares a contract registers a `RemoteKeyContract<TContract>` that says which rules it
carries and how its calls are recorded; and a contract that one service alone has lives in that service's package.**

1. **Lookup.** `IRemoteKeyServiceCatalog` has `Names` and `TryGetServices(name, out services)`. The sealed
   `RemoteKeyServices` has `Name`, `IsDescribed`, `Contracts`, `TryGet<TContract>` and `GetRequired<TContract>`, where
   `TContract : class, IRemoteKeyService`; `RemoteKeyServices.Create` builds one for a test or a host's own catalog.
   The extension `TryGet<TContract>(name, out contract)` is the one way to find a capability. The catalog has no
   member per contract, and the bag no property per contract. The resolver resolves no key under a name that no
   descriptor source describes, such as one that only wraps keys.
2. **Contracts are registered.** `RemoteKeyContract<TContract>` declares `Operations`, `RequiresDescriptor`,
   `RequiredWhenDescribed` and an optional `Recording`. `AddSecretsLibrary` registers the seven contracts of
   `NCode.Secrets.Abstractions`; a package that declares a contract registers it, with `TryAddRemoteKeyContract`, in
   the method that registers its implementation. Registering one twice is a no-op.
3. **Services are registered alike.** Every implementation registers as `IRemoteKeyService`, a wrapper included. The
   registration methods stay one per role, so least privilege is unchanged.
4. **Checks.** The catalog fails when it is built for: two declarations of one contract; an operation not written in
   lowercase letters, digits and underscores, or declared by two contracts; a service name that isn't a valid provider
   name, lowercase letters and digits in groups separated by single hyphens; a service that matches no registered
   contract; two implementations of one contract for one name; a name with a contract that requires a descriptor and no
   descriptor; a described name without each contract required when described (the public-key reader); and a described
   name with no service.
5. **Recording.** `IRemoteKeyCallRecorder`, in `NCode.Secrets.Abstractions`, records a call, or a stream of results
   such as a listing, on ADR-1599's span, counter and histogram. The catalog gives each contract a recorder bound to the
   service's name and the contract's declared operations, which refuses any other operation, and applies the contract's
   `Recording` once. A contract that the key model calls (`IRemotePublicKeyReader`, `IRemoteKeySigner`,
   `IRemoteKeyDecryptor`, `IRemoteKeyAgreement`, `IRemoteKeyDecapsulator`) declares none; a contract a host calls
   (`IRemoteKeyManager`, `IRemoteKeyWrapper`, and any added later) declares one. No identifier, access or secret
   reaches a tag.
6. **A capability one service has.** Its contract is a public interface in that provider's package, in namespace
   `NCode.Secrets.RemoteKeys`, with no vendor SDK type in its signature. When a second service implements the same
   operation, the contract moves to `NCode.Secrets.Abstractions` and the provider's assembly forwards it.
7. **A variation is not a capability.** A difference inside one operation, such as `IRemoteKeyWrapper.BindsContext` or
   a row of the mapping vocabulary, stays a member of its contract or a row of a descriptor source; a new operation is
   a new contract.

This amends ADR-1744 decisions 1 to 3, whose `RemoteKeyServices` properties, `TryGetWrapper` and `TryGetManager` this
replaces; ADR-1745 decision 7, whose wrapper registers as a service and whose duplicate-name check is decision 4's;
ADR-1746 decision 2, which now also allows decision 6's contract; and ADR-1748 decisions 1 and 4, whose decorators
come from each contract's `Recording`.

## Options considered

- **A property or a lookup per contract.** Rejected: each new contract, and each one vendor alone has, changes the
  vendor-neutral catalog, its bag, its checks and its internal recording, which a provider package can't reach.
- **A catalog per registration shape, such as `IRemoteKeyWrapperCatalog`.** Rejected: the next contract that registers
  apart needs another catalog, and a provider package still can't record its calls.
- **The wrapper in the bag with an optional public-key reader.** Rejected: every caller checks for a reader the
  resolver needs, and the bag stays a closed list.
- **Keyed services of the container.** Rejected: the container can't list the names a contract is registered under,
  so the checks of decision 4 can't run at start-up, a second registration silently wins, and nothing decorates a
  call for recording.
- **Each service answers `GetService(Type)`.** Rejected: each implementation writes the lookup, each decorator forwards
  it, and a wrapper registered apart still needs a bag.
- **A bag keyed by contract type, from registered contracts (chosen).** It is the shape of ASP.NET Core's
  `IFeatureCollection`, whose features include ones only one server has, and of the library's own descriptor catalogs.
  It needs no reflection over runtime types and no `MakeGenericType`, so it stays trim- and AOT-compatible.

## Consequences

- A capability is added in the package that has it: a contract, an implementation, a registration and, when a host
  calls it, a recording decorator. `NCode.Secrets.Abstractions` and `NCode.Secrets` don't change.
- NCode.Identity finds its managers with `TryGet<IRemoteKeyManager>` and its wrappers with `TryGet<IRemoteKeyWrapper>`;
  NCode.Jose's library code is unchanged.
- The concept page keeps a table of which service has which contract; `docs/metrics.md` lists each declared operation.
- Smell: a `TryGetX` member on the catalog, a property per contract on `RemoteKeyServices`, a provider package that
  edits `NCode.Secrets` to add an operation, a call recorded twice, or an operation recorded that no contract declared.

## References

- ADR-1744, ADR-1745, ADR-1746 and ADR-1748, which this record amends; ADR-1560, ADR-1599 and ADR-1654
- [#270](https://github.com/NCodeGroup/Secrets/issues/270), which builds it
- ASP.NET Core `IFeatureCollection`; Microsoft.Extensions.AI `IChatClient.GetService`
