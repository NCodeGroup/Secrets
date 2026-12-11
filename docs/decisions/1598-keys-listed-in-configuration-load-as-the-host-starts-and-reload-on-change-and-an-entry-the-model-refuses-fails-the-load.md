# 1598. Keys listed in configuration load as the host starts and reload on change, and an entry the model refuses fails the load

- **Status:** Accepted
- **Date:** 2026-12-11
- **Deciders:** NCode Group

## Context

A host that signs or encrypts with keys it holds lists them somewhere, and lists them in configuration rather than code,
so that adding, rotating or retiring a key is a change of settings. The key model creates a key from a PEM or PKCS#12
file, with its password, or from symmetric material through `ISecretKeyFactory`
([ADR-1596](1596-a-protected-key-is-imported-through-the-key-factory-and-its-family-is-read-from-its-pem-label-or-pkcs8-algorithm.md)),
and reads a key that a key management service holds through `IRemoteKeyResolver`
([ADR-1578](1578-one-resolver-reads-every-remote-key-one-prover-proves-it-and-one-exception-refuses-it.md)). The default
`ISecretKeyCollectionProvider` aggregates every `ICollectionDataSource<SecretKey>` the container holds and rebuilds its
collection when one signals a change. These forces shape the keys a host configures:

- **A key's material is secret.** It stays encrypted in memory
  ([ADR-1540](1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md)),
  and an error message, a log line or an exception's text can reach people and systems the key must not.
- **Reading a remote key is asynchronous.** `IRemoteKeyResolver.ReadKeyAsync` calls the service, and the product bans
  blocking on a task
  ([ADR-1594](1594-the-product-carries-ncode-joses-analyzer-rules-banned-api-lists-and-build-guards-as-copies-of-its-own.md)).
  `IValidateOptions<T>` and the load delegate of NCode.LiveCollections' change-token data source are synchronous; a
  hosted service's start is asynchronous.
- **Configuration is validated when the host starts**
  ([project-template ADR-0106](project-template/0106-configuration-binds-strictly-and-is-validated-at-startup.md)),
  and a configuration reload can carry a mistake the start never saw.
- **A configuration key holds no colon**, which separates its sections, while a key id may.

## Decision

**`AddConfiguredSecretKeys(IConfiguration)` binds the list of key entries at `SecretProtection:Keys` strictly, loads
every entry as the host starts or fails the start, and reloads them all on each configuration change, keeping the keys
it had when a reload is refused.**

1. **The registration.** `AddConfiguredSecretKeys(IConfiguration)`, on the `IServiceBuilder<SecretsLibrary>` that
   `AddSecretsLibrary()` returns, registers an `ICollectionDataSource<SecretKey>` that the default
   `ISecretKeyCollectionProvider` aggregates, the options and their validator, and a hosted service that loads the keys.
   A second call registers nothing.
2. **The shape.** `SecretProtection:Keys` is a list, bound strictly onto `ConfiguredSecretKeysOptions.Keys`. Each entry
   has a `KeyId`, its `Use`, `Algorithm`, `ActivatesWhen`, `RetiresWhen` and `ExpiresWhen`, and exactly one source of
   material: a `PemFile`, encrypted when `Password` is set; a `Pkcs12File`, with its `Password`; a `SymmetricKey` in
   base64url; or a `RemoteKey`, whose `Reference` is the provider's name and the key's identifier separated by a colon,
   and whose `KeyType`, `KeySizeBits` and `Curve`, with the entry's `Algorithm`, choose the provider's row. A relative
   path is read from the application's base directory. A file's bytes are read into a buffer rented as sensitive and
   cleared once the key is created, and its PEM text is decoded into another such buffer.
3. **The validation.** When the host starts, and before each load and reload, every
   `IValidateOptions<ConfiguredSecretKeysOptions>` the container holds runs, so a validator a host adds holds on a
   reload as it does at the start. The built-in one checks that the list and every entry are set, and that every entry
   sets a key id no other entry shares, exactly one source, a password only beside a file, and a remote key's
   reference, key type, size and algorithm. Each failure names the entry by its path, such as
   `SecretProtection:Keys:0:KeyId must be set.`
4. **The failure rule.** An entry the key model refuses, such as a missing file, a wrong password, material that is not
   a key, or a remote key its resolver refuses, fails the whole load, never part of it, with an
   `InvalidOperationException` whose message names the entry by its path and key id and gives one of a fixed set of
   reasons, such as `its file does not exist`. The message never holds the entry's material or password. A local entry's
   exception carries no inner exception, since a library's own text may quote what it couldn't read; a remote entry's
   keeps the service's exception, since a remote key's private material never leaves its service. Only a cancellation of
   the load's own token passes through unwrapped; a cancellation that token didn't cause, such as a remote service's
   timeout, refuses the entry.
5. **When the keys load.** A hosted lifecycle service loads them in `StartingAsync`, before any hosted service's
   `StartAsync`, so a refused entry fails the start. Reading the data source before then throws. Each signal of the
   configuration's reload token loads the keys again, one load at a time: a load that succeeds replaces the keys and
   signals the data source's change token, so the default provider rebuilds its collection and raises its change
   notification; a load that is refused keeps the keys loaded before and logs the refusal's message as an error.
6. **Not decided here.** Watching key files on disk, since the configuration's own reload is the trigger; storing keys
   or writing configuration back; platform certificate stores; and loading the keys in a host that runs no hosted
   services.

## Options considered

- **Loading the keys in the options validator.** Rejected: it is synchronous, and a remote key's read is not.
- **NCode.LiveCollections' change-token data source.** Rejected: its load delegate is synchronous, for the same reason.
- **Reloading through `IOptionsMonitor<T>`.** Rejected: a reload that fails validation throws in the configuration's
  reload callback, which can stop the host rather than keep its keys.
- **Dropping a refused entry and keeping the rest.** Rejected: a partial set changes, without a failure, which key is
  current, so a refused entry fails the whole load.
- **A section keyed by key id.** Rejected: a key id may hold a colon, which a configuration key can't.
- **A list of entries, loaded by a hosted service as the host starts and reloaded whole on each change (chosen).**

## Consequences

- A host lists, rotates and retires its keys in configuration, and a mistake in a new entry fails the start or keeps the
  keys it had instead of signing with a wrong key.
- `NCode.Secrets` takes `Microsoft.Extensions.Hosting.Abstractions`, on `build/NCode.Secrets.Boundary.targets`' list for
  it alone.
- A host that runs no hosted services, such as a bare service provider, never loads the keys, and reading them throws.
- A password in configuration is a `string` the configuration already holds, which can't be cleared: a host binds it
  from a secret store rather than a file it ships.
- Smell: a host that reads a key file itself and adds the key to a static data source, or that keeps a key's password in
  a settings file.

## References

- Code: `ConfiguredSecretKeysRegistration` and the `NCode.Secrets.Configuration` namespace in `NCode.Secrets`.
- [#16](https://github.com/NCodeGroup/Secrets/issues/16) (this decision)
