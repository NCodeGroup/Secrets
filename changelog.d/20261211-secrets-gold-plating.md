### Added

- Choosing, comparing and generating keys: every asymmetric key's `HasPrivateKey` says whether it holds its private
  half; `SecretKeyCriteria` and `SecretKeyCollectionExtensions` choose keys from a collection by key id, key type,
  `use`, `alg` and lifecycle, and `TryGetCurrent` returns the active match that activated last;
  `TryComputeSubjectPublicKeyInfoHash` and `HasSamePublicKey` identify a key's public half; and `GenerateKey` on
  `ISecretKeyTypeCatalog` generates a key of any registered key type in one call.
  ([#13](https://github.com/NCodeGroup/Secrets/issues/13),
  [ADR-1595](docs/decisions/1595-every-asymmetric-key-says-whether-it-holds-its-private-half-and-a-collections-current-key-is-the-active-match-that-activated-last.md))
