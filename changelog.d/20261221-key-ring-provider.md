### Added

- `NCode.Secrets.KeyRing` keeps keys in a TPM or a hardware security module through the operating system's key stores,
  Windows CNG key storage providers and OpenSSL providers, with .NET's own `RSA`, `ECDsa` and `ECDiffieHellman` and no
  dependency of its own. It signs with `RS`, `PS` and `ES` algorithms, decrypts content keys with `RSA-OAEP` and
  `RSA-OAEP-256` and agrees keys with `ECDH-ES`, each with a key that an operator has provisioned in the device first.
  A key's identifier is `<store>/<key>`, and the provider reads no part of it as a provider name or a URI. The options
  refuse a key URI template that holds `pin-value`, in any letter case, and on Linux the default key opener
  percent-encodes the key's name as one URI component, so a key name such as `k;pin-value=1234` can't add an attribute,
  and on Windows a CNG key name has none; a PIN reaches the store through `pin-source` in the template, the provider's
  own login or a key opener the host registers. The provider creates, lists, retags and destroys no key.
  ([ADR-1710](docs/decisions/1710-an-os-key-store-provider-reaches-tpm-and-hsm-keys-through-cng-and-openssl-providers-and-creates-lists-and-destroys-none.md))
- `RemoteKeyProviderNames.KeyRing` names that provider, `key-ring`.

### Changed

- `IRemoteKeyProvider.DestroyKeyAsync` documents `InvalidOperationException` for a provider whose keys an operator
  removes; the providers that destroy keys complete as before.
