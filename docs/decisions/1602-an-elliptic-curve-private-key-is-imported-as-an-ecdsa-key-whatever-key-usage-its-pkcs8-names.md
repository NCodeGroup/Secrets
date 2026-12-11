# 1602. An elliptic-curve private key is imported as an ECDsa key, whatever key usage its PKCS#8 names

- **Status:** Accepted
- **Date:** 2026-12-11
- **Deciders:** NCode Group
- **Amends:** 1596, 1600

## Context

[ADR-1596](1596-a-protected-key-is-imported-through-the-key-factory-and-its-family-is-read-from-its-pem-label-or-pkcs8-algorithm.md)
imports an elliptic-curve private key from a PEM, a PKCS#8 key or an encrypted PKCS#8 key, and
[ADR-1600](1600-ml-kem-and-slh-dsa-keys-import-encrypted-and-by-their-family-as-the-other-asymmetric-keys-do.md)
decision 4 leaves open how the elliptic-curve try reads a key. An `EccSecretKey` stores its private key as PKCS#8 and
exports it as an `ECDsa` key or an `ECDiffieHellman` key. These forces shape the import:

- **A PKCS#8 key can name its key usage.** A `PrivateKeyInfo` (RFC 5208) carries optional attributes. Windows writes
  one into the encrypted PKCS#8 export of an elliptic-curve key: a key usage (`2.5.29.15`, RFC 5280) of
  `digitalSignature` alone for an `ECDsa` key, and of `digitalSignature` and `keyAgreement` for an `ECDiffieHellman`
  key. Its unencrypted export carries no attribute (.NET 10 on Windows 10.0.28000, read on 2026-12-11).
- **Windows reads that attribute.** There, `ECDiffieHellman` refuses a key whose key usage is `digitalSignature` alone,
  from a PEM, a PKCS#8 key or an encrypted PKCS#8 key, with the `CryptographicException` "Key is not a valid public or
  private key."; `ECDsa` imports a key whose key usage is `digitalSignature`, `keyAgreement` or both. On Ubuntu 26.04,
  both import every such key (.NET 10, read on 2026-12-11).
- **The stored key carries no attribute.** The unencrypted PKCS#8 that an imported `ECDsa` key exports carries no
  attribute, and imports as an `ECDiffieHellman` key on Windows too (.NET 10, read on 2026-12-11).

## Decision

**`DefaultSecretKeyFactory` imports an elliptic-curve private key into an `ECDsa` key, whatever key usage its PKCS#8
attributes name, and the key it creates exports as an `ECDsa` key and as an `ECDiffieHellman` key alike.**

1. **The members.** `CreateEccPem`, `CreateEccPkcs8`, `CreateEccEncryptedPem` and `CreateEccEncryptedPkcs8` import into
   an `ECDsa` key, and so do `CreatePem` and `CreatePkcs8` for an elliptic-curve key, through them, and
   `CreateEncryptedPem` and `CreateEncryptedPkcs8` in their elliptic-curve try (ADR-1596 decision 4).
2. **The attribute isn't kept.** The key stores the unencrypted PKCS#8 that its `ECDsa` key exports, without the
   attribute, so `ExportECDsa` and `ExportECDiffieHellman` both return its private key.
3. **Not decided here.** The key of a certificate or a PKCS#12 file, which `Create` reads through the certificate
   ([ADR-1581](1581-a-certificate-key-carries-its-issuers-certificates-and-one-factory-method-builds-it-from-a-whole-chain.md)),
   and the other families' imports.

## Options considered

- **`ECDiffieHellman`.** Rejected: on Windows it refuses the encrypted export of an `ECDsa` key, the common signing key.
- **`ECDiffieHellman`, then `ECDsa` when it fails.** Rejected: a wrong password runs the key derivation once more, and
  `ECDsa` alone imports every key that `ECDiffieHellman` imports.
- **Removing the attributes before the import.** Rejected: an encrypted key's attributes are inside its ciphertext,
  which only the BCL's import decrypts (ADR-1596's options).
- **`ECDsa` for every elliptic-curve import (chosen).**

## Consequences

- A host imports an elliptic-curve key that Windows exported, encrypted or not, on every platform.
- A key whose PKCS#8 names a key usage of `digitalSignature` alone still exports as an `ECDiffieHellman` key: the model
  doesn't enforce that attribute.
- Smell: an import member of the factory that creates an `ECDiffieHellman` key to read an elliptic-curve private key.

## References

- [ADR-1581](1581-a-certificate-key-carries-its-issuers-certificates-and-one-factory-method-builds-it-from-a-whole-chain.md),
  [ADR-1596](1596-a-protected-key-is-imported-through-the-key-factory-and-its-family-is-read-from-its-pem-label-or-pkcs8-algorithm.md)
  and
  [ADR-1600](1600-ml-kem-and-slh-dsa-keys-import-encrypted-and-by-their-family-as-the-other-asymmetric-keys-do.md)
- [RFC 5208](https://www.rfc-editor.org/info/rfc5208) and [RFC 5280](https://www.rfc-editor.org/info/rfc5280)
- Code: `DefaultSecretKeyFactory` in `NCode.Secrets`, and its tests in `DefaultSecretKeyFactoryEcdsaImportTests`
- [#27](https://github.com/NCodeGroup/Secrets/issues/27) (this decision)
