# 1596. A protected key is imported through the key factory, and its family is read from its PEM label or PKCS#8 algorithm

- **Status:** Accepted (amended by 1600, 1602, 1609)
- **Date:** 2026-12-10
- **Deciders:** NCode Group

## Context

A host usually stores a private key protected: as an encrypted PKCS#8 key (`-----BEGIN ENCRYPTED PRIVATE KEY-----`,
or its DER `EncryptedPrivateKeyInfo`, RFC 5958) or as a PKCS#12 (`.pfx`) file that also carries its issuers'
certificates. `ISecretKeyFactory` imports unencrypted PEM and PKCS#8 for each family and a certificate collection
([ADR-1581](1581-a-certificate-key-carries-its-issuers-certificates-and-one-factory-method-builds-it-from-a-whole-chain.md)).
These forces shape the import of protected keys:

- **Decrypted material is secret.** A key's private material stays encrypted in memory
  ([ADR-1540](1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md)),
  and a password or decrypted key held in a `string` or an array the library doesn't rent can't be cleared.
- **The BCL decrypts only as one family.** `RSA`, `ECDiffieHellman` and `MLDsa` each import an encrypted PKCS#8 key
  with its password, and no public member decrypts one without naming the family. Importing another family's key
  throws the same `CryptographicException`, with the same message, as a wrong password (.NET 10, read on 2026-12-10).
- **A key names its family.** A PEM label names a PKCS#1 (`RSA PRIVATE KEY`) or SEC 1 (`EC PRIVATE KEY`) key, and a
  PKCS#8 key its algorithm identifier's OID (RFC 5208); an encrypted key's identifier is inside its ciphertext.

## Decision

**`ISecretKeyFactory` imports a password-protected key, for each family and with the family read from the key, and a
PKCS#12 file as a whole chain; the password is a `ReadOnlySpan<char>`.**

1. **The members.** `CreateRsaEncryptedPem`, `CreateEccEncryptedPem` and `CreateAkpEncryptedPem` import an encrypted
   PKCS#8 PEM, and the `…EncryptedPkcs8` members its DER, each with its password and an optional certificate; the AKP
   members create the key as `CreateAkp` does
   ([ADR-1590](1590-an-akp-key-is-created-through-the-key-factory-as-an-rsa-or-elliptic-curve-key-is.md) decision 1).
   `CreatePkcs12` imports a PKCS#12 file's bytes with its password. `CreatePem`, `CreatePkcs8`, `CreateEncryptedPem`
   and `CreateEncryptedPkcs8` read the key's family from the key. All are members of `ISecretKeyFactory`, implemented
   by `DefaultSecretKeyFactory`.
2. **Secrets stay cleared.** The BCL decrypts into pooled buffers it clears, the factory decodes a PEM's unencrypted
   PKCS#8 into a buffer rented as sensitive, and the key keeps its private key only as the protector's ciphertext.
3. **The detection rule.** `CreatePem` takes the one private key among the PEM's blocks, skipping any other label:
   `RSA PRIVATE KEY` is RSA, `EC PRIVATE KEY` elliptic-curve, and `PRIVATE KEY` is read as `CreatePkcs8` reads it.
   `CreatePkcs8` reads the algorithm identifier's OID: `rsaEncryption` (`1.2.840.113549.1.1.1`, RFC 8017) is RSA,
   `id-ecPublicKey` (`1.2.840.10045.2.1`, RFC 5480) elliptic-curve, and `id-ml-dsa-44`, `-65` and `-87`
   (`2.16.840.1.101.3.4.3.17` to `.19`, RFC 9881) AKP. Another OID throws `NotSupportedException` and a malformed key
   `CryptographicException`. A PEM with no private key, more than one, an encrypted one given to `CreatePem` or an
   unencrypted one given to `CreateEncryptedPem` throws `ArgumentException`.
4. **An encrypted key's family.** `CreateEncryptedPkcs8` decrypts the key as RSA, then elliptic-curve, then ML-DSA
   where the platform supports it, and returns the first that succeeds; `CreateEncryptedPem` does the same with the
   PEM's DER. When none does, it throws `CryptographicException`, with each family's failure as its inner exception:
   a wrong password and a family without a key type fail alike, as the BCL reports them alike. Only the decryption is
   tried as each family: a failure after a family decrypts the key, such as bytes that follow it, is thrown as it is.
5. **A PKCS#12 file.** `CreatePkcs12` loads the file with `X509CertificateLoader.LoadPkcs12Collection` and its default
   limits, `Exportable`, so the key exports as PKCS#8 on Windows, and `EphemeralKeySet`, so it stays out of the
   platform's key store, except on macOS, which refuses that flag. It builds the key as
   `Create(KeyMetadata, X509Certificate2Collection)` does (ADR-1581 decision 2) and disposes every certificate.
6. **Not decided here.** Exporting a private key, loading keys from files or configuration, other key types, and a
   legacy encrypted PKCS#1 or SEC 1 PEM with `Proc-Type` headers, which the BCL doesn't read.

## Options considered

- **A password as a `string`.** Rejected: it can't be cleared.
- **Only the family-detecting members.** Rejected: a caller that knows the family gets its key type and its error.
- **`Pkcs8PrivateKeyInfo.DecryptAndDecode` from `System.Security.Cryptography.Pkcs`.** Rejected: a package outside the
  allowed list
  ([ADR-1594](1594-the-product-carries-ncode-joses-analyzer-rules-banned-api-lists-and-build-guards-as-copies-of-its-own.md)),
  and it returns the decrypted key in an array the library doesn't rent.
- **Decrypting PBES2 in the library.** Rejected: it repeats the key derivation and cipher the BCL runs.
- **Typed members, detection by PEM label and PKCS#8 OID, and an encrypted key tried as each family (chosen).**

## Consequences

- A host imports a key file as it stores it, and a caller that doesn't know the family calls one member.
- An encrypted key of the last family tried, or a wrong password, runs the key derivation up to three times.
- `ISecretKeyFactory` gains eleven members, which an implementation outside the product implements too.
- Smell: a host that decrypts a key file before handing it to the factory, or keeps a key's password in a `string`.

## References

- [ADR-1540](1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md),
  [ADR-1581](1581-a-certificate-key-carries-its-issuers-certificates-and-one-factory-method-builds-it-from-a-whole-chain.md)
  and [ADR-1590](1590-an-akp-key-is-created-through-the-key-factory-as-an-rsa-or-elliptic-curve-key-is.md)
- RFC 5208, RFC 5480, RFC 5958, RFC 8017 and RFC 9881
- Code: `ISecretKeyFactory` in `NCode.Secrets.Abstractions`, `DefaultSecretKeyFactory` in `NCode.Secrets`
- [#14](https://github.com/NCodeGroup/Secrets/issues/14) (this decision)
