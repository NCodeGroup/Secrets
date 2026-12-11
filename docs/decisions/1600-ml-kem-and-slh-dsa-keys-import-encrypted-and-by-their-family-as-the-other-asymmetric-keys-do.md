# 1600. ML-KEM and SLH-DSA keys import encrypted and by their family as the other asymmetric keys do

- **Status:** Accepted (amended by 1602, 1605)
- **Date:** 2026-12-11
- **Deciders:** NCode Group
- **Amends:** 1596, 1597

## Context

[ADR-1596](1596-a-protected-key-is-imported-through-the-key-factory-and-its-family-is-read-from-its-pem-label-or-pkcs8-algorithm.md)
imports an encrypted PKCS#8 key through typed members for RSA, elliptic-curve and ML-DSA keys, and reads the family of
a key the caller doesn't know: `CreatePkcs8` from its algorithm identifier, `CreateEncryptedPkcs8` by decrypting it as
each family in turn.
[ADR-1597](1597-ml-kem-and-slh-dsa-keys-are-key-types-of-their-own-created-through-the-key-factory-as-an-akp-key-is.md)
adds the ML-KEM and SLH-DSA key types and leaves both imports out of its decision 7. These forces shape them:

- **The BCL decrypts each as its own family.** `MLKem` and `SlhDsa` each import an encrypted PKCS#8 key, as DER or
  PEM, with its password, as `MLDsa` does. Each throws `CryptographicException` for a wrong password and for another
  family's key, and `PlatformNotSupportedException` where the platform lacks the algorithm, before it reads the key
  (.NET 10 on Windows 11, on Ubuntu 26.04 with OpenSSL 3.5.5 and on Ubuntu 24.04 with OpenSSL 3.0.13, read on
  2026-12-11).
- **Each parameter set has an OID of its own.** RFC 9935 names `id-alg-ml-kem-512`, `-768` and `-1024`
  (`2.16.840.1.101.3.4.4.1` to `.3`), and RFC 9909 the twelve SLH-DSA sets, `id-slh-dsa-sha2-128s` to
  `id-slh-dsa-shake-256f` (`2.16.840.1.101.3.4.3.20` to `.31`).
- **Each try runs the key derivation.** A key of the last family tried, or a wrong password, runs it once for each
  family tried.

## Decision

**ML-KEM and SLH-DSA keys import from an encrypted PKCS#8 key through typed members, and the members that read a key's
family read and decrypt them as ADR-1596 does the other families.**

1. **Typed members.** `CreateMlKemEncryptedPem`, `CreateMlKemEncryptedPkcs8`, `CreateSlhDsaEncryptedPem` and
   `CreateSlhDsaEncryptedPkcs8` take what `CreateAkpEncryptedPem` and `CreateAkpEncryptedPkcs8` take, and create the
   key as `CreateMlKem` and `CreateSlhDsa` do (ADR-1597 decision 4). A PEM with no encrypted private key, or more than
   one, throws `ArgumentException`.
2. **Detection by algorithm.** `CreatePkcs8`, and `CreatePem` for a `PRIVATE KEY` block, read the three ML-KEM OIDs as
   ML-KEM and the twelve SLH-DSA OIDs as SLH-DSA. Where the platform lacks the algorithm, the BCL's
   `PlatformNotSupportedException` reaches the caller (ADR-1597 decision 5).
3. **Detection by decryption.** `CreateEncryptedPkcs8`, and `CreateEncryptedPem` with the PEM's DER, try RSA,
   elliptic-curve and ML-DSA as ADR-1596 decision 4 says, then ML-KEM, then SLH-DSA, each only where the platform
   supports it. When none succeeds, they throw ADR-1596's `CryptographicException`, with each family's failure.
4. **Not decided here.** Either type in a certificate or a PKCS#12 file, and how the elliptic-curve try reads a key.

## Options considered

- **Decrypt once, then read the algorithm.** Rejected, as ADR-1596 rejects `Pkcs8PrivateKeyInfo.DecryptAndDecode` and
  decrypting PBES2 in the library.
- **Read only an unencrypted key's family.** Rejected: a host that stores an ML-KEM or SLH-DSA key encrypted, as it
  stores an RSA key, loads it without naming its family, as `AddConfiguredSecretKeys` loads a `PemFile`
  ([ADR-1598](1598-keys-listed-in-configuration-load-as-the-host-starts-and-reload-on-change-and-an-entry-the-model-refuses-fails-the-load.md)).
- **The post-quantum families tried first.** Rejected: an RSA or elliptic-curve key, the most common, decrypts on the
  first or second try.
- **Typed members, the OIDs read, and two more families tried last (chosen).**

## Consequences

- A host imports an ML-KEM or SLH-DSA key file as it stores it, and a configured `PemFile` of either family loads.
- A wrong password, or a key of a family without a key type, runs the key derivation up to five times where the
  platform supports every algorithm.
- `ISecretKeyFactory` gains four members, which an implementation outside the product implements too.
- Smell: a host that decrypts an ML-KEM or SLH-DSA key file itself before handing it to the factory.

## References

- [ADR-1596](1596-a-protected-key-is-imported-through-the-key-factory-and-its-family-is-read-from-its-pem-label-or-pkcs8-algorithm.md),
  [ADR-1597](1597-ml-kem-and-slh-dsa-keys-are-key-types-of-their-own-created-through-the-key-factory-as-an-akp-key-is.md)
  and
  [ADR-1598](1598-keys-listed-in-configuration-load-as-the-host-starts-and-reload-on-change-and-an-entry-the-model-refuses-fails-the-load.md)
- [RFC 9909](https://www.rfc-editor.org/info/rfc9909) and [RFC 9935](https://www.rfc-editor.org/info/rfc9935)
- Code: `ISecretKeyFactory` in `NCode.Secrets.Abstractions`, `DefaultSecretKeyFactory` in `NCode.Secrets`
- [#24](https://github.com/NCodeGroup/Secrets/issues/24) (this decision)
