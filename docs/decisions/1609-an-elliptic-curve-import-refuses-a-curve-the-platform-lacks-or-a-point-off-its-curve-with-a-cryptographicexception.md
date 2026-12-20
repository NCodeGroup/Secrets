# 1609. An elliptic-curve import refuses a curve the platform lacks, or a point off its curve, with a CryptographicException

- **Status:** Accepted
- **Date:** 2026-12-12
- **Deciders:** NCode Group
- **Amends:** 1596

## Context

`ISecretKeyFactory` refuses key material that isn't a valid key of its family with a `CryptographicException`
([ADR-1596](1596-a-protected-key-is-imported-through-the-key-factory-and-its-family-is-read-from-its-pem-label-or-pkcs8-algorithm.md)
decision 3), and its imports read material from outside the process, such as a partner's public key. The platform's
elliptic-curve imports refuse some invalid keys with a `PlatformNotSupportedException` instead. Read on 2026-12-12
with the .NET release the target framework names, on Windows 10.0.28000 and on Ubuntu 26.04 with OpenSSL 3.5.5:

- **An identifier that names no curve.** `1.3.840.10045.3.1.7`, which one changed byte makes of P-256's
  `1.2.840.10045.3.1.7`, throws `PlatformNotSupportedException` from a SubjectPublicKeyInfo and a SEC 1 key on both
  platforms, and from a PKCS#8 key, encrypted or not, on Ubuntu, where Windows throws `CryptographicException`.
- **A point off its curve.** A P-256 public key whose point isn't on the curve throws `PlatformNotSupportedException`
  on Windows and `CryptographicException` on Ubuntu.
- **A curve the platform lacks.** The platform reports a curve it doesn't support with the same exception as an
  identifier that names no curve, and can't tell the two apart.
- **The post-quantum families.** An ML-DSA, ML-KEM, SLH-DSA or composite ML-DSA import lets the platform's
  `PlatformNotSupportedException` reach the caller where the platform lacks the algorithm or the combination,
  whatever key it reads
  ([ADR-1597](1597-ml-kem-and-slh-dsa-keys-are-key-types-of-their-own-created-through-the-key-factory-as-an-akp-key-is.md)
  decision 5,
  [ADR-1605](1605-composite-ml-dsa-keys-are-a-key-type-of-their-own-created-through-the-key-factory-and-refused-where-the-platform-lacks-their-combination.md)).

The `rsa` and `ecc` key type descriptors read a `PUBLIC KEY` PEM through the same platform imports, and
`ISecretKeyTypeDescriptor.ImportPublicKeyMaterial` documents an `ArgumentException` for malformed material. The
platform's PEM imports throw an `ArgumentException` for a PEM that holds no key they read, or more than one, a
`CryptographicException` for a key that isn't valid for their algorithm, and, for an elliptic-curve key, the
`PlatformNotSupportedException` above.

## Decision

**Every elliptic-curve import of `DefaultSecretKeyFactory` throws a `CryptographicException` where the platform throws
a `PlatformNotSupportedException`, with the platform's exception as its inner exception.**

The `rsa` and `ecc` key type descriptors do the same for a public key PEM, with the `ArgumentException` that their
contract documents (decision 4).

1. **The members.** `CreateEccPem`, `CreateEccPkcs8`, `CreateEccEncryptedPem`, `CreateEccEncryptedPkcs8`,
   `CreateEccSpki` and `CreateEccRemote`, and `CreatePem` and `CreatePkcs8` for an elliptic-curve key, through them.
   `CreateEncryptedPem` and `CreateEncryptedPkcs8` count such a failure of their elliptic-curve try as that family's
   failure, as ADR-1596 decision 4 counts a key that doesn't decrypt.
2. **The message.** The exception says that the key's curve is not one the platform supports, or that its public
   point is not on its curve; the inner exception says what the platform found.
3. **Documented.** `ISecretKeyFactory` names the case under each of those members' `CryptographicException`.
4. **The key type descriptors.** The `rsa` and `ecc` key type descriptors refuse a `PUBLIC KEY` PEM that isn't a
   valid key of their family, such as an elliptic-curve key whose curve the platform doesn't support, with the
   `ArgumentException` that `ISecretKeyTypeDescriptor.ImportPublicKeyMaterial` documents for malformed material, and
   keep the platform's exception as its inner exception. The `rsa` descriptor wraps the platform's `ArgumentException`
   and `CryptographicException`; the `ecc` descriptor wraps those and the `PlatformNotSupportedException` of the
   platform's elliptic-curve import, which its RSA import doesn't throw for an invalid key. They read public material
   that a caller supplies, under the contract of
   [ADR-1560](1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md),
   not key material that the factory imports.
5. **Not decided here.** A key the caller passes as an `ECAlgorithm` or a certificate, which the platform has read
   already; and the curves a host registers in the curve catalog.

## Options considered

- **Document `PlatformNotSupportedException`.** Rejected: one invalid key throws either exception, by platform, so a
  caller would catch both to refuse hostile material, and the factory's `PlatformNotSupportedException` would mean
  both a missing algorithm and an invalid key.
- **Check the curve against the curve catalog before the import.** Rejected: a key on a curve that the platform
  supports and the catalog doesn't register imports with no curve name, and such a check would refuse it.
- **Throw `CryptographicException` with the platform's exception inside (chosen).**

## Consequences

- A caller refuses any invalid elliptic-curve key by catching `CryptographicException`, on every platform.
- A valid key on a curve the platform lacks is refused with `CryptographicException` too, and only its inner
  exception says that the platform lacks the curve.
- A caller of a key type descriptor's `ImportPublicKeyMaterial` refuses any invalid RSA or elliptic-curve public key
  PEM by catching `ArgumentException`, on every platform.
- Smell: an elliptic-curve import of the factory that lets a `PlatformNotSupportedException` reach its caller.

## References

- [ADR-1596](1596-a-protected-key-is-imported-through-the-key-factory-and-its-family-is-read-from-its-pem-label-or-pkcs8-algorithm.md):
  A protected key is imported through the key factory, and its family is read from its PEM label or PKCS#8 algorithm
- [ADR-1597](1597-ml-kem-and-slh-dsa-keys-are-key-types-of-their-own-created-through-the-key-factory-as-an-akp-key-is.md):
  ML-KEM and SLH-DSA keys are key types of their own, created through the key factory as an AKP key is
- [ADR-1605](1605-composite-ml-dsa-keys-are-a-key-type-of-their-own-created-through-the-key-factory-and-refused-where-the-platform-lacks-their-combination.md):
  Composite ML-DSA keys are a key type of their own, created through the key factory and refused where the platform
  lacks their combination
- [ADR-1560](1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md):
  A key type is one registered descriptor in one catalog, and stored key material is decoded by its encoding
- Code: `DefaultSecretKeyFactory` in `NCode.Secrets`, and its tests in `DefaultSecretKeyFactoryUnsupportedCurveTests`
  and `DefaultSecretKeyFactoryPropertyTests`; `RsaSecretKeyTypeDescriptor` and `EccSecretKeyTypeDescriptor`, and their
  tests in `AsymmetricSecretKeyImportExportTests`
- [#82](https://github.com/NCodeGroup/Secrets/issues/82) (this decision)
