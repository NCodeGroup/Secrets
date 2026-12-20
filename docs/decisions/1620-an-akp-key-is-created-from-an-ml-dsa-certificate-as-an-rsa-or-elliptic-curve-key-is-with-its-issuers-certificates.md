# 1620. An AKP key is created from an ML-DSA certificate as an RSA or elliptic-curve key is, with its issuers' certificates

- **Status:** Accepted
- **Date:** 2026-12-12
- **Deciders:** NCode Group
- **Amends:** 1590

## Context

[ADR-1590](1590-an-akp-key-is-created-through-the-key-factory-as-an-rsa-or-elliptic-curve-key-is.md) decision 6 leaves
a certificate whose key is ML-DSA (FIPS 204, RFC 9881) out of `ISecretKeyFactory.Create(KeyMetadata, X509Certificate2)`
and its collection form, because `AkpSecretKey` carries no issuer certificates and the collection form would drop a
key's chain. These facts bear on bringing it in:

- **The issuers live on the key.**
  [ADR-1581](1581-a-certificate-key-carries-its-issuers-certificates-and-one-factory-method-builds-it-from-a-whole-chain.md)
  decision 1 has `AsymmetricSecretKey` carry the certificates of the authorities that issued a key's certificate, and
  the RSA and ECC key constructors take them as an optional last parameter. The shipped `AkpSecretKey` constructor, a
  primary constructor, takes the key's metadata, parameter set, raw public key and certificate, and no issuers.
- **The public API is stable.**
  [ADR-1608](1608-the-public-api-is-stable-from-1-0-0-its-members-that-name-an-experimental-dotnet-type-included.md)
  promises every shipped member of a 1.x package, that constructor included. A subclass compiled against it calls it
  by its exact signature, so one more parameter, optional or not, fails that subclass with a `MissingMethodException`.
- **A primary constructor fixes the base call.** C# requires every other constructor of a type with a primary
  constructor to call it through `this(...)` (CS8862), so a second constructor can't pass the base class an argument
  that the primary constructor doesn't. Read on 2026-12-12 with the SDK `global.json` pins.
- **The platform reads an ML-DSA certificate.** Read on 2026-12-12 with the .NET release the target framework names, on
  Windows 10.0.28000 and on Ubuntu 26.04 with OpenSSL 3.5.5. For a certificate whose key is ML-DSA,
  `GetECDiffieHellmanPrivateKey()`, `GetECDsaPrivateKey()` and `GetRSAPrivateKey()` return `null` and
  `GetMLDsaPrivateKey()` returns its key. Without its private key, `GetRSAPublicKey()` and `GetECDsaPublicKey()` return
  `null` and `GetMLDsaPublicKey()` returns its key. A PKCS#12 file of such a certificate and its issuer's loads with the
  flags `CreatePkcs12` passes, with one certificate that holds a private key, and that key exports as PKCS#8.
- **Where the platform lacks ML-DSA.** On Ubuntu 24.04 with OpenSSL 3.0.13, `GetMLDsaPublicKey()` throws
  `PlatformNotSupportedException` for a certificate whose key is ML-DSA and returns `null` for an elliptic-curve one,
  and a PKCS#12 file that holds an ML-DSA private key fails to load with a `CryptographicException`. Read on 2026-12-12.
- **The members are experimental.** `X509Certificate2.GetMLDsaPrivateKey()` and `X509Certificate2.GetMLDsaPublicKey()`
  are `[Experimental]` (`SYSLIB5006`) in the .NET release the target framework names, as the ML-DSA container-format
  members that ADR-1590 decision 5 suppresses are. Read on 2026-12-12 from the compiler's diagnostics.
- **Certificate import and storage.** The `rsa` and `ecc` key types derive from `AsymmetricSecretKeyTypeDescriptor`,
  which imports a public key as a `PUBLIC KEY` or `CERTIFICATE` PEM or in the `certificate` import format, stores a
  certificate's DER under the `x509` encoding, and reads it back through `Create(KeyMetadata, X509Certificate2)`. A
  stored key carries no issuers (ADR-1581 decision 3).

## Decision

**`ISecretKeyFactory` creates an AKP key from a certificate whose key is ML-DSA as it creates an RSA or elliptic-curve
key from one: with its issuers' certificates from a chain or a PKCS#12 file, verify-only without its private key, and
through the `akp` key type's certificate import and `x509` storage.**

1. **A second constructor.** `AkpSecretKey` has a second, protected constructor that takes the shipped constructor's
   parameters and `IReadOnlyList<ReadOnlyMemory<byte>>? issuerCertificatesRawData`, and passes the list to
   `AsymmetricSecretKey`, as ADR-1581 decision 1 has every other certificate key carry it. The shipped constructor
   keeps its signature and passes no issuers. Both are explicit constructors, since a primary constructor would fix
   the base call.
2. **Where `Create` reads an ML-DSA key.** `Create(KeyMetadata, X509Certificate2)`, its collection form and
   `CreatePkcs12` try `X509Certificate2.GetMLDsaPrivateKey()` after the elliptic-curve and RSA checks, and pass its key
   to `CreateAkp` with the certificate and its issuers. A certificate without its private key tries
   `GetMLDsaPublicKey()` after the RSA and ECDSA checks, into `CreateAkpPublicKey`. The key id defaults to the
   certificate's thumbprint and the expiry to the certificate's expiry, as for every certificate key.
   `ISecretKeyFactory` gains no member: the issuers reach the AKP key through the factory's own code, as they reach
   an RSA or elliptic-curve key.
3. **Suppressed at the call sites.** The calls to `GetMLDsaPrivateKey()` and `GetMLDsaPublicKey()` suppress
   `SYSLIB5006` around them, with a comment that points to ADR-1590 and this record, as ADR-1590 decision 5 says of the
   container-format members.
4. **The platform's refusal is the BCL's.** Where the platform lacks ML-DSA, the `PlatformNotSupportedException` of
   `GetMLDsaPublicKey()` and the `CryptographicException` of the PKCS#12 load reach the caller, as
   [ADR-1597](1597-ml-kem-and-slh-dsa-keys-are-key-types-of-their-own-created-through-the-key-factory-as-an-akp-key-is.md)
   decision 5 says of every post-quantum key. A certificate whose key is of no family the factory reads throws
   `NotSupportedException`.
5. **Import and storage.** The `akp` key type's descriptor derives from `AsymmetricSecretKeyTypeDescriptor`, as the
   `rsa` and `ecc` key types' descriptors do. It imports a public key as a `PUBLIC KEY` or `CERTIFICATE` PEM or in the
   `certificate` import format, refuses a certificate whose key isn't ML-DSA with an `ArgumentException`, and stores a
   certificate's DER under the `x509` encoding, which it reads back through `Create(KeyMetadata, X509Certificate2)`,
   so the key keeps its certificate through storage. A stored certificate carries no issuers, as ADR-1581 decision 3
   says of every stored key.
6. **Not decided here.** A remote AKP key from a certificate, and a certificate whose key is SLH-DSA, ML-KEM or
   composite ML-DSA, which ADR-1597 decision 7 and
   [ADR-1605](1605-composite-ml-dsa-keys-are-a-key-type-of-their-own-created-through-the-key-factory-and-refused-where-the-platform-lacks-their-combination.md)
   decision 9 leave out.

This amends ADR-1590 decision 6, which leaves a certificate whose key is ML-DSA out.

## Options considered

- **An optional `issuerCertificatesRawData` parameter on the shipped constructor**, as the RSA and ECC key
  constructors have. Rejected: it changes a shipped signature, which fails a subclass compiled against 1.x and waits
  for a new major version under ADR-1608.
- **Certificate import written into the `akp` key type's descriptor alone.** Rejected: it repeats the certificate
  loading, the family check and the `x509` reading that `AsymmetricSecretKeyTypeDescriptor` holds for the `rsa` and
  `ecc` key types.
- **A second protected constructor, and the shared asymmetric descriptor (chosen).**

## Consequences

- A certificate whose key is ML-DSA, a chain or a PKCS#12 file builds an AKP key that presents its chain, as an RSA
  or elliptic-curve one does.
- A host stores an ML-DSA certificate key and reads it back with its certificate, and without its issuers.
- A subclass of `AkpSecretKey` outside the product keeps compiling and running; one that carries issuers calls the
  second constructor.
- The tests build ML-DSA certificates in the test and skip where the platform lacks ML-DSA, as
  [ADR-1606](1606-a-test-is-skipped-where-the-platform-lacks-what-it-needs-and-ci-requires-each-post-quantum-algorithm-its-runner-has.md)
  decision 2 says.
- Smell: an AKP key built from a certificate collection whose `IssuerCertificatesRawData` is empty while the
  collection held its issuers.

## References

- [ADR-1590](1590-an-akp-key-is-created-through-the-key-factory-as-an-rsa-or-elliptic-curve-key-is.md), the AKP
  factory members, and
  [ADR-1581](1581-a-certificate-key-carries-its-issuers-certificates-and-one-factory-method-builds-it-from-a-whole-chain.md),
  the issuers
- [ADR-1597](1597-ml-kem-and-slh-dsa-keys-are-key-types-of-their-own-created-through-the-key-factory-as-an-akp-key-is.md):
  ML-KEM and SLH-DSA keys are key types of their own, created through the key factory as an AKP key is, the post-quantum
  key types this leaves out
- [ADR-1605](1605-composite-ml-dsa-keys-are-a-key-type-of-their-own-created-through-the-key-factory-and-refused-where-the-platform-lacks-their-combination.md):
  Composite ML-DSA keys are a key type of their own, created through the key factory and refused where the platform
  lacks their combination, the post-quantum key types this leaves out
- [ADR-1608](1608-the-public-api-is-stable-from-1-0-0-its-members-that-name-an-experimental-dotnet-type-included.md),
  the stable public API
- [RFC 9881](https://www.rfc-editor.org/info/rfc9881), ML-DSA in X.509 certificates
- Code: `AkpSecretKey` in `NCode.Secrets.Abstractions`; `DefaultSecretKeyFactory`, `AkpSecretKeyTypeDescriptor` and
  `AsymmetricSecretKeyTypeDescriptor` in `NCode.Secrets`
- [#88](https://github.com/NCodeGroup/Secrets/issues/88) (this decision) and
  [#89](https://github.com/NCodeGroup/Secrets/issues/89) (the code)
