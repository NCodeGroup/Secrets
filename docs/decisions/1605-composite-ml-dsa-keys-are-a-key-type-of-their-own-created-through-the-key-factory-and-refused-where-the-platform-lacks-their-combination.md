# 1605. Composite ML-DSA keys are a key type of their own, created through the key factory and refused where the platform lacks their combination

- **Status:** Accepted
- **Date:** 2026-12-11
- **Deciders:** NCode Group
- **Amends:** 1597, 1600

## Context

A composite ML-DSA key pairs an ML-DSA key (FIPS 204) with an RSA, ECDSA or EdDSA key, and each of its signatures
holds a signature of both, so a forger has to break both algorithms. It serves a host that wants a post-quantum
signature without relying on ML-DSA alone. The key model holds ML-DSA keys as the AKP key type
([ADR-1590](1590-an-akp-key-is-created-through-the-key-factory-as-an-rsa-or-elliptic-curve-key-is.md)), and ML-KEM and
SLH-DSA keys as key types of their own
([ADR-1597](1597-ml-kem-and-slh-dsa-keys-are-key-types-of-their-own-created-through-the-key-factory-as-an-akp-key-is.md)),
whose decision 7 leaves composite keys open. These forces shape them:

- **The specification is final.** RFC 10073, a Proposed Standard of the IETF LAMPS working group published in
  November 2026, defines eighteen combinations, each with an OID from `1.3.6.1.5.5.7.6.37` to `1.3.6.1.5.5.7.6.54`.
  A public key is the ML-DSA public key followed by the traditional one, carried in the `SubjectPublicKeyInfo` (SPKI)
  BIT STRING, and a private key is the 32-byte ML-DSA seed followed by the traditional private key, carried in the
  PKCS#8 `privateKey` OCTET STRING (sections 4 and 5.1). Where no regulation or deployed key decides, it recommends
  `MLDSA65-ECDSA-P256-SHA512` (section 10.4). Read on 2026-12-11.
- **.NET has it as an experimental type.** `CompositeMLDsa` and `CompositeMLDsaAlgorithm` are `[Experimental]`
  (`SYSLIB5006`) as a whole, in the current LTS and in the release after it, as `SlhDsa` is. `CompositeMLDsaAlgorithm`
  names all eighteen combinations, and `CompositeMLDsa` generates a key and imports and exports SPKI, PKCS#8,
  encrypted PKCS#8, PEM and the raw composite keys. Read on 2026-12-11 from dotnet/runtime's reference sources.
- **.NET matches the RFC.** On Windows and on Linux, `CompositeMLDsa` in the current LTS verifies the signatures of
  RFC 10073's test vectors, with and without a context, imports their raw and PKCS#8 private keys and their
  certificates' public keys, and signs what their public keys verify, for each combination the platform supports.
  Experiment run on 2026-12-11 against the test vectors that RFC 10073 Appendix E cites.
- **Platforms support some combinations.** `CompositeMLDsa.IsAlgorithmSupported` is true for 13 of the 18 on
  Windows 11 version 26H1 and on Ubuntu 26.04 with OpenSSL 3.5.5, and false there for the two Ed25519, the Ed448 and
  the two brainpool combinations. It is false for all of them on Ubuntu 24.04 with OpenSSL 3.0.13, and macOS has no
  ML-DSA. Read on 2026-12-11; Microsoft's cross-platform cryptography page, read the same day, lists fewer
  combinations on Windows and lists the brainpool combinations on Linux.
- **The platform's refusal depends on the member.** For a combination the platform doesn't support, `GenerateKey`
  and `ImportCompositeMLDsaPublicKey` throw `PlatformNotSupportedException`, while `ImportPkcs8PrivateKey` throws
  `CryptographicException` for an Ed25519 combination and imports a brainpool combination that then signs, on Windows
  and on Linux alike. `ImportEncryptedPkcs8PrivateKey` throws the same `CryptographicException` for an Ed25519
  combination as it does for a wrong password, and imports a brainpool combination too, on Windows. On Ubuntu 24.04,
  where no combination is supported, it throws `PlatformNotSupportedException` for a valid key, whatever the password.
  Experiment run on 2026-12-11.

## Decision

**Composite ML-DSA is a key type of its own, a registered descriptor whose keys are created through
`ISecretKeyFactory` as ML-KEM and SLH-DSA keys are, and the key model refuses a combination the platform doesn't
support as soon as it reads the combination.**

1. **A key type.** `SecretKeyTypes.CompositeMlDsa` (`composite-ml-dsa`) is a `CompositeMlDsaSecretKey`: an
   `AsymmetricSecretKey` with its `CompositeMLDsaAlgorithm` (`Algorithm`, `AlgorithmName`), its raw composite public
   key (`ExportPublicKey`), its BCL key (`ExportCompositeMLDsa`) and `HasPrivateKey`.
2. **Every combination the BCL names.** The key type takes each of the eighteen combinations by the name that
   `CompositeMLDsaAlgorithm.Name` gives, such as `MLDSA65-ECDSA-P256-SHA512`, and the platform decides which run.
3. **Stored encodings.** A private key is stored as PKCS#8 DER and kept encrypted in memory through
   `ISecretKeyMaterialProtector`, and a public key as SPKI DER, both as RFC 10073 encodes them.
   `CompositeMlDsaSecretKeyTypeDescriptor` imports a public key from PEM, and `AddSecretsLibrary()` registers it.
4. **Size and generation.** A key's size is its ML-DSA component's public key in bits, the size of an AKP key of
   that parameter set. Generation names the combination in `SecretKeyGenerationParameters.Curve` and refuses a size
   that isn't its ML-DSA component's. It refuses a size alone, which four to eight combinations share.
5. **The factory.** `CreateCompositeMlDsa`, `CreateCompositeMlDsaPublicKey`, `CreateCompositeMlDsaPem`,
   `CreateCompositeMlDsaPkcs8`, `CreateCompositeMlDsaEncryptedPem`, `CreateCompositeMlDsaEncryptedPkcs8` and
   `CreateCompositeMlDsaSpki` each take what its `CreateSlhDsa` counterpart takes, such as
   `CreateSlhDsaEncryptedPem` for `CreateCompositeMlDsaEncryptedPem` (ADR-1597 decision 4, ADR-1600 decision 1),
   with a `CompositeMLDsa` in place of an `SlhDsa`. A key without its private half is refused with the BCL's
   `CryptographicException`.
6. **Detection.** `CreatePkcs8`, and `CreatePem` for a `PRIVATE KEY` block, read the eighteen OIDs as a composite
   key. `CreateEncryptedPkcs8`, and `CreateEncryptedPem` with the PEM's DER, try a composite key last, after SLH-DSA,
   and only where `CompositeMLDsa.IsSupported` is true.
7. **One refusal.** Before the key model generates, creates or imports a composite key, it checks
   `CompositeMLDsa.IsAlgorithmSupported` for the key's combination and throws `PlatformNotSupportedException` when it
   is false, so a host sees the same refusal through every member that names or reads the combination: generation, a
   `CompositeMLDsa` key, and a public key, PEM or PKCS#8 key whose algorithm identifier names it. An encrypted PKCS#8
   key names its combination only once decrypted, and the BCL throws the `CryptographicException` of a wrong password
   for a combination it can't import, such as an Ed25519 one, so the encrypted members and the detection of decision 6
   pass that `CryptographicException` on, and refuse a key that decrypts as a combination the platform lacks, such as a
   brainpool one, with `PlatformNotSupportedException`.
8. **Suppressed where named.** Code that names `CompositeMLDsa` or `CompositeMLDsaAlgorithm` suppresses `SYSLIB5006`
   with a comment that points here; the product's own members take no `[Experimental]` attribute.
9. **Not decided here.** A composite key in `Create(metadata, X509Certificate2)` or in a PKCS#12 file, a composite
   key as a remote key, and its JOSE or COSE identifiers, which NCode.Jose owns.

This amends ADR-1597 decision 7, which leaves composite keys open, and
[ADR-1600](1600-ml-kem-and-slh-dsa-keys-import-encrypted-and-by-their-family-as-the-other-asymmetric-keys-do.md)
decisions 2 and 3, whose detection reads one more key type.

## Options considered

- **Decline composite keys, and list them under Not Planned.** Rejected: RFC 10073 is a Proposed Standard, .NET's
  type matches its test vectors on both platforms that have ML-DSA, and the key model already builds SLH-DSA keys on
  a type that is `[Experimental]` as a whole.
- **Wait until .NET drops `[Experimental]`.** Rejected: the release after the current LTS keeps the attribute, and
  ADR-1597 decision 6 already says how the key model builds on such a type.
- **Composite keys in the AKP key type, told apart by algorithm.** Rejected, as ADR-1597 rejects it for ML-KEM and
  SLH-DSA: the catalog of
  [ADR-1560](1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md)
  holds one descriptor per key type, and `AkpSecretKey` is bound to `MLDsaAlgorithm`.
- **Only the combinations RFC 10073 recommends.** Rejected: which combination a host needs depends on its deployed
  keys and its regulators (RFC 10073 section 10.4), and the BCL names all eighteen.
- **The platform's refusal, as ADR-1597 decision 5 has it for ML-KEM and SLH-DSA.** Rejected: for a composite key it
  depends on the member and the combination, and a brainpool key imported from PKCS#8 signs where generating one is
  refused.
- **A key type of its own, every combination, one refusal (chosen).**

## Consequences

- A host signs with a composite key through `CompositeMLDsa.GenerateKey` and `CreateCompositeMlDsa`, as it does with
  ML-DSA, SLH-DSA, RSA and ECDSA, and stores, imports and generates one as it does the other asymmetric keys.
- `ISecretKeyFactory` gains seven members, which an implementation outside the product implements too.
- A wrong password, or a key of a family without a key type, runs the key derivation up to six times where the
  platform supports every algorithm.
- Each test takes the supported branch where `CompositeMLDsa.IsAlgorithmSupported` is true for its combination and
  asserts the refusal where it is false, as it is for the Ed25519, Ed448 and brainpool combinations on Windows and
  Linux: `PlatformNotSupportedException`, except for an encrypted Ed25519 or Ed448 key where the platform supports
  some combinations, whose `CryptographicException` decision 7 passes on.
- The story that builds the key type is a sub-issue of [epic #41](https://github.com/NCodeGroup/Secrets/issues/41).
- Smell: a composite key built from its internal classes or descriptor where the factory would do, or a call into
  `CompositeMLDsa` that skips the support check.

## References

- [RFC 10073](https://www.rfc-editor.org/info/rfc10073), its
  [test vectors](https://github.com/lamps-wg/draft-composite-sigs/tree/f0627ab/src) and
  [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)
- [`CompositeMLDsa`](https://learn.microsoft.com/dotnet/api/system.security.cryptography.compositemldsa) and
  [.NET cross-platform cryptography](https://learn.microsoft.com/dotnet/standard/security/cross-platform-cryptography#post-quantum-cryptography)
- [ADR-1590](1590-an-akp-key-is-created-through-the-key-factory-as-an-rsa-or-elliptic-curve-key-is.md),
  [ADR-1597](1597-ml-kem-and-slh-dsa-keys-are-key-types-of-their-own-created-through-the-key-factory-as-an-akp-key-is.md)
  and
  [ADR-1600](1600-ml-kem-and-slh-dsa-keys-import-encrypted-and-by-their-family-as-the-other-asymmetric-keys-do.md)
- [#47](https://github.com/NCodeGroup/Secrets/issues/47) (this decision)
