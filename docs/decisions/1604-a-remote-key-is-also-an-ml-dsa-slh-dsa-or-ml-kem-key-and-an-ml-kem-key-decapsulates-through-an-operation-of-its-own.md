# 1604. A remote key is also an ML-DSA, SLH-DSA or ML-KEM key, and an ML-KEM key decapsulates through an operation of its own

- **Status:** Accepted (amended by 1655, 1744)
- **Date:** 2026-12-11
- **Deciders:** NCode Group
- **Amends:** 1568, 1575, 1576, 1578, 1590, 1597, 1599

## Context

[ADR-1575](1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md)
holds a key whose private half a key management service keeps as a remote RSA or ECC key, and `IRemoteSecretKey`
signs, decrypts and agrees keys through the three operations of `IRemoteKeyProvider`
([ADR-1568](1568-a-remote-key-provider-is-described-by-data-and-reads-signs-and-decrypts-by-key-identifier.md)
decision 5). The key model also holds ML-DSA keys as the AKP key type
([ADR-1590](1590-an-akp-key-is-created-through-the-key-factory-as-an-rsa-or-elliptic-curve-key-is.md)), and ML-KEM
and SLH-DSA keys as key types of their own
([ADR-1597](1597-ml-kem-and-slh-dsa-keys-are-key-types-of-their-own-created-through-the-key-factory-as-an-akp-key-is.md)),
and both records leave their remote form out. These forces shape it:

- **What the services offer.** Read on 2026-12-11 from each service's own documentation:
  - AWS KMS holds ML-DSA keys of the key specs `ML_DSA_44`, `ML_DSA_65` and `ML_DSA_87`, with the key usage
    `SIGN_VERIFY` and the signing algorithm `ML_DSA_SHAKE_256`, generally available since 2025-06-13, and ML-KEM keys
    of the key specs `ML_KEM_512`, `ML_KEM_768` and `ML_KEM_1024`, with the key usage `ENCAPSULATE_DECAPSULATE` and
    the encapsulation algorithm `ML_KEM`, available since 2026-10-26 in every region of AWS KMS but Middle East
    (UAE), Middle East (Bahrain) and the China Regions. `GetPublicKey` returns each key's `SubjectPublicKeyInfo`
    (SPKI) as DER.
  - Google Cloud KMS holds signing keys of the algorithms `PQ_SIGN_ML_DSA_44`, `PQ_SIGN_ML_DSA_65` and
    `PQ_SIGN_ML_DSA_87`, each also as an `_EXTERNAL_MU` algorithm, `PQ_SIGN_SLH_DSA_SHA2_128S` and
    `PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256`, generally available since 2026-07-16, and keys of the purpose
    `KEY_ENCAPSULATION` with `ML_KEM_768`, `ML_KEM_1024` and `KEM_XWING`, in Preview since 2025-09-23. It offers each
    at the protection level `SOFTWARE` alone. `GetPublicKey` returns a post-quantum public key only in a format the
    request names, such as `NIST_PQC`, the raw key that FIPS 203, 204 or 205 defines.
  - Azure Key Vault and Managed HSM hold RSA, EC and AES keys alone.
- **A service caps the message it signs.** AWS KMS signs at most 4096 bytes of a `RAW` message. Its message type
  `EXTERNAL_MU`, and Google Cloud KMS's `_EXTERNAL_MU` algorithms, sign the 64-byte message representative μ of
  FIPS 204 section 6.2 instead, and the signature is the one pure ML-DSA makes over the message, with the empty
  context RFC 9964 gives a JWS. A Google Cloud KMS key signs μ only when it is created with an `_EXTERNAL_MU`
  algorithm.
- **A KEM is neither a decryption nor an agreement.** Decapsulation turns a ciphertext into the 32-byte shared secret
  the sender's encapsulation made. AWS KMS decapsulates through `Decapsulate` with a key whose usage is
  `ENCAPSULATE_DECAPSULATE`, Google Cloud KMS through `Decapsulate` with a key whose purpose is `KEY_ENCAPSULATION`,
  and each refuses a key of another usage or purpose. Under implicit rejection, a ciphertext made for another key,
  or altered, decapsulates to a pseudo-random secret rather than an error.
- **A platform may lack the algorithm.** `MLDsa`, `MLKem` and `SlhDsa` throw `PlatformNotSupportedException` where
  the platform's cryptography lacks them, such as SLH-DSA on Windows 11 (ADR-1597), while
  `PublicKey.CreateFromSubjectPublicKeyInfo` reads an SPKI's algorithm identifier and key on any platform.

## Decision

**An ML-DSA, SLH-DSA or ML-KEM key that a key management service holds is a remote key of its own key type, as an
RSA or ECC key is. An ML-DSA key has the service sign its message representative μ, an SLH-DSA key the whole signing
input, and an ML-KEM key decapsulates through an operation and a row kind of its own. Holding a remote key needs
no platform support for its algorithm; the local work with its public half does.**

1. **Three remote key types.** `RemoteAkpSecretKey : AkpSecretKey`, `RemoteSlhDsaSecretKey : SlhDsaSecretKey`
   and `RemoteMlKemSecretKey : MlKemSecretKey`, each also an `IRemoteSecretKey` and internal to `NCode.Secrets`, hold
   the service's SPKI and the raw public key in it, write that SPKI from `ExportSubjectPublicKeyInfo`, and say
   `HasPrivateKey` is `false`. `AkpSecretKeyTypeDescriptor`, `SlhDsaSecretKeyTypeDescriptor` and
   `MlKemSecretKeyTypeDescriptor` implement `IRemoteSecretKeyTypeDescriptor` through
   `ISecretKeyFactory.CreateAkpRemote`, `CreateSlhDsaRemote` and `CreateMlKemRemote`, which take what
   `CreateRsaRemote` takes. This amends ADR-1575 decision 1, and ADR-1590 decision 6 and ADR-1597 decision 7, which
   leave a remote key out.
2. **The factory reads the public half without the algorithm.** Each of the three reads the SPKI with
   `PublicKey.CreateFromSubjectPublicKeyInfo`, and throws `ArgumentException` for a row of a kind its key type
   doesn't act as, a row of another secret type, an algorithm identifier other than the one RFC 9881, RFC 9909 or
   RFC 9935 gives the row's parameter set, or a key of another length than that set's. `IRemoteKeyResolver.CreateKey`
   turns each into `RemoteKeyRefusedException`, as it does for an RSA or ECC key
   ([ADR-1578](1578-one-resolver-reads-every-remote-key-one-prover-proves-it-and-one-exception-refuses-it.md)
   decision 2), and the resolver refuses a selector that no row matches, such as an X-Wing key's.
3. **A row names the parameter set.** A post-quantum row's `Algorithm` and `Curve` are both the parameter set's name
   as .NET's `MLDsaAlgorithm`, `SlhDsaAlgorithm` or `MLKemAlgorithm` gives it, such as `ML-DSA-65`, which the key's
   `AlgorithmName` returns, which key generation reads from `Curve` (ADR-1597 decision 3), and which for ML-DSA is
   also its JOSE algorithm (RFC 9964). `KeySizeBits` is the public key's size in bits, as the key type's is.
4. **An ML-DSA key signs μ.** `RemoteSigningAlgorithm` has `IsExternalMu`, which every ML-DSA row sets, naming no
   `DigestAlgorithm`. The remote AKP key computes μ = SHAKE256(SHAKE256(pk, 64) ‖ 0x00 ‖ 0x00 ‖ M, 64), for its raw
   public key pk, the empty context and the signing input M, with `Shake256`, and sends those 64 bytes as
   `RemoteSignatureRequest.Data`. AWS KMS signs them with `ML_DSA_SHAKE_256` and the message type `EXTERNAL_MU`;
   Google Cloud KMS creates the key with `PQ_SIGN_ML_DSA_<n>_EXTERNAL_MU` and signs them as its `externalMu` digest.
   The message stays on the host, and its length meets no limit of the service.
5. **An SLH-DSA key signs the whole signing input.** The one SLH-DSA row, Google Cloud KMS's `SLH-DSA-SHA2-128s` on
   `PQ_SIGN_SLH_DSA_SHA2_128S`, names no `DigestAlgorithm` and doesn't set `IsExternalMu`, so the service receives
   the whole signing input, as ADR-1568 decision 11 sends it for a row without a digest. HashSLH-DSA has no row: the
   model's SLH-DSA key is pure SLH-DSA, and ADR-1597 decision 7 leaves the pre-hash sets out.
6. **An ML-KEM key decapsulates through an operation of its own.** `IRemoteKeyProvider` has
   `DecapsulateAsync(RemoteDecapsulationRequest, Memory<byte>, CancellationToken)`, which writes the shared secret
   into the caller's buffer and returns its length, and `IRemoteSecretKey` has `DecapsulateAsync(string algorithm,
   ReadOnlyMemory<byte> ciphertext, Memory<byte> sharedSecret, CancellationToken)`. `RemoteDecapsulationRequest`
   carries `KeyId`, `Algorithm` (the row) and `Ciphertext`, as `RemoteDecryptionRequest` does, and the
   `algorithm` argument of `IRemoteSecretKey.DecapsulateAsync` is that row's `Algorithm`, the parameter set's name
   such as `ML-KEM-768` (decision 3). Its row is a kind of its own,
   `RemoteKeyEncapsulationAlgorithm` (`enc`), whose `KeyEncapsulationAlgorithm` is the service's name for the
   mechanism, `ML_KEM` for AWS KMS. A remote ML-KEM key throws `InvalidOperationException` for signing, decryption
   and agreement, and every other remote key for decapsulation, as ADR-1575 decision 4 has a key act only as its
   row's kind. A provider that holds no ML-KEM row, as Azure Key Vault's and Google Cloud KMS's don't, throws
   `NotSupportedException` for it, and no row selects it. A secret of another length than the parameter set's 32
   bytes fails as an integrity check does, with `IOException`, and each call is traced and measured as the operation
   `decapsulate`
   ([ADR-1599](1599-remote-key-calls-are-traced-and-measured-through-one-static-activity-source-and-meter-and-no-secret-reaches-telemetry.md)).
   This amends ADR-1568 decisions 1 and 5, ADR-1575 decision 4 and ADR-1599 decision 2, which lists the operations a
   call is recorded as.
7. **Each result is checked before it is used.** As ADR-1575 decision 6 says for the other remote keys, a remote
   ML-DSA or SLH-DSA signature is verified with the key's public half before it is used, and a decapsulated secret
   is authenticated by what it keys, since implicit rejection makes a wrong one look like any other. A proof of a
   remote ML-KEM key encapsulates to its public half with `MLKem`, which makes a shared secret and its ciphertext, and
   checks that the service decapsulates the ciphertext to the same secret. These checks are NCode.Jose's, not this
   library's: its `SignatureAlgorithm.SignAsync` verifies a remote ML-DSA signature and its `IRemoteKeyProver` proves a
   key (ADR-1578 decision 3), so this record decides what they check for a post-quantum key, and NCodeGroup/Jose builds
   it. The prover selects the proof of an SLH-DSA or ML-KEM row by the row's kind, since the row's `Algorithm` names a
   parameter set that no registered signature or key-management algorithm names (ADR-1597 decision 7) and ADR-1578
   decision 3 selects a proof by such an algorithm: a `RemoteKeyEncapsulationAlgorithm` row has the ML-KEM proof above,
   and a `RemoteSigningAlgorithm` row of an SLH-DSA key signs 32 random bytes through `IRemoteSecretKey.SignAsync` and
   verifies the signature with `SlhDsa` on the public half. No `SignatureAlgorithm` verifies an SLH-DSA signature, so a
   caller that signs with a remote SLH-DSA key verifies the signature with the public half before it uses it. This
   amends ADR-1575 decision 6 and ADR-1578 decision 3.
8. **A missing algorithm refuses only the local work.** Neither the factory nor a remote key checks `IsSupported`.
   Reading, checking, storing, binding, loading, listing, retagging and destroying a remote post-quantum key, and a
   call to the service that needs no value computed on the host, such as a decapsulation or an SLH-DSA signature, run
   on any platform. The work that runs an algorithm on the host, which is computing μ with `Shake256` for an ML-DSA
   signature, exporting the .NET key (`ExportMLDsa`, `ExportSlhDsa`, `ExportMLKem`), verifying a signature and
   encapsulating to the public half, throws the BCL's `PlatformNotSupportedException` where the platform lacks that
   algorithm, as ADR-1597 decision 5 says. So a host without SLH-DSA loads a configured remote SLH-DSA key and the
   service signs with it, but the proof of decision 7 and a caller's verification of the signature throw
   `PlatformNotSupportedException`, which ADR-1578 decision 3 lets propagate rather than refuse as
   `RemoteKeyRefusedException`. A host that proves a key before it binds or loads it fails there, and a caller that
   verifies as decision 7 says never uses the signature unverified.
9. **Rows, usage and protection.** This amends ADR-1576 decisions 1, 2 and 4.
   - AWS KMS (`aws-kms`): `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` on the key specs `ML_DSA_44`, `ML_DSA_65` and
     `ML_DSA_87`, created with the key usage `SIGN_VERIFY`; and `ML-KEM-512`, `ML-KEM-768` and `ML-KEM-1024` on
     `ML_KEM_512`, `ML_KEM_768` and `ML_KEM_1024`, created with `ENCAPSULATE_DECAPSULATE`. `GetPublicKeyAsync` checks
     the key usage, the key spec, and that `SigningAlgorithms` holds `ML_DSA_SHAKE_256` or `EncapsulationAlgorithms`
     holds `ML_KEM`.
   - Google Cloud KMS (`google-cloud-kms`): `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` on
     `PQ_SIGN_ML_DSA_44_EXTERNAL_MU`, `PQ_SIGN_ML_DSA_65_EXTERNAL_MU` and `PQ_SIGN_ML_DSA_87_EXTERNAL_MU`, and
     `SLH-DSA-SHA2-128s` on `PQ_SIGN_SLH_DSA_SHA2_128S`, each created with the purpose `ASYMMETRIC_SIGN`.
     `GetPublicKeyAsync` asks for the format `NIST_PQC`, checks the key's checksum, name and algorithm as it does for
     a PEM key, and writes the SPKI that RFC 9881 or RFC 9909 gives the raw key. `CreateKeyAsync` of a post-quantum
     row throws `InvalidOperationException` while `HardwareProtected` is `true`, before any call, with a message that
     tells the host to set it to `false`: the provider serves the row, and only the option stands in its way, as a
     missing location or prefix does (ADR-1568 decision 6, ADR-1574 decision 2), while `NotSupportedException` marks an
     operation that no row selects (ADR-1568 decision 1). A host that accepts software keys sets it to `false`, and its
     keys take the `-s` suffix. Google Cloud KMS holds no ML-KEM or X-Wing row while its KEMs are in Preview, so its
     `DecapsulateAsync` throws `NotSupportedException`.
   - Azure Key Vault (`azure-key-vault`) holds no post-quantum row.
10. **Permissions.** This amends ADR-1576 decision 5. An AWS KMS identity that decapsulates with an ML-KEM key needs
    `kms:Decapsulate`; the permissions ADR-1576 lists cover creating, reading and signing with every post-quantum
    key, and no provider call needs `kms:Encapsulate`, since a key's public half encapsulates on the host. A Google
    Cloud KMS identity that creates, reads and signs with a post-quantum key needs the permissions ADR-1576 lists,
    `cloudkms.cryptoKeyVersions.useToSign` and `cloudkms.cryptoKeyVersions.viewPublicKey` among them, and no
    provider call needs `cloudkms.cryptoKeyVersions.useToDecapsulate` while Google Cloud KMS holds no ML-KEM row.

## Options considered

- **A record that supersedes ADR-1575.** Rejected: its decisions 2, 3 and 5 hold for every remote key type and its
  decision 6 holds with a proof of its own, so only the key types, the row kinds and these proofs are decided here.
- **A contract for decapsulation beside `IRemoteSecretKey`.** Rejected: ADR-1568 decision 5 gives each row kind one
  operation on the contract, and every remote key refuses the operations outside its kind, so a second contract
  would have callers test a key for two.
- **Decapsulation as a decryption or an agreement.** Rejected: a KEM's ciphertext is neither a content key the sender
  chose nor a peer's public key, and both services refuse a decryption or agreement call with an ML-KEM key.
- **Pure ML-DSA, the whole message sent.** Rejected: AWS KMS caps it at 4096 bytes, which a JWS signing input can
  pass, and a Google Cloud KMS key created for pure ML-DSA can never sign μ.
- **HashML-DSA or HashSLH-DSA.** Rejected: neither service offers HashML-DSA, the pre-hash signature differs from the
  pure one RFC 9964 has a JWS use, and the model's keys verify pure signatures.
- **The public half read through `MLDsa`, `MLKem` or `SlhDsa`.** Rejected: a host without the algorithm couldn't
  load a configured remote key, which fails the host's start
  ([ADR-1598](1598-keys-listed-in-configuration-load-as-the-host-starts-and-reload-on-change-and-an-entry-the-model-refuses-fails-the-load.md)),
  though it holds and destroys such a key without the algorithm.
- **A Google Cloud KMS software key whatever `HardwareProtected` says.** Rejected: the option's `true` would give a
  key the operator asked not to get.
- **Google Cloud KMS ML-KEM rows in Preview.** Rejected: a Preview offering can change without notice, and a row
  the provider ships names a service a host relies on.
- **Remote key types of their own families, μ for ML-DSA, an operation of its own for ML-KEM, and a public half read
  without the algorithm (chosen).**

## Consequences

- A post-quantum remote key verifies, exports and encapsulates through the same members as a local key of its
  type, and only signing and decapsulation call the service.
- An ML-DSA signature costs one service call, sends 64 bytes and verifies as pure ML-DSA; an SLH-DSA signature
  sends the whole signing input to Google Cloud KMS.
- `ISecretKeyFactory` has three members for them (`CreateAkpRemote`, `CreateSlhDsaRemote` and `CreateMlKemRemote`),
  and `IRemoteSecretKey` and `IRemoteKeyProvider` have one each (`DecapsulateAsync`), which a key or provider outside
  the product implements too.
- A host that creates post-quantum keys in Google Cloud KMS sets `HardwareProtected` to `false`, which is one option
  for every row of the provider, so its RSA and EC keys are software keys too, since the service offers no other
  protection level for post-quantum keys.
- AWS KMS refuses to create an ML-KEM key in a region without them, with an error of the service, which the caller
  sees as any failure of the service.
- A decapsulated secret that its consumer doesn't authenticate can be a wrong one that looks valid.
- Smell: an ML-DSA row without `IsExternalMu`, a remote post-quantum key read through `MLDsa`, `MLKem` or `SlhDsa`,
  a decapsulation through `DecryptAsync` or `DeriveSharedSecretAsync`, a check of `IsSupported` in the factory, or a
  Google Cloud KMS post-quantum key created at the protection level `HSM`.

## References

- [ADR-1568](1568-a-remote-key-provider-is-described-by-data-and-reads-signs-and-decrypts-by-key-identifier.md),
  [ADR-1575](1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md)
  and
  [ADR-1576](1576-each-remote-key-provider-creates-its-rows-keys-with-the-matching-usage-and-needs-only-the-permissions-of-its-calls.md),
  which this record amends
- [ADR-1578](1578-one-resolver-reads-every-remote-key-one-prover-proves-it-and-one-exception-refuses-it.md),
  [ADR-1590](1590-an-akp-key-is-created-through-the-key-factory-as-an-rsa-or-elliptic-curve-key-is.md) and
  [ADR-1597](1597-ml-kem-and-slh-dsa-keys-are-key-types-of-their-own-created-through-the-key-factory-as-an-akp-key-is.md)
- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) section 6.2, [RFC 9964](https://www.rfc-editor.org/info/rfc9964),
  [RFC 9881](https://www.rfc-editor.org/info/rfc9881), [RFC 9909](https://www.rfc-editor.org/info/rfc9909) and
  [RFC 9935](https://www.rfc-editor.org/info/rfc9935)
- AWS KMS, read 2026-12-11:
  [key specs](https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-choose-key-spec.html),
  [post-quantum keys](https://docs.aws.amazon.com/kms/latest/developerguide/pqkeys.html),
  [`Sign`](https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html),
  [`Decapsulate`](https://docs.aws.amazon.com/kms/latest/APIReference/API_Decapsulate.html),
  [`GetPublicKey`](https://docs.aws.amazon.com/kms/latest/APIReference/API_GetPublicKey.html),
  [ML-DSA](https://aws.amazon.com/about-aws/whats-new/2025/06/aws-kms-post-quantum-ml-dsa-digital-signatures/) and
  [ML-KEM](https://aws.amazon.com/about-aws/whats-new/2026/10/kms-ml-kem-post-quantum/) announcements
- Google Cloud KMS, read 2026-12-11: [algorithms](https://docs.cloud.google.com/kms/docs/algorithms),
  [release notes](https://docs.cloud.google.com/kms/docs/release-notes),
  [`getPublicKey`](https://docs.cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys.cryptoKeyVersions/getPublicKey),
  [`asymmetricSign`](https://docs.cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys.cryptoKeyVersions/asymmetricSign)
  and
  [`decapsulate`](https://docs.cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys.cryptoKeyVersions/decapsulate)
- Azure, read 2026-12-11: [Key Vault keys](https://learn.microsoft.com/azure/key-vault/keys/about-keys) and
  [Managed HSM keys](https://learn.microsoft.com/azure/key-vault/managed-hsm/about-keys)
- [#42](https://github.com/NCodeGroup/Secrets/issues/42) (this decision)
