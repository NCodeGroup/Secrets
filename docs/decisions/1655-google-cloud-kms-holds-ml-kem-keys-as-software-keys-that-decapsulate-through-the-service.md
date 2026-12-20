# 1655. Google Cloud KMS holds ML-KEM keys as software keys that decapsulate through the service

- **Status:** Accepted
- **Date:** 2026-12-13
- **Deciders:** NCode Group
- **Amends:** 1576, 1604

## Context

[ADR-1604](1604-a-remote-key-is-also-an-ml-dsa-slh-dsa-or-ml-kem-key-and-an-ml-kem-key-decapsulates-through-an-operation-of-its-own.md)
holds AWS KMS's ML-KEM keys and leaves the Google Cloud KMS provider without a key encapsulation row, its
`DecapsulateAsync` throwing `NotSupportedException` (decisions 6, 9 and 10), since it reads Cloud KMS's key
encapsulation keys as Preview on 2026-12-11.
[ADR-1576](1576-each-remote-key-provider-creates-its-rows-keys-with-the-matching-usage-and-needs-only-the-permissions-of-its-calls.md)
lists each provider's rows, the purpose it creates a key with and the permissions of its calls.

- **Cloud KMS's ML-KEM keys are generally available.** Google's announcement of 2026-07-28, "Future-proofing data
  integrity: Quantum-safe digital signatures in Cloud KMS", makes post-quantum key encapsulation (ML-KEM) generally
  available, and the key encapsulation and algorithms pages, read 2026-12-13, mark no key encapsulation algorithm
  Preview. The release notes, read the same day, have no entry of their own for it; their latest on key encapsulation
  is the Preview of 2025-09-23.
- **What Cloud KMS offers**, read 2026-12-13: keys of the purpose `KEY_ENCAPSULATION` with `ML_KEM_768`, `ML_KEM_1024`
  and `KEM_XWING`, at the protection level `SOFTWARE` alone. `GetPublicKey` returns an ML-KEM key in the format
  `NIST_PQC`, the raw encapsulation key of FIPS 203. `Decapsulate` takes the ciphertext and its CRC32C checksum,
  returns the 32-byte shared secret, its checksum, whether the ciphertext's checksum was verified and the key version's
  name, and needs `cloudkms.cryptoKeyVersions.useToDecapsulate`. `Google.Cloud.Kms.V1`, pinned in
  `Directory.Packages.props`, has the call.
- **The key model has no X-Wing key**, so ADR-1604 decision 2 refuses its selector.

## Decision

**The Google Cloud KMS provider holds ML-KEM-768 and ML-KEM-1024 keys as software keys of the purpose
`KEY_ENCAPSULATION`, reads their public halves in the format `NIST_PQC`, and decapsulates through `Decapsulate` with
every checksum checked.**

1. **Rows.** `ML-KEM-768` on `ML_KEM_768` and `ML-KEM-1024` on `ML_KEM_1024`, each a `RemoteKeyEncapsulationAlgorithm`
   named as ADR-1604 decision 3 says, whose `KeyEncapsulationAlgorithm` is its Cloud KMS algorithm, as a Cloud KMS
   signing row's `SigningAlgorithm` is. `KEM_XWING` has no row. This amends ADR-1576 decision 1 and ADR-1604 decision 9.
2. **Creation.** The crypto key of an ML-KEM row has the purpose `KEY_ENCAPSULATION`. As for the other post-quantum
   rows, `CreateKeyAsync` throws `InvalidOperationException` before any call while `HardwareProtected` is `true`. This
   amends ADR-1576 decision 2 and ADR-1604 decision 9.
3. **The public half** is read in the format `NIST_PQC`, checked as the other post-quantum keys are, and written as the
   `SubjectPublicKeyInfo` that RFC 9935 gives it, with the algorithm identifier `2.16.840.1.101.3.4.4.2` or
   `2.16.840.1.101.3.4.4.3` and no parameters.
4. **Decapsulation.** `DecapsulateAsync` sends the ciphertext and its checksum with the retrying call settings, since a
   decapsulation changes nothing. A response whose ciphertext checksum wasn't verified, whose secret checksum is
   missing or wrong, or that names another key version fails with `IOException`, since the call can be retried; a
   ciphertext refused with `INVALID_ARGUMENT`, or a secret too long for the buffer, fails with `CryptographicException`.
   The response's copy of the secret is overwritten with zeros, as the AWS KMS provider does, and the 32-byte check
   stays ADR-1604 decision 6's. This amends ADR-1604 decisions 6 and 9.
5. **Permissions.** Decapsulating needs `cloudkms.cryptoKeyVersions.useToDecapsulate`. This amends ADR-1576 decision 5
   and ADR-1604 decision 10.

## Options considered

- **No rows until the release notes have an entry of their own.** Rejected: the announcement and the documentation
  agree, and without the rows a host on Google Cloud KMS has no post-quantum key exchange.
- **`ML_KEM` as the `KeyEncapsulationAlgorithm`, as on AWS KMS.** Rejected: Cloud KMS has no such name.
- **An X-Wing row.** Rejected: no selector could match it.
- **ML-KEM rows of software keys that decapsulate through `Decapsulate` (chosen).**

## Consequences

- A host that sets `HardwareProtected` to `false` creates ML-KEM keys in Cloud KMS, and grants its identity
  `cloudkms.cryptoKeyVersions.useToDecapsulate` to decapsulate with them. `ML-KEM-512` stays AWS KMS's alone.
- A decapsulated secret its consumer doesn't authenticate can be a wrong one that looks valid, as ADR-1604 says.
- Smell: a Google Cloud KMS ML-KEM row whose `KeyEncapsulationAlgorithm` is `ML_KEM`, a decapsulation that skips a
  checksum, or this provider's `DecapsulateAsync` throwing `NotSupportedException`.

## References

- [ADR-1576](1576-each-remote-key-provider-creates-its-rows-keys-with-the-matching-usage-and-needs-only-the-permissions-of-its-calls.md):
  Each remote key provider creates its rows' keys with the matching usage and needs only the permissions of its calls,
  which this record amends
- [ADR-1604](1604-a-remote-key-is-also-an-ml-dsa-slh-dsa-or-ml-kem-key-and-an-ml-kem-key-decapsulates-through-an-operation-of-its-own.md):
  A remote key is also an ML-DSA, SLH-DSA or ML-KEM key, and an ML-KEM key decapsulates through an operation of its own,
  which this record amends
- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) and [RFC 9935](https://www.rfc-editor.org/info/rfc9935)
- Google Cloud KMS, read 2026-12-13:
  [key encapsulation mechanisms](https://docs.cloud.google.com/kms/docs/key-encapsulation-mechanisms),
  [algorithms](https://docs.cloud.google.com/kms/docs/algorithms),
  [`decapsulate`](https://docs.cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys.cryptoKeyVersions/decapsulate),
  [release notes](https://docs.cloud.google.com/kms/docs/release-notes) and the
  [announcement of 2026-07-28](https://cloud.google.com/blog/products/identity-security/future-proofing-data-integrity-quantum-safe-digital-signatures-in-cloud-kms)
- [#57](https://github.com/NCodeGroup/Secrets/issues/57) (this decision)
