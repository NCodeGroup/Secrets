# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.0] - 2026-12-12

### Added

- `ISecretKeyFactory.Create`, its `X509Certificate2Collection` form and `CreatePkcs12` create an `AkpSecretKey` from a
  certificate whose key is ML-DSA (FIPS 204, RFC 9881), as they create an RSA or elliptic-curve key: a key that signs
  from a certificate with its private key, a key that verifies from one without it, and the certificates of its
  issuers from a chain or a PKCS#12 file in `IssuerCertificatesRawData`.
  ([#89](https://github.com/NCodeGroup/Secrets/issues/89),
  [ADR-1620](docs/decisions/1620-an-akp-key-is-created-from-an-ml-dsa-certificate-as-an-rsa-or-elliptic-curve-key-is-with-its-issuers-certificates.md))
- The `akp` key type imports a public key in the `certificate` import format or as a `CERTIFICATE` PEM, and stores a
  certificate key under the `x509` encoding and reads it back with its certificate.
  ([#89](https://github.com/NCodeGroup/Secrets/issues/89),
  [ADR-1620](docs/decisions/1620-an-akp-key-is-created-from-an-ml-dsa-certificate-as-an-rsa-or-elliptic-curve-key-is-with-its-issuers-certificates.md))
- `AkpSecretKey` has a protected constructor that takes the certificates of the authorities that issued its
  certificate, for a subclass that carries a chain. ([#89](https://github.com/NCodeGroup/Secrets/issues/89),
  [ADR-1620](docs/decisions/1620-an-akp-key-is-created-from-an-ml-dsa-certificate-as-an-rsa-or-elliptic-curve-key-is-with-its-issuers-certificates.md))

## [1.0.3] - 2026-12-12

### Changed

- ADR-1620 records how `ISecretKeyFactory` creates an AKP key from a certificate whose key is ML-DSA, with its
  issuers' certificates from a chain or a PKCS#12 file, and how the `akp` key type imports and stores such a
  certificate. ([#88](https://github.com/NCodeGroup/Secrets/issues/88),
  [ADR-1620](docs/decisions/1620-an-akp-key-is-created-from-an-ml-dsa-certificate-as-an-rsa-or-elliptic-curve-key-is-with-its-issuers-certificates.md))
- The repository's readme on GitHub says in plain terms what the library does and why to use it, then shows how to
  install it, a quick start, the supported keys and the platforms that run them, how to load keys from
  configuration, the cloud key management service packages, and the guides.
  ([#90](https://github.com/NCodeGroup/Secrets/issues/90))
- The readmes that nuget.org shows for `NCode.Secrets.Abstractions`, `NCode.Secrets.AwsKms`,
  `NCode.Secrets.AzureKeyVault` and `NCode.Secrets.GoogleCloudKms` say in plain terms what each package holds or does,
  then show how to install it, a tested sample, what it supports and links to the guides, and each package's
  description says what it does for a reader new to the library.
  ([#86](https://github.com/NCodeGroup/Secrets/issues/86), [#87](https://github.com/NCodeGroup/Secrets/issues/87))

## [1.0.2] - 2026-12-12

### Changed

- The `NCode.Secrets` package's readme on nuget.org says in plain terms what the library does and why to use it, then
  shows how to install it, a quick start, the supported keys and the platforms that run them, how to load keys from
  configuration, the cloud key management service packages, and links to the guides.

## [1.0.1] - 2026-12-12

### Fixed

- An elliptic-curve import of `ISecretKeyFactory`, such as `CreateEccSpki`, `CreateEccPkcs8` or `CreatePem` for an
  elliptic-curve key, refuses a key whose curve the platform doesn't support, or whose public point isn't on its
  curve, with the `CryptographicException` it documents, on every platform, instead of letting the platform's
  `PlatformNotSupportedException` escape. ([#82](https://github.com/NCodeGroup/Secrets/issues/82),
  [ADR-1609](docs/decisions/1609-an-elliptic-curve-import-refuses-a-curve-the-platform-lacks-or-a-point-off-its-curve-with-a-cryptographicexception.md))
- The `rsa` and `ecc` key type descriptors' `ImportPublicKeyMaterial` refuses a `PUBLIC KEY` PEM that isn't a valid
  key of their family, such as an elliptic-curve key whose curve the platform doesn't support, with the
  `ArgumentException` it documents, instead of letting the platform's `CryptographicException` or
  `PlatformNotSupportedException` escape. ([#82](https://github.com/NCodeGroup/Secrets/issues/82),
  [ADR-1609](docs/decisions/1609-an-elliptic-curve-import-refuses-a-curve-the-platform-lacks-or-a-point-off-its-curve-with-a-cryptographicexception.md))

## [1.0.0] - 2026-12-12

### Added

- `NCode.Secrets.Abstractions` and `NCode.Secrets`: RSA, elliptic-curve, symmetric and post-quantum AKP
  secret keys for ML-DSA (FIPS 204, RFC 9964), generated or imported through `ISecretKeyFactory`, from PEM, PKCS#8,
  SPKI or a certificate chain, one key type catalog and one curve catalog, key collections and their providers, and
  `AddSecretsLibrary()`, which registers them on an `IServiceBuilder<SecretsLibrary>`.
  ([#5](https://github.com/NCodeGroup/Secrets/issues/5),
  [ADR-1560](docs/decisions/1560-a-key-type-is-one-registered-descriptor-in-one-catalog-and-stored-key-material-is-decoded-by-its-encoding.md),
  [ADR-1582](docs/decisions/1582-a-generated-key-returns-its-public-half-beside-it-and-only-material-without-a-secret-is-stored-unencrypted.md))
- Remote keys that a key management service holds: `IRemoteKeyResolver` reads, creates and proves them, and
  `NCode.Secrets.AwsKms`, `NCode.Secrets.AzureKeyVault` and `NCode.Secrets.GoogleCloudKms` are their providers, each
  bound from `SecretProtection:RemoteKeyProviders:<Vendor>` and naming its keys under the prefix the host configures.
  ([#5](https://github.com/NCodeGroup/Secrets/issues/5),
  [ADR-1568](docs/decisions/1568-a-remote-key-provider-is-described-by-data-and-reads-signs-and-decrypts-by-key-identifier.md),
  [ADR-1569](docs/decisions/1569-each-key-management-service-has-a-remote-key-provider-package-whose-client-is-its-public-seam.md),
  [ADR-1574](docs/decisions/1574-a-remote-key-provider-names-the-keys-it-creates-under-a-prefix-the-host-configures.md))
- Choosing, comparing and generating keys: every asymmetric key's `HasPrivateKey` says whether it holds its private
  half; `SecretKeyCriteria` and `SecretKeyCollectionExtensions` choose keys from a collection by key id, key type,
  `use`, `alg` and lifecycle, and `TryGetCurrent` returns the active match that activated last;
  `TryComputeSubjectPublicKeyInfoHash` and `HasSamePublicKey` identify a key's public half; and `GenerateKey` on
  `ISecretKeyTypeCatalog` generates a key of any registered key type in one call.
  ([#13](https://github.com/NCodeGroup/Secrets/issues/13),
  [ADR-1595](docs/decisions/1595-every-asymmetric-key-says-whether-it-holds-its-private-half-and-a-collections-current-key-is-the-active-match-that-activated-last.md))
- Importing a password-protected key: `ISecretKeyFactory` imports an encrypted PKCS#8 private key, as PEM or DER, for
  RSA, elliptic-curve, ML-DSA, ML-KEM and SLH-DSA keys, and a PKCS#12 (`.pfx`) file with its issuers' certificates,
  each with its password as a `ReadOnlySpan<char>`; and `CreatePem`, `CreatePkcs8`, `CreateEncryptedPem` and
  `CreateEncryptedPkcs8` read a key's family, any of those five, from its PEM label or PKCS#8 algorithm identifier.
  An elliptic-curve key imports whatever key usage its PKCS#8 attributes name, such as the signing-only one that
  Windows writes into an `ECDsa` key's encrypted export, and exports as an `ECDsa` and an `ECDiffieHellman` key alike.
  Every PKCS#8 and SPKI import, including `CreateRsaPkcs8`, `CreateRsaSpki`, `CreateEccPkcs8` and `CreateEccSpki`,
  rejects bytes that follow the key with a `CryptographicException`.
  ([#14](https://github.com/NCodeGroup/Secrets/issues/14), [#24](https://github.com/NCodeGroup/Secrets/issues/24),
  [#27](https://github.com/NCodeGroup/Secrets/issues/27),
  [ADR-1596](docs/decisions/1596-a-protected-key-is-imported-through-the-key-factory-and-its-family-is-read-from-its-pem-label-or-pkcs8-algorithm.md),
  [ADR-1600](docs/decisions/1600-ml-kem-and-slh-dsa-keys-import-encrypted-and-by-their-family-as-the-other-asymmetric-keys-do.md),
  [ADR-1602](docs/decisions/1602-an-elliptic-curve-private-key-is-imported-as-an-ecdsa-key-whatever-key-usage-its-pkcs8-names.md))
- Post-quantum ML-KEM (FIPS 203) key encapsulation keys in `ML-KEM-512`, `ML-KEM-768` and `ML-KEM-1024`, and SLH-DSA
  (FIPS 205) stateless hash-based signature keys in their twelve SHA2 and SHAKE parameter sets: each a registered key
  type, `ml-kem` or `slh-dsa`, created through `ISecretKeyFactory` from a BCL key, PEM, PKCS#8 or SPKI, generated
  through the key type catalog, and holding its private key encrypted in memory. A platform without the algorithm
  refuses it with `PlatformNotSupportedException`.
  ([#15](https://github.com/NCodeGroup/Secrets/issues/15),
  [ADR-1597](docs/decisions/1597-ml-kem-and-slh-dsa-keys-are-key-types-of-their-own-created-through-the-key-factory-as-an-akp-key-is.md))
- Keys loaded from configuration: `AddConfiguredSecretKeys(configuration)` binds the key entries of
  `SecretProtection:Keys` strictly, each with its key id, `use`, `alg`, lifecycle instants and one source of material,
  a PEM or PKCS#12 file with its password, base64url symmetric material or a remote key reference that
  `IRemoteKeyResolver` reads, and loads them into the default `ISecretKeyCollectionProvider` as the host starts; each
  change to the configuration reloads them and raises the collection's change notification.
  ([#16](https://github.com/NCodeGroup/Secrets/issues/16),
  [ADR-1598](docs/decisions/1598-keys-listed-in-configuration-load-as-the-host-starts-and-reload-on-change-and-an-entry-the-model-refuses-fails-the-load.md))
- Traces and metrics of remote key calls: each signature, decryption, key agreement and decapsulation through a remote
  key, and each read of a remote key's public half through `IRemoteKeyResolver`, is a span, an
  `ncode.secrets.remote_key.calls` count and an `ncode.secrets.remote_key.call.duration` histogram under the activity
  source and meter named `NCode.Secrets` (`SecretsTelemetry`), tagged with the provider, the operation, the algorithm
  and the outcome, a refusal included, and never with key material or the data it signs or decrypts.
  ([#17](https://github.com/NCodeGroup/Secrets/issues/17), [#45](https://github.com/NCodeGroup/Secrets/issues/45),
  [ADR-1599](docs/decisions/1599-remote-key-calls-are-traced-and-measured-through-one-static-activity-source-and-meter-and-no-secret-reaches-telemetry.md))
- Package metadata that names every key family the packages hold: on nuget.org, the descriptions of `NCode.Secrets`
  and `NCode.Secrets.Abstractions` name their ML-KEM (FIPS 203) and SLH-DSA (FIPS 205) keys beside the RSA,
  elliptic-curve, symmetric and ML-DSA ones, and their tags hold `ml-kem`, `fips-203`, `slh-dsa` and `fips-205`.
  ([#25](https://github.com/NCodeGroup/Secrets/issues/25))
- A documentation site at <https://secrets.ncode.io/>, built from `docs/site/` with the NCodeGroup/docs toolchain:
  a quick start, the concepts of the key model, a guide for each task, extending the model with a key type or a key
  management service of your own among them, what the library protects, its decision records, and an API map of every
  public type of every package, which the gate checks against each package's public API. Each C# sample is a region
  of a test that runs. The readmes link it, and nuget.org shows it as each package's project website.
  ([#20](https://github.com/NCodeGroup/Secrets/issues/20),
  [ADR-1601](docs/decisions/1601-the-documentation-site-is-served-at-secrets-ncode-io.md))
- `NCode.Secrets` holds the key helpers: `SecretKeyMaterialProtectorExtensions`, which protect and unprotect a
  key's private material, `SecretKeyTypeDescriptorExtensions`, which imports a public key, `SecretKeyExtensions`, which
  checks a key's type and size, and `KeySizesUtility`, which checks a size; `NCode.Secrets.Abstractions` holds the
  contracts and the rules they define over their own data. Every `await` in the packages takes
  `ConfigureAwait(false)`, so a UI or other context-bound application can call them.
  ([#10](https://github.com/NCodeGroup/Secrets/issues/10),
  [ADR-1603](docs/decisions/1603-the-key-models-helpers-live-in-ncode-secrets-and-every-await-in-its-packages-takes-configureawait-false.md))
- Post-quantum guidance on the documentation site: a page on which post-quantum key fits each job, post-quantum
  signatures with ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) and post-quantum key exchange with ML-KEM (FIPS 203), with
  the bytes each costs beside RSA and P-256, the platforms each runs on and what the library leaves out; a guide that
  moves a signing key from RSA or an elliptic curve to ML-DSA through key rotation; and post-quantum samples in the
  quick start and in the guide to generating a key. The READMEs, the site's landing page and the package descriptions
  open with every kind of key the library holds, post-quantum keys among them.
  ([#43](https://github.com/NCodeGroup/Secrets/issues/43))
- Documentation of remote keys: a page on remote keys and the providers, rows and resolver behind them; a page for each
  built-in provider, AWS KMS, Azure Key Vault and Managed HSM, and Google Cloud KMS, with its options, the permissions
  of its calls and the algorithms of its rows; and a guide to writing a remote key provider for a key management
  service of your own. Each provider package's readme shows its registration, its algorithms and its permissions.
  ([#44](https://github.com/NCodeGroup/Secrets/issues/44))
- Post-quantum keys in AWS KMS: `NCode.Secrets.AwsKms` creates, reads, signs with and decapsulates with ML-DSA keys of
  `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` and ML-KEM keys of `ML-KEM-512`, `ML-KEM-768` and `ML-KEM-1024`, whose
  private halves never leave the service. A remote ML-DSA key is an `AkpSecretKey` that has the service sign the
  message representative μ of FIPS 204, so a signing input of any length signs as pure ML-DSA; a remote ML-KEM key is
  an `MlKemSecretKey` that decapsulates through `DecapsulateAsync` on `IRemoteSecretKey` and `IRemoteKeyProvider`, on
  rows of the kind `RemoteKeyEncapsulationAlgorithm`, with the permission `kms:Decapsulate`. `CreateAkpRemote` and
  `CreateMlKemRemote` on `ISecretKeyFactory` read a remote key's public half from its `SubjectPublicKeyInfo` on any
  platform. ([#45](https://github.com/NCodeGroup/Secrets/issues/45),
  [ADR-1604](docs/decisions/1604-a-remote-key-is-also-an-ml-dsa-slh-dsa-or-ml-kem-key-and-an-ml-kem-key-decapsulates-through-an-operation-of-its-own.md))
- Post-quantum composite ML-DSA (RFC 10073) signature keys in the eighteen combinations that pair ML-DSA with RSA,
  ECDSA or EdDSA, such as `MLDSA65-ECDSA-P256-SHA512`: the `composite-ml-dsa` key type, a `CompositeMlDsaSecretKey`,
  created through `ISecretKeyFactory` from a BCL key, PEM, PKCS#8, encrypted PKCS#8 or SPKI, read by `CreatePkcs8`,
  `CreatePem`, `CreateEncryptedPkcs8` and `CreateEncryptedPem`, generated through the key type catalog by the
  combination's name, and holding its private key encrypted in memory. A platform without a combination refuses its
  key with `PlatformNotSupportedException`, and an encrypted key the platform can't read as its combination, such as
  an Ed25519 one, with `CryptographicException`.
  ([#58](https://github.com/NCodeGroup/Secrets/issues/58),
  [ADR-1605](docs/decisions/1605-composite-ml-dsa-keys-are-a-key-type-of-their-own-created-through-the-key-factory-and-refused-where-the-platform-lacks-their-combination.md))
- Post-quantum keys in Google Cloud KMS: `NCode.Secrets.GoogleCloudKms` creates, reads and signs with ML-DSA keys of
  `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`, which the service signs as the message representative μ of FIPS 204 on its
  `PQ_SIGN_ML_DSA_<n>_EXTERNAL_MU` algorithms, and SLH-DSA keys of `SLH-DSA-SHA2-128s`, which it signs over the whole
  signing input on `PQ_SIGN_SLH_DSA_SHA2_128S`, as software keys whose private halves never leave the service. The
  provider reads their public halves in the format `NIST_PQC` with their checksums checked, and refuses to create one
  while `HardwareProtected` is `true`. A remote SLH-DSA key is an `SlhDsaSecretKey` that `CreateSlhDsaRemote` on
  `ISecretKeyFactory` reads from its `SubjectPublicKeyInfo` on any platform, and that signs through the service where
  the platform lacks SLH-DSA. ([#46](https://github.com/NCodeGroup/Secrets/issues/46),
  [ADR-1604](docs/decisions/1604-a-remote-key-is-also-an-ml-dsa-slh-dsa-or-ml-kem-key-and-an-ml-kem-key-decapsulates-through-an-operation-of-its-own.md))
- A stable public API: each package follows Semantic Versioning from 1.0.0, so only a new major version breaks
  it, and the members that name .NET's experimental `SlhDsa` and `CompositeMLDsa` types are part of that promise.
  ([ADR-1608](docs/decisions/1608-the-public-api-is-stable-from-1-0-0-its-members-that-name-an-experimental-dotnet-type-included.md))

### Security

- A secret key's private material stays encrypted in memory under an AES-256-GCM key made once per process, behind
  `ISecretKeyMaterialProtector`, and a key signs and encrypts only in its active window.
  ([#5](https://github.com/NCodeGroup/Secrets/issues/5),
  [ADR-1540](docs/decisions/1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md),
  [ADR-1579](docs/decisions/1579-a-key-signs-and-encrypts-only-in-its-active-window-and-verifies-and-decrypts-only-in-its-validity-window.md))
- A remote key acts only as its row's kind, and every result its service returns is checked locally against the key's
  public half. ([#5](https://github.com/NCodeGroup/Secrets/issues/5),
  [ADR-1575](docs/decisions/1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md))
- A configured key entry the key model refuses fails the host's start, or keeps the keys loaded before in use when the
  configuration reloads, with a message that names the entry and never its material or password.
  ([#16](https://github.com/NCodeGroup/Secrets/issues/16),
  [ADR-1598](docs/decisions/1598-keys-listed-in-configuration-load-as-the-host-starts-and-reload-on-change-and-an-entry-the-model-refuses-fails-the-load.md))
- A remote key provider's options refuse, as the host starts, a value the provider can't use, a null `AllowedRegions`
  or `AllowedLocations` list included, and each failure names the configuration key and the refused value, except a
  Key Vault URI, which it never echoes.
  ([#8](https://github.com/NCodeGroup/Secrets/issues/8), [#9](https://github.com/NCodeGroup/Secrets/issues/9))
- Every path that generates a symmetric key refuses a size below 128 bits or not a multiple of 8, and an asymmetric
  key keeps its own copy of the list of its issuers' certificates.
  ([#9](https://github.com/NCodeGroup/Secrets/issues/9))

[unreleased]: https://github.com/NCodeGroup/Secrets/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/NCodeGroup/Secrets/compare/v1.0.3...v1.1.0
[1.0.3]: https://github.com/NCodeGroup/Secrets/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/NCodeGroup/Secrets/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/NCodeGroup/Secrets/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/NCodeGroup/Secrets/releases/tag/v1.0.0
