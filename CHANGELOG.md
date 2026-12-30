# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.0.1] - 2026-12-30

### Changed

- Package validation compares each package with the published 2.0.0 package.
- `AGENTS.md` says that a crash a scheduled fuzz run finds is a defect even when a re-run passes, filed with the run's
  URL and its stack before work goes on, and that a crash that may be a vulnerability is reported as `SECURITY.md` says
  instead. ([#275](https://github.com/NCodeGroup/Secrets/issues/275))

### Fixed

- Importing an encrypted PKCS#8 private key, as DER or as PEM, whose ciphertext isn't a whole number of cipher blocks throws a
  `CryptographicException` for every key kind, as the other malformed keys do, instead of an
  `ArgumentOutOfRangeException`; the fuzz seed corpus carries such keys
  ([ADR-1667](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1667-key-material-imports-are-fuzzed-with-sharpfuzz-and-libfuzzer-and-only-a-documented-failure-refuses-an-input.md))

## [2.0.0] - 2026-12-30

### Added

- Each remote-key provider package now registers its operations as service contracts, which a caller reaches through
  `IRemoteKeyServiceCatalog` and `RemoteKeyServices`, and `TryGet<IRemoteKeyManager>` finds a service's manager. A
  request and a `RemoteKeyBinding` carry the `Access` that `RemoteKeyAccess` describes, and three checks verify a
  service's contracts ([#261](https://github.com/NCodeGroup/Secrets/issues/261)).
- `IRemoteKeyWrapper` wraps and unwraps a key of your own under a key that AWS KMS, Azure Key Vault or Google Cloud KMS
  holds, named on each `RemoteKeyWrapRequest`, and binds a context to it where the service can, as `BindsContext`
  says. `AddAwsKmsRemoteKeyWrapper`, `AddAzureKeyVaultRemoteKeyWrapper` and `AddGoogleCloudKmsRemoteKeyWrapper`
  register one apart from the provider, and `TryGet<IRemoteKeyWrapper>` on `IRemoteKeyServiceCatalog` finds it. Each
  wrap and unwrap is recorded as the `wrap_key` or `unwrap_key` operation
  ([#262](https://github.com/NCodeGroup/Secrets/issues/262)).
- `AzureKeyVaultRemoteKeyProviderOptions.AllowedHostSuffixes` lists the hosts whose keys the Azure Key Vault wrapper
  uses; empty by default, which allows the Key Vault and Managed HSM domains of the public, China and US government
  clouds ([#262](https://github.com/NCodeGroup/Secrets/issues/262)).
- A package declares a remote-key contract of its own with `RemoteKeyContract<TContract>`, which names the operations
  its calls record and the decorator that records them through an `IRemoteKeyCallRecorder`, and registers it with
  `TryAddRemoteKeyContract`; `AddSecretsLibrary` registers the seven of `NCode.Secrets.Abstractions` the same way. A
  caller finds a service's implementation of any contract with `TryGet<TContract>` on `IRemoteKeyServiceCatalog` or on
  `RemoteKeyServices`, or `GetRequired<TContract>` on `RemoteKeyServices`; `RemoteKeyServices.Contracts` lists them,
  `RemoteKeyServices.IsDescribed` says whether a descriptor source describes the service,
  `IRemoteKeyServiceCatalog.Names` lists every registered service, and `RemoteKeyServices.Create` builds one for a test
  or a catalog of your own. The catalog refuses, when it is first resolved, a service that implements no registered
  contract, a contract declared twice and an operation two contracts declare, and the resolver refuses a provider that
  no descriptor source describes, such as one that only wraps keys
  ([#270](https://github.com/NCodeGroup/Secrets/issues/270)).
- [Upgrade from 1.x to 2.0](https://secrets.ncode.io/guides/upgrade-to-2/) says, member by member, what replaces each
  public member 2.0 removes or changes ([#264](https://github.com/NCodeGroup/Secrets/issues/264)).

### Changed

- Package validation compares each package with the published 1.16.0 package.
- The design of NCode.Secrets 2.0 is recorded in ADR-1744 to ADR-1747: one contract per remote-key operation, found
  by the service's name, with an access on every request; a contract of its own for wrapping a key; internal vendor
  types and one configuration section per service; and the members 2.0 removes
  ([#263](https://github.com/NCodeGroup/Secrets/issues/263)).
- The Google Cloud KMS service sends a decryption or decapsulation request a second time when the first answer is
  `InvalidArgument` ([#261](https://github.com/NCodeGroup/Secrets/issues/261)).
- The AWS KMS, Azure Key Vault and Google Cloud KMS services honour a request's `RemoteKeyAccess` on every operation
  instead of throwing `ArgumentException`: AWS KMS assumes the IAM role it names, with its binding as the external ID,
  Azure Key Vault requests tokens for the directory it names, and Google Cloud KMS impersonates the service account it
  names. Each still throws `ArgumentException` for an access it can't use: an identity that isn't the ARN of an IAM
  role, a Microsoft Entra directory or the e-mail address of a Google Cloud service account, as the service needs, and
  an AWS KMS access with no binding ([#262](https://github.com/NCodeGroup/Secrets/issues/262)).

### Removed

- **Breaking:** `IRemoteKeyProvider` and `IRemoteKeyProviderCatalog` are gone; use the service contracts and
  `IRemoteKeyServiceCatalog` instead ([#261](https://github.com/NCodeGroup/Secrets/issues/261)).
- **Breaking:** `RemoteKeyBinding.Provider` and `RemoteKeyResolution.Provider` are gone; reach a remote key's operations
  through its services with `RemoteKeyServices` ([#261](https://github.com/NCodeGroup/Secrets/issues/261)).
- **Breaking:** The provider packages' vendor types, such as `AwsKmsKeyArn`, `AzureKeyVaultKeyId`,
  `GoogleCloudKmsKeyName`, `GoogleCloudKmsChecksum` and the client factories, are now `internal`; a caller uses
  `TryValidateKeyId`, `TryValidateIdentity` and `TryGetLocation` instead
  ([#261](https://github.com/NCodeGroup/Secrets/issues/261)).
- **Breaking:** A service that lacks an operation no longer offers it where the provider threw `NotSupportedException`
  ([#261](https://github.com/NCodeGroup/Secrets/issues/261)).
- **Breaking:** `NCode.Secrets` no longer forwards `SymmetricSecretKeyExtensions`, `MlDsaParameterSets`,
  `MlKemParameterSets`, `SlhDsaParameterSets`, `SecretKeyMaterialProtectorExtensions`, `SecretKeyCriteriaExtensions`
  and `SecretKeyCollectionExtensions` to `NCode.Secrets.Abstractions`, where they live in the same namespaces: source
  compiles unchanged, and an assembly built against 1.x is rebuilt
  ([#264](https://github.com/NCodeGroup/Secrets/issues/264), [ADR-1747](docs/decisions/1747-ncode-secrets-2-0-drops-the-forwarded-and-obsolete-types-and-lands-one-story-at-a-time-on-main.md)).
- **Breaking:** `KeySizesUtility` and `SecretKeyExtensions.Validate<T>`, obsolete since 1.14.0, are gone; check a key's
  size with the algorithm library that declares its sizes
  ([#264](https://github.com/NCodeGroup/Secrets/issues/264), [ADR-1747](docs/decisions/1747-ncode-secrets-2-0-drops-the-forwarded-and-obsolete-types-and-lands-one-story-at-a-time-on-main.md)).

### Fixed

- An elliptic-curve certificate whose key usage is key agreement alone now works with the key model:
  `ExportCertificateWithPrivateKey()` binds its key through `ECDiffieHellman`, and `ISecretKeyFactory.Create` and the
  `ecc` key type's certificate import make an elliptic-curve public key from it without its private key, where each
  refused it ([#265](https://github.com/NCodeGroup/Secrets/issues/265)).

## [1.16.0] - 2026-12-29

### Added

- `AzureKeyVaultRemoteKeyProviderOptions.MaxKeyVersions`, from 1 to 1000 and 25 by default, bounds the versions of one
  Key Vault key: past it, the provider creates a group's next key under a fresh name, such as `group-1-h-2`
  ([#256](https://github.com/NCodeGroup/Secrets/issues/256)).

### Changed

- Package validation compares each package with the published 1.15.1 package.
- Updated the project template from v0.238.0 to v0.245.0: its planning, review and landing commands and decision
  records, the Claude Code commands split into parts, the pull request watcher and Copilot CLI's settings file
  ([project-template v0.245.0](https://github.com/NCodeGroup/project-template/releases/tag/v0.245.0)).
- The Azure Key Vault provider's `DestroyKeyAsync` deletes the key, recoverably under the vault's soft delete, once the
  version it disables leaves the key no enabled version; it needs the `list` and `delete` key permissions for that, and
  without them destroys a key as before. `DestroyKeyAsync` throws a listing or deletion failure other than 403, 404 or
  409 after its disable succeeded ([#256](https://github.com/NCodeGroup/Secrets/issues/256)).
- The Azure Key Vault provider's `CreateKeyAsync` counts a key's versions, so it needs the `list` key permission for
  that, and without it stays on the group's first name. A group key already past the default bound of 25 versions moves
  to a fresh name on the next creation, which a host delays by raising `MaxKeyVersions`
  ([#256](https://github.com/NCodeGroup/Secrets/issues/256)).

## [1.15.1] - 2026-12-27

### Changed

- Package validation compares each package with the published 1.15.0 package.
- [ADR-1579](docs/decisions/1579-a-key-signs-and-encrypts-only-in-its-active-window-and-verifies-and-decrypts-only-in-its-validity-window.md)
  names NCodeGroup/Jose ADR-1722 as an amendment on its status line and in the decision index, and its decision 3
  points to that record's rule: for each preferred algorithm, the credential selector takes the current key, the
  active key that activated last, of the keys the algorithm accepts, and signs only with a key that holds its
  private half. ([#245](https://github.com/NCodeGroup/Secrets/issues/245))
- Updated the project template from v0.234.0 to v0.238.0: its planning, review and landing commands and decision
  records, the `Code review pin` workflow that the merge gate requires, and the `publish.yml` comment on prerelease tags
  ([project-template v0.238.0](https://github.com/NCodeGroup/project-template/releases/tag/v0.238.0)).
- The fuzz harness also fuzzes the `PUBLIC KEY` PEM reader, the remote key reference parser and the checks a remote
  key makes on what a key management service returns, and fails an input whose answer breaks a rule of the entry
  point's documentation; FsCheck property tests of the reference parser and of the key ring's key identifier run in
  every build.
  ([ADR-1724](docs/decisions/1724-the-public-key-pem-reader-remote-key-references-and-service-results-are-fuzzed-and-a-target-checks-what-it-accepts.md))
- The fuzz harness's `configuration` target also loads a remote key entry whose reference, key type, key size, curve
  and algorithm the input holds, through a provider that reaches no service, so the configuration loader's remote key
  path is fuzzed as its PEM and PKCS#12 sources are. ([#251](https://github.com/NCodeGroup/Secrets/issues/251))

### Security

- When a remote key refuses what its provider returns for a decryption, a key agreement or a decapsulation, such as a
  length that doesn't fit the buffer or a shared secret of another length than 32 bytes, it clears the caller's whole
  buffer, so a plaintext or shared secret the provider wrote doesn't outlive the refusal; the fuzz harness's
  `remote-result` target checks it. A signature length that doesn't fit its buffer clears that buffer too, the
  caller's or the one that holds an ECDSA signature's DER encoding.
  ([#250](https://github.com/NCodeGroup/Secrets/issues/250))

## [1.15.0] - 2026-12-25

### Changed

- Package validation compares each package with the published 1.14.0 package.
- [ADR-1721](docs/decisions/1721-the-key-selection-rules-live-with-their-criteria-in-the-contracts-package-and-ncode-secrets-forwards-them.md)
  records that `SecretKeyCriteriaExtensions` and `SecretKeyCollectionExtensions`, the key selection rules `Matches`,
  `Match`, `GetActive`, `GetValid` and `TryGetCurrent`, belong in the `NCode.Secrets.Abstractions` package beside
  `SecretKeyCriteria`, with `NCode.Secrets` forwarding them, so a library that references only the contracts can
  choose keys; a later release moves them
  ([#241](https://github.com/NCodeGroup/Secrets/issues/241)).
  ([#236](https://github.com/NCodeGroup/Secrets/issues/236), [ADR-1721](docs/decisions/1721-the-key-selection-rules-live-with-their-criteria-in-the-contracts-package-and-ncode-secrets-forwards-them.md))
- `SecretKeyCriteriaExtensions` and `SecretKeyCollectionExtensions`, the key selection rules `Matches`, `Match`,
  `GetActive`, `GetValid` and `TryGetCurrent`, live in the `NCode.Secrets.Abstractions` package beside
  `SecretKeyCriteria`, in the namespace they had, so a library that references only the contracts chooses keys by
  the rule every host shares; `NCode.Secrets` forwards both, so code built against an earlier version keeps working.
  ([#241](https://github.com/NCodeGroup/Secrets/issues/241), [ADR-1721](docs/decisions/1721-the-key-selection-rules-live-with-their-criteria-in-the-contracts-package-and-ncode-secrets-forwards-them.md))

## [1.14.0] - 2026-12-25

### Changed

- Package validation compares each package with the published 1.13.0 package.
- `SecretKeyMaterialProtectorExtensions`, which protects, unprotects and imports a key's material through
  `ISecretKeyMaterialProtector`, lives in the `NCode.Secrets.Abstractions` package, in the namespace it had, so a
  key type in a library that references only the contracts can call it; `NCode.Secrets` forwards it, so code built
  against an earlier version keeps working.
  ([#235](https://github.com/NCodeGroup/Secrets/issues/235), [ADR-1719](docs/decisions/1719-the-key-material-protectors-helpers-live-with-the-protector-and-the-algorithm-size-checks-are-obsolete.md))

### Deprecated

- `SecretKeyExtensions.Validate<T>` and `KeySizesUtility`, which check a key against an algorithm's sizes, are
  obsolete: check a key with the algorithm library that declares its sizes. The next major version removes them.
  ([#235](https://github.com/NCodeGroup/Secrets/issues/235), [ADR-1719](docs/decisions/1719-the-key-material-protectors-helpers-live-with-the-protector-and-the-algorithm-size-checks-are-obsolete.md))

## [1.13.0] - 2026-12-24

### Changed

- Package validation compares each package with the published 1.12.0 package.
- `AGENTS.md` says how a Linux machine without Chrome gets the browser and the system libraries that the docs site's
  check needs: `pnpm run browser --with-deps`, once, in the NCodeGroup/docs toolchain's clone.
  ([#206](https://github.com/NCodeGroup/Secrets/issues/206))
- `RentPrivateKey` and the parameter-set catalogs `MlDsaParameterSets`, `MlKemParameterSets` and
  `SlhDsaParameterSets` live in the `NCode.Secrets.Abstractions` package, in the namespaces they had, so a library
  that references only the contracts can call them; `NCode.Secrets` forwards each to it, so code built against an
  earlier version keeps working.
  ([#228](https://github.com/NCodeGroup/Secrets/issues/228), [ADR-1713](docs/decisions/1713-a-symmetric-keys-lease-and-the-parameter-set-catalogs-live-in-the-contracts-package-and-ncode-secrets-forwards-them.md))

## [1.12.0] - 2026-12-24

### Added

- `MlDsaParameterSets`, `MlKemParameterSets` and `SlhDsaParameterSets` are public: each lists its algorithm's parameter
  sets and finds one by name, and the ML-DSA and ML-KEM ones by public key size.
  ([#220](https://github.com/NCodeGroup/Secrets/issues/220), [ADR-1712](docs/decisions/1712-the-key-models-public-key-format-reader-lives-with-its-contracts-its-parameter-set-catalogs-are-public-and-a-public-key-der-may-be-returned-as-an-array.md))
- `PublicKeyPem.ReadSubjectPublicKeyInfo` reads a `PUBLIC KEY` PEM into an array or a buffer writer,
  `SecretKeyImportParameters.FromSubjectPublicKeyInfo` makes the import parameters of a `SubjectPublicKeyInfo`, and
  `AsymmetricSecretKey.ExportSubjectPublicKeyInfo()` and `TryExportSubjectPublicKeyInfo` export a key's public half as
  DER. ([#219](https://github.com/NCodeGroup/Secrets/issues/219), [ADR-1712](docs/decisions/1712-the-key-models-public-key-format-reader-lives-with-its-contracts-its-parameter-set-catalogs-are-public-and-a-public-key-der-may-be-returned-as-an-array.md))
- `AsymmetricSecretKey.CertificateChainRawData` lists a key's certificate and its issuers' certificates, and
  `TryComputeCertificateHash` hashes its certificate without loading it.
  ([#218](https://github.com/NCodeGroup/Secrets/issues/218))
- `RentPrivateKey` leases a symmetric key's bytes in a sensitive buffer that disposing the lease zeroes.
  ([#217](https://github.com/NCodeGroup/Secrets/issues/217))
- `ExportCertificateWithPrivateKey` returns an RSA, elliptic-curve, ML-DSA, ML-KEM or SLH-DSA key's certificate bound
  to its private half as an ephemeral key that no file holds, such as a TLS client certificate; on Windows, SChannel
  refuses an ephemeral key, so a caller there loads the certificate into the key store it chooses. .NET 10 can't bind
  a composite ML-DSA key, so it refuses one, and on Windows and macOS it can't bind an ML-KEM or SLH-DSA key, so the
  member throws `PlatformNotSupportedException` there.
  ([#216](https://github.com/NCodeGroup/Secrets/issues/216), [ADR-1711](docs/decisions/1711-a-keys-certificate-is-bound-to-its-private-half-as-an-ephemeral-key-in-memory-and-a-caller-on-windows-chooses-the-key-store-schannel-needs.md))

### Changed

- Package validation compares each package with the published 1.11.1 package.
- The ML-KEM, SLH-DSA and composite ML-DSA key types refuse a PEM whose label isn't `PUBLIC KEY` with the message of
  `PublicKeyPem.ReadSubjectPublicKeyInfo`, "Only 'PUBLIC KEY' PEM material may be imported; got '<label>'.", and name
  its `pem` parameter; the RSA, elliptic-curve and ML-DSA key types, which also take a `CERTIFICATE` PEM, keep their
  message. ([#219](https://github.com/NCodeGroup/Secrets/issues/219))
- The per-process key that protects key material in memory is generated straight into its secret's pinned buffer, so no
  other buffer ever holds it. ([#222](https://github.com/NCodeGroup/Secrets/issues/222))
- The packages depend on NCode.Buffers 5.10.0, whose buffer writer helpers write every growing export.
  ([#221](https://github.com/NCodeGroup/Secrets/issues/221))

## [1.11.1] - 2026-12-23

### Changed

- Package validation compares each package with the published 1.11.0 package.
- `AGENTS.md` says that a template update's plan folds published changelog entries with
  `.template/Publish-Release.ps1 -Fold` in a step of its own and that no other plan folds, now that `-Fold -WhatIf`
  lists no 0.x release. ([#204](https://github.com/NCodeGroup/Secrets/issues/204))
- `AGENTS.md` says that the line that selects Node 26 from nvs before the gate or the docs site's checks works only on
  Windows, and when a Linux shell can leave it out. ([#201](https://github.com/NCodeGroup/Secrets/issues/201))
- The documentation site's API reference has a page for each namespace and public type of every package, generated
  from the code and its documentation comments by the NCodeGroup/docs toolchain v0.37.1, browsed as a tree of
  namespaces and types, and each type's page links the guide that explains it. ([#181](https://github.com/NCodeGroup/Secrets/issues/181))

### Removed

- The documentation site's hand-written API map and the gate's check of it, `build/check-api-map.mjs`: the generated
  API reference covers every public type. ([#181](https://github.com/NCodeGroup/Secrets/issues/181))

## [1.11.0] - 2026-12-22

### Changed

- `docs/api-compatibility.md` says how to prove the package validation comparison with a local pack, and how a
  restore recovers from `NU1102` right after nuget.org publishes the baseline version.
  ([NCodeGroup/project-template#1628](https://github.com/NCodeGroup/project-template/issues/1628))
- Package validation compares each package with the published 1.10.2 package.
- The `NCode.Secrets` package's description, the repository README's header and the documentation site's description
  and home page name a TPM and a hardware security module beside AWS KMS, Azure Key Vault and Google Cloud KMS.
  ([#196](https://github.com/NCodeGroup/Secrets/issues/196))

## [1.10.2] - 2026-12-22

### Changed

- Package validation compares each package with the published 1.10.1 package.
- The READMEs of the repository and of `NCode.Secrets` name `NCode.Secrets.KeyRing` in their introduction, their
  installation text and their table of providers, and the READMEs of `NCode.Secrets.AwsKms`,
  `NCode.Secrets.AzureKeyVault` and `NCode.Secrets.GoogleCloudKms` list it among their related packages. The
  documentation site's overview names a TPM and a hardware security module beside the cloud services, and the key
  ring guide links its decision record.

## [1.10.1] - 2026-12-22

### Fixed

- The key ring provider's `GetPublicKeyAsync` refuses an elliptic-curve key whose curve isn't its row's, such as a
  brainpoolP256r1 key for an `ES256` or `ECDH-ES` row, with a `CryptographicException`, as it refuses a key of another
  size or kind; it passed such a key, which creating the remote key then refused with an `ArgumentException`.
  ([#187](https://github.com/NCodeGroup/Secrets/issues/187),
  [ADR-1710](docs/decisions/1710-an-os-key-store-provider-reaches-tpm-and-hsm-keys-through-cng-and-openssl-providers-and-creates-lists-and-destroys-none.md))
- The key ring provider keeps no idle slot for a key name that its store refuses to open, so stored key references
  that name keys no store holds don't grow its memory for the life of the provider.
  ([#184](https://github.com/NCodeGroup/Secrets/issues/184))

## [1.10.0] - 2026-12-22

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

- Package validation compares each package with the published 1.9.0 package.
- A project outside `src/` takes `IsPackable` from its folder's `Directory.Build.props` alone: the build no longer
  fails one whose own project file doesn't set it to `false`, since the project template's scripts read
  `IsPackable` as MSBuild evaluates it. ([#164](https://github.com/NCodeGroup/Secrets/issues/164),
  [ADR-1707](docs/decisions/1707-a-project-outside-src-takes-ispackable-from-its-folder-alone-since-the-templates-scripts-read-it-through-msbuild.md))
- `IRemoteKeyProvider.DestroyKeyAsync` documents `InvalidOperationException` for a provider whose keys an operator
  removes; the providers that destroy keys complete as before.

## [1.9.0] - 2026-12-18

### Changed

- Package validation compares each package with the published 1.8.0 package.
- Each package's release notes link `CHANGELOG.md` and the `changelog.d` folder, whose entries no release section
  holds yet, each only where it exists, so no link leads nowhere.
  ([NCodeGroup/project-template#1454](https://github.com/NCodeGroup/project-template/issues/1454))

## [1.8.0] - 2026-12-18

### Added

- `RsaSecretKey.Encrypt` encrypts with the key's public half, as `RSA.Encrypt` does, such as the content encryption
  key that `RSA-OAEP-256` wraps. A key made from a public half alone, and a remote RSA key, encrypt with the .NET
  objects they keep to verify with, each used by one caller at a time, so an encryption doesn't import the key again,
  and a remote key encrypts without a call to its key management service. `PublicKeyEncryptionBenchmarks` in
  `benchmarks/NCode.Secrets.Benchmarks` measures both paths.
  ([#157](https://github.com/NCodeGroup/Secrets/issues/157),
  [ADR-1706](docs/decisions/1706-a-public-rsa-key-encrypts-with-the-net-objects-its-pool-keeps-as-it-verifies-with-them.md))

### Changed

- Package validation compares each package with the published 1.7.0 package.

## [1.7.0] - 2026-12-18

### Added

- `EccSecretKey.VerifyData`, `RsaSecretKey.VerifyData`, `AkpSecretKey.VerifyData`, `SlhDsaSecretKey.VerifyData` and
  `CompositeMlDsaSecretKey.VerifyData` verify a signature with the key itself. A key made from a public half alone
  keeps the .NET objects it verifies with, each used by one verification at a time, so a verification doesn't import
  the key again, and a remote RSA, elliptic-curve, ML-DSA or SLH-DSA key does the same with the public half it holds,
  without a call to its key management service. `PublicKeyVerificationBenchmarks` in
  `benchmarks/NCode.Secrets.Benchmarks` measures both paths for elliptic-curve and ML-DSA keys. In its committed
  baseline, from one run in a Linux container on an Intel Core i7-10700K, an `ES256` verification with a P-256 key
  through `VerifyData` takes 63.41 µs against 100.54 µs for exporting an `ECDsa` and verifying with it, and an ML-DSA-65
  verification through `VerifyData` takes 202.12 µs against 213.14 µs.
  ([#138](https://github.com/NCodeGroup/Secrets/issues/138),
  [ADR-1702](docs/decisions/1702-a-public-key-verifies-with-net-objects-it-keeps-in-a-pool-each-used-by-one-caller-at-a-time-and-released-with-the-key.md))

### Changed

- Package validation compares each package with the published 1.6.1 package.

## [1.6.1] - 2026-12-17

### Changed

- Package validation compares each package with the published 1.6.0 package.
- `RsaSecretKey.ExportRSA()`, `EccSecretKey.ExportECDsa()` and `EccSecretKey.ExportECDiffieHellman()` say in their
  documentation that the caller owns the instance they return and disposes it, as the other key kinds' exports say.
  A key keeps no native key object between operations, so each export imports the key's material again, and the
  key model and security pages say what a caller that keeps an exported object across operations takes on.
  ([#139](https://github.com/NCodeGroup/Secrets/issues/139),
  [ADR-1701](docs/decisions/1701-a-key-holds-no-platform-object-between-operations-and-the-caller-that-exports-one-owns-and-disposes-it.md))

## [1.6.0] - 2026-12-15

### Changed

- Package validation compares each package with the published 1.5.0 package.
- NCode.Secrets and its provider packages depend on NCode.Registration 1.0.0, its first stable release, and on the
  Microsoft.Extensions packages of .NET 10 at 10.0.16, the patch NCode.Registration 1.0.0 depends on, so a host that
  pins one of those packages below 10.0.16 raises its pin to restore without NU1605.
  ([#131](https://github.com/NCodeGroup/Secrets/issues/131))

## [1.5.0] - 2026-12-14

### Added

- Remote key listings are traced and measured. The provider that `IRemoteKeyProviderCatalog.TryGetProvider` returns,
  and the one a `RemoteKeyResolution` holds, records each listing that `ListKeysAsync` returns as one call of the
  operation `list_keys` of `ncode.secrets.remote_key.calls`, `ncode.secrets.remote_key.call.duration` and the span
  `ncode.secrets.remote_key.call`, from the request for its first listing to its end, for the built-in providers and a
  host's own alike. A listing carries no algorithm, and no listed key's identifier, group or owner reaches a tag.
  ([#106](https://github.com/NCodeGroup/Secrets/issues/106),
  [ADR-1669](docs/decisions/1669-the-provider-catalogs-providers-record-each-key-listing-as-one-call-without-an-algorithm.md))
- The code that reads key material is fuzzed: `tests/NCode.Secrets.Fuzz` holds a SharpFuzz target for each import of
  PEM, PKCS#8, SubjectPublicKeyInfo, certificates, PKCS#12, the configuration loader, each key kind and the public key
  of a remote key, `build/Invoke-Fuzz.ps1` runs one under libFuzzer, and a workflow runs every target each day.
  ([#104](https://github.com/NCodeGroup/Secrets/issues/104),
  [ADR-1667](docs/decisions/1667-key-material-imports-are-fuzzed-with-sharpfuzz-and-libfuzzer-and-only-a-documented-failure-refuses-an-input.md))
- `benchmarks/NCode.Secrets.Benchmarks` measures renting a key's unprotected material, protecting and unprotecting
  material, generating and importing a key of each kind, and resolving a key from a collection, with allocations, and
  its baseline from one documented machine is committed.
  ([#105](https://github.com/NCodeGroup/Secrets/issues/105),
  [ADR-1668](docs/decisions/1668-key-material-access-protection-and-lookup-are-benchmarked-in-a-project-nothing-runs-against-a-committed-baseline.md))

### Changed

- The build fails a project outside `src/`, other than a `.Tests` one, whose own project file doesn't set
  `IsPackable` to `false`: the project template's scripts read only that file.
  ([#112](https://github.com/NCodeGroup/Secrets/issues/112),
  [ADR-1657](docs/decisions/1657-a-project-outside-src-sets-ispackable-to-false-in-its-own-project-file-the-file-the-templates-scripts-read.md))
- Package validation compares each package with the published 1.4.0 package.
- The documentation site's navigation gives nine pages shorter labels, such as "Trace remote calls" for "Trace and
  measure remote key calls", so each label fits on one line at every desktop width; the pages' titles are
  unchanged. ([#107](https://github.com/NCodeGroup/Secrets/issues/107))
- `ListKeysAsync` on the provider that `IRemoteKeyProviderCatalog.TryGetProvider` returns gives a listing of its own,
  which reads the registered provider's listing and records it, rather than that listing itself.
  ([#106](https://github.com/NCodeGroup/Secrets/issues/106),
  [ADR-1669](docs/decisions/1669-the-provider-catalogs-providers-record-each-key-listing-as-one-call-without-an-algorithm.md))

### Fixed

- A publication's baseline job, which raises the package validation baseline, waits on nuget.org only for the
  packages the publication pushes: `analyzers/NCode.Secrets.Analyzers`, which no package ships, sets `IsPackable`
  to `false` in its own project file, which `build/Update-Baseline.ps1` reads, so the job no longer waits 30 minutes
  for it and fails. ([#112](https://github.com/NCodeGroup/Secrets/issues/112),
  [ADR-1657](docs/decisions/1657-a-project-outside-src-sets-ispackable-to-false-in-its-own-project-file-the-file-the-templates-scripts-read.md))

## [1.4.0] - 2026-12-14

### Added

- Remote key creation, destruction and retagging are traced and measured. The provider that
  `IRemoteKeyProviderCatalog.TryGetProvider` returns, and the one a `RemoteKeyResolution` holds, records each
  `CreateKeyAsync`, `DestroyKeyAsync` and `RetagKeyAsync` as the operation `create_key`, `destroy_key` or `retag_key`
  of `ncode.secrets.remote_key.calls`, `ncode.secrets.remote_key.call.duration` and the span
  `ncode.secrets.remote_key.call`, for the built-in providers and a host's own alike. A `create_key` call carries the
  algorithm of the key's row, and no call carries a key identifier or a deployment.
  ([#102](https://github.com/NCodeGroup/Secrets/issues/102),
  [ADR-1656](docs/decisions/1656-the-provider-catalogs-providers-record-key-creation-destruction-and-retagging-tagged-without-a-key-identifier.md))

### Changed

- The provider that `IRemoteKeyProviderCatalog.TryGetProvider` returns, a `RemoteKeyResolution` holds and a remote key's
  binding keeps is no longer the registered instance. It is a provider that records key creation, destruction and
  retagging and forwards every other call to the registered one, so code that compares it with the registered instance,
  or tests its type, sees another object.
  ([#102](https://github.com/NCodeGroup/Secrets/issues/102),
  [ADR-1656](docs/decisions/1656-the-provider-catalogs-providers-record-key-creation-destruction-and-retagging-tagged-without-a-key-identifier.md))

## [1.3.0] - 2026-12-14

### Added

- `NCode.Secrets.Abstractions`, `NCode.Secrets`, `NCode.Secrets.AwsKms` and `NCode.Secrets.AzureKeyVault` are
  trimmable and compatible with native AOT, so an application that publishes with `PublishTrimmed` or `PublishAot`
  gets no trim or AOT warning from them, the keys it lists in configuration and the providers' options included,
  which bind through the configuration binding source generator. `NCode.Secrets.GoogleCloudKms` isn't, because the
  Google Cloud client libraries it calls warn, as its readme says.
  ([#103](https://github.com/NCodeGroup/Secrets/issues/103),
  [ADR-1654](docs/decisions/1654-every-package-but-the-google-cloud-kms-provider-is-trim-and-aot-compatible-and-configuration-binds-through-the-source-generator.md))

## [1.2.0] - 2026-12-14

### Added

- The Google Cloud KMS provider holds `ML-KEM-768` and `ML-KEM-1024` keys (FIPS 203): it creates them as software
  keys of the purpose `KEY_ENCAPSULATION`, reads their public halves, and decapsulates through Cloud KMS a shared
  secret that a public half encapsulated, which needs the permission `cloudkms.cryptoKeyVersions.useToDecapsulate`.
  ([#57](https://github.com/NCodeGroup/Secrets/issues/57),
  [ADR-1655](docs/decisions/1655-google-cloud-kms-holds-ml-kem-keys-as-software-keys-that-decapsulate-through-the-service.md))

### Changed

- Package validation compares each package with the published 1.1.0 package.
  ([#98](https://github.com/NCodeGroup/Secrets/issues/98))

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

## [0.14.1] - 2026-12-12

## [0.14.0] - 2026-12-12

### Added

- Post-quantum keys in Google Cloud KMS: `NCode.Secrets.GoogleCloudKms` creates, reads and signs with ML-DSA keys of
  `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`, which the service signs as the message representative μ of FIPS 204 on its
  `PQ_SIGN_ML_DSA_<n>_EXTERNAL_MU` algorithms, and SLH-DSA keys of `SLH-DSA-SHA2-128s`, which it signs over the whole
  signing input on `PQ_SIGN_SLH_DSA_SHA2_128S`, as software keys whose private halves never leave the service. The
  provider reads their public halves in the format `NIST_PQC` with their checksums checked, and refuses to create one
  while `HardwareProtected` is `true`. A remote SLH-DSA key is an `SlhDsaSecretKey` that `CreateSlhDsaRemote` on
  `ISecretKeyFactory` reads from its `SubjectPublicKeyInfo` on any platform, and that signs through the service where
  the platform lacks SLH-DSA. ([#46](https://github.com/NCodeGroup/Secrets/issues/46),
  [ADR-1604](docs/decisions/1604-a-remote-key-is-also-an-ml-dsa-slh-dsa-or-ml-kem-key-and-an-ml-kem-key-decapsulates-through-an-operation-of-its-own.md))

### Changed

- **Breaking:** `ISecretKeyFactory` declares `CreateSlhDsaRemote`, with no default body, so a class of the caller's own
  that implements `ISecretKeyFactory` implements it too.
  ([#176](https://github.com/NCodeGroup/Secrets/issues/176),
  [ADR-1604](docs/decisions/1604-a-remote-key-is-also-an-ml-dsa-slh-dsa-or-ml-kem-key-and-an-ml-kem-key-decapsulates-through-an-operation-of-its-own.md),
  [ADR-1709](docs/decisions/1709-a-change-before-1-0-0-that-breaks-a-callers-class-that-implements-or-derives-from-a-public-type-is-named-in-that-releases-section.md))

## [0.13.0] - 2026-12-12

### Added

- Post-quantum composite ML-DSA (RFC 10073) signature keys in the eighteen combinations that pair ML-DSA with RSA,
  ECDSA or EdDSA, such as `MLDSA65-ECDSA-P256-SHA512`: the `composite-ml-dsa` key type, a `CompositeMlDsaSecretKey`,
  created through `ISecretKeyFactory` from a BCL key, PEM, PKCS#8, encrypted PKCS#8 or SPKI, read by `CreatePkcs8`,
  `CreatePem`, `CreateEncryptedPkcs8` and `CreateEncryptedPem`, generated through the key type catalog by the
  combination's name, and holding its private key encrypted in memory. A platform without a combination refuses its
  key with `PlatformNotSupportedException`, and an encrypted key the platform can't read as its combination, such as
  an Ed25519 one, with `CryptographicException`.
  ([#58](https://github.com/NCodeGroup/Secrets/issues/58),
  [ADR-1605](docs/decisions/1605-composite-ml-dsa-keys-are-a-key-type-of-their-own-created-through-the-key-factory-and-refused-where-the-platform-lacks-their-combination.md))

### Changed

- **Breaking:** `ISecretKeyFactory` declares `CreateCompositeMlDsa`, `CreateCompositeMlDsaPublicKey`,
  `CreateCompositeMlDsaPem`, `CreateCompositeMlDsaPkcs8`, `CreateCompositeMlDsaSpki`, `CreateCompositeMlDsaEncryptedPem`
  and `CreateCompositeMlDsaEncryptedPkcs8`, none with a default body, so a class of the caller's own that implements
  `ISecretKeyFactory` implements them too.
  ([#176](https://github.com/NCodeGroup/Secrets/issues/176),
  [ADR-1605](docs/decisions/1605-composite-ml-dsa-keys-are-a-key-type-of-their-own-created-through-the-key-factory-and-refused-where-the-platform-lacks-their-combination.md),
  [ADR-1709](docs/decisions/1709-a-change-before-1-0-0-that-breaks-a-callers-class-that-implements-or-derives-from-a-public-type-is-named-in-that-releases-section.md))

## [0.12.0] - 2026-12-12

### Added

- Post-quantum keys in AWS KMS: `NCode.Secrets.AwsKms` creates, reads, signs with and decapsulates with ML-DSA keys of
  `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` and ML-KEM keys of `ML-KEM-512`, `ML-KEM-768` and `ML-KEM-1024`, whose
  private halves never leave the service. A remote ML-DSA key is an `AkpSecretKey` that has the service sign the
  message representative μ of FIPS 204, so a signing input of any length signs as pure ML-DSA; a remote ML-KEM key is
  an `MlKemSecretKey` that decapsulates through `DecapsulateAsync` on `IRemoteSecretKey` and `IRemoteKeyProvider`, on
  rows of the kind `RemoteKeyEncapsulationAlgorithm`, with the permission `kms:Decapsulate`. `CreateAkpRemote` and
  `CreateMlKemRemote` on `ISecretKeyFactory` read a remote key's public half from its `SubjectPublicKeyInfo` on any
  platform. ([#45](https://github.com/NCodeGroup/Secrets/issues/45),
  [ADR-1604](docs/decisions/1604-a-remote-key-is-also-an-ml-dsa-slh-dsa-or-ml-kem-key-and-an-ml-kem-key-decapsulates-through-an-operation-of-its-own.md))

### Changed

- **Breaking:** `IRemoteKeyProvider` and `IRemoteSecretKey` declare `DecapsulateAsync`, and `ISecretKeyFactory`
  declares `CreateAkpRemote` and `CreateMlKemRemote`, none with a default body, so a class of the caller's own that
  implements one of these interfaces implements its added members too. A provider whose key management service holds
  no key encapsulation key throws `NotSupportedException` from `DecapsulateAsync`, as the Azure Key Vault provider
  does, and a remote key that isn't an ML-KEM key throws `InvalidOperationException`, as a remote RSA key does.
  ([#176](https://github.com/NCodeGroup/Secrets/issues/176),
  [ADR-1604](docs/decisions/1604-a-remote-key-is-also-an-ml-dsa-slh-dsa-or-ml-kem-key-and-an-ml-kem-key-decapsulates-through-an-operation-of-its-own.md),
  [ADR-1709](docs/decisions/1709-a-change-before-1-0-0-that-breaks-a-callers-class-that-implements-or-derives-from-a-public-type-is-named-in-that-releases-section.md))

## [0.11.1] - 2026-12-11

### Added

- Post-quantum guidance on the documentation site: a page on which post-quantum key fits each job, post-quantum
  signatures with ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) and post-quantum key exchange with ML-KEM (FIPS 203), with
  the bytes each costs beside RSA and P-256, the platforms each runs on and what the library leaves out; a guide that
  moves a signing key from RSA or an elliptic curve to ML-DSA through key rotation; and post-quantum samples in the
  quick start and in the guide to generating a key. The READMEs, the site's landing page and the package descriptions
  lead with post-quantum keys. ([#43](https://github.com/NCodeGroup/Secrets/issues/43))
- Documentation of remote keys: a page on remote keys and the providers, rows and resolver behind them; a page for each
  built-in provider, AWS KMS, Azure Key Vault and Managed HSM, and Google Cloud KMS, with its options, the permissions
  of its calls and the algorithms of its rows; and a guide to writing a remote key provider for a key management
  service of your own. Each provider package's readme shows its registration, its algorithms and its permissions.
  ([#44](https://github.com/NCodeGroup/Secrets/issues/44))

## [0.11.0] - 2026-12-11

### Added

- `NCode.Secrets` holds the key model's helpers: `SecretKeyMaterialProtectorExtensions`, which protect and unprotect a
  key's private material, `SecretKeyTypeDescriptorExtensions`, which imports a public key, `SecretKeyExtensions`, which
  checks a key's type and size, and `KeySizesUtility`, which checks a size; `NCode.Secrets.Abstractions` holds the
  contracts and the rules they define over their own data. Every `await` in the packages takes
  `ConfigureAwait(false)`, so a UI or other context-bound application can call them.
  ([#10](https://github.com/NCodeGroup/Secrets/issues/10),
  [ADR-1603](docs/decisions/1603-the-key-models-helpers-live-in-ncode-secrets-and-every-await-in-its-packages-takes-configureawait-false.md))

### Changed

- **Breaking:** `SecretKeyMaterialProtectorExtensions`, `SecretKeyTypeDescriptorExtensions`, `SecretKeyExtensions` and
  `KeySizesUtility` move from `NCode.Secrets.Abstractions` to `NCode.Secrets`, in the same namespaces, so code that
  calls them, such as `ImportPublicKey` on an `ISecretKeyTypeDescriptor`, references `NCode.Secrets`. A library that
  references `NCode.Secrets.Abstractions` alone imports a public key as `ImportPublicKey` does: it calls the
  descriptor's `ImportPublicKeyMaterial` with a buffer writer, then `DeserializeKeyMaterial` with the `SecretEncoding`
  that call returns and the bytes the writer holds, as the packages of NCodeGroup/Jose do in an internal copy of
  `SecretKeyTypeDescriptorExtensions`. ([#174](https://github.com/NCodeGroup/Secrets/issues/174),
  [ADR-1603](docs/decisions/1603-the-key-models-helpers-live-in-ncode-secrets-and-every-await-in-its-packages-takes-configureawait-false.md),
  [ADR-1708](docs/decisions/1708-a-public-member-a-release-before-1-0-0-removed-or-moved-is-named-in-that-releases-section-and-stays-as-1-0-0-shipped-it.md))

## [0.10.0] - 2026-12-11

### Changed

- **Breaking:** `SecretKeyExpiresWhenComparer` is sealed, so a class that derives from it compares through
  `SecretKeyExpiresWhenComparer.Singleton`, or through an `IComparer<SecretKey>` of its own whose `Compare` calls
  `SecretKeyExpiresWhenComparer.Singleton.Compare`, instead. ([#176](https://github.com/NCodeGroup/Secrets/issues/176),
  [ADR-1709](docs/decisions/1709-a-change-before-1-0-0-that-breaks-a-callers-class-that-implements-or-derives-from-a-public-type-is-named-in-that-releases-section.md))

### Removed

- **Breaking:** `AzureKeyVaultKeyId.IsOnHostEndingWith` is removed. To check that a key identifier's host ends with an
  allowed suffix, test the identifier with `AzureKeyVaultKeyId.IsKeyId`, which accepts only the HTTPS identifier of a
  key, then compare `new Uri(keyId).Host` with each suffix through
  `EndsWith(suffix, StringComparison.OrdinalIgnoreCase)`, each suffix starting with a dot, such as `.vault.azure.net`,
  so that a look-alike host such as `contosovault.azure.net` doesn't match. The removed member accepted any absolute
  URI, an `http` one included. ([#173](https://github.com/NCodeGroup/Secrets/issues/173),
  [ADR-1708](docs/decisions/1708-a-public-member-a-release-before-1-0-0-removed-or-moved-is-named-in-that-releases-section-and-stays-as-1-0-0-shipped-it.md))
- **Breaking:** `AkpSecretKeyTypeDescriptor`, `MlKemSecretKeyTypeDescriptor` and `SlhDsaSecretKeyTypeDescriptor` are
  internal, as the RSA, elliptic-curve and symmetric descriptors are. `AddSecretsLibrary()` still registers each as an
  `ISecretKeyTypeDescriptor`, so code that created or named one reads it from `ISecretKeyTypeCatalog` instead: `TryGet`
  with `SecretKeyTypes.Akp`, `SecretKeyTypes.MlKem` or `SecretKeyTypes.SlhDsa` returns it, and code that checked a
  descriptor's class compares its `KeyType` with those names.
  ([#176](https://github.com/NCodeGroup/Secrets/issues/176),
  [ADR-1708](docs/decisions/1708-a-public-member-a-release-before-1-0-0-removed-or-moved-is-named-in-that-releases-section-and-stays-as-1-0-0-shipped-it.md))

### Security

- A remote key provider's options refuse, as the host starts, a value the provider can't use, a null `AllowedRegions`
  or `AllowedLocations` list included, and each failure names the configuration key and the refused value, except a
  Key Vault URI, which it never echoes.
  ([#8](https://github.com/NCodeGroup/Secrets/issues/8), [#9](https://github.com/NCodeGroup/Secrets/issues/9))
- Every path that generates a symmetric key refuses a size below 128 bits or not a multiple of 8, and an asymmetric
  key keeps its own copy of the list of its issuers' certificates.
  ([#9](https://github.com/NCodeGroup/Secrets/issues/9))

## [0.9.1] - 2026-12-11

### Added

- A documentation site at <https://secrets.ncode.io/>, built from `docs/site/` with the NCodeGroup/docs toolchain:
  a quick start, the concepts of the key model, a guide for each task, extending the model with a key type or a key
  management service of your own among them, what the library protects, its decision records, and an API map of every
  public type of every package, which the gate checks against each package's public API. Each C# sample is a region
  of a test that runs. The readmes link it, and nuget.org shows it as each package's project website.
  ([#20](https://github.com/NCodeGroup/Secrets/issues/20),
  [ADR-1601](docs/decisions/1601-the-documentation-site-is-served-at-secrets-ncode-io.md))

## [0.9.0] - 2026-12-11

## [0.8.0] - 2026-12-11

### Added

- Package metadata that names every key family the packages hold: on nuget.org, the descriptions of `NCode.Secrets`
  and `NCode.Secrets.Abstractions` name their ML-KEM (FIPS 203) and SLH-DSA (FIPS 205) keys beside the RSA,
  elliptic-curve, symmetric and ML-DSA ones, and their tags hold `ml-kem`, `fips-203`, `slh-dsa` and `fips-205`.
  ([#25](https://github.com/NCodeGroup/Secrets/issues/25))

## [0.7.0] - 2026-12-11

### Changed

- **Breaking:** `ISecretKeyFactory` declares `CreateMlKemEncryptedPem`, `CreateMlKemEncryptedPkcs8`,
  `CreateSlhDsaEncryptedPem` and `CreateSlhDsaEncryptedPkcs8`, none with a default body, so a class of the caller's own
  that implements `ISecretKeyFactory` implements them too.
  ([#176](https://github.com/NCodeGroup/Secrets/issues/176),
  [ADR-1600](docs/decisions/1600-ml-kem-and-slh-dsa-keys-import-encrypted-and-by-their-family-as-the-other-asymmetric-keys-do.md),
  [ADR-1709](docs/decisions/1709-a-change-before-1-0-0-that-breaks-a-callers-class-that-implements-or-derives-from-a-public-type-is-named-in-that-releases-section.md))

## [0.6.0] - 2026-12-11

### Added

- Traces and metrics of remote key calls: each signature, decryption and key agreement through a remote key, and each
  read of a remote key's public half through `IRemoteKeyResolver`, is a span, an `ncode.secrets.remote_key.calls`
  count and an `ncode.secrets.remote_key.call.duration` histogram under the activity source and meter named
  `NCode.Secrets` (`SecretsTelemetry`), tagged with the provider, the operation, the algorithm and the outcome, a
  refusal included, and never with key material or the data it signs or decrypts.
  ([#17](https://github.com/NCodeGroup/Secrets/issues/17),
  [ADR-1599](docs/decisions/1599-remote-key-calls-are-traced-and-measured-through-one-static-activity-source-and-meter-and-no-secret-reaches-telemetry.md))

## [0.5.0] - 2026-12-11

### Added

- Keys loaded from configuration: `AddConfiguredSecretKeys(configuration)` binds the key entries of
  `SecretProtection:Keys` strictly, each with its key id, `use`, `alg`, lifecycle instants and one source of material,
  a PEM or PKCS#12 file with its password, base64url symmetric material or a remote key reference that
  `IRemoteKeyResolver` reads, and loads them into the default `ISecretKeyCollectionProvider` as the host starts; each
  change to the configuration reloads them and raises the collection's change notification.
  ([#16](https://github.com/NCodeGroup/Secrets/issues/16),
  [ADR-1598](docs/decisions/1598-keys-listed-in-configuration-load-as-the-host-starts-and-reload-on-change-and-an-entry-the-model-refuses-fails-the-load.md))

### Security

- A configured key entry the key model refuses fails the host's start, or keeps the keys loaded before in use when the
  configuration reloads, with a message that names the entry and never its material or password.
  ([#16](https://github.com/NCodeGroup/Secrets/issues/16),
  [ADR-1598](docs/decisions/1598-keys-listed-in-configuration-load-as-the-host-starts-and-reload-on-change-and-an-entry-the-model-refuses-fails-the-load.md))

## [0.4.0] - 2026-12-11

### Added

- Post-quantum ML-KEM (FIPS 203) key encapsulation keys in `ML-KEM-512`, `ML-KEM-768` and `ML-KEM-1024`, and SLH-DSA
  (FIPS 205) stateless hash-based signature keys in their twelve SHA2 and SHAKE parameter sets: each a registered key
  type, `ml-kem` or `slh-dsa`, created through `ISecretKeyFactory` from a BCL key, PEM, PKCS#8 or SPKI, generated
  through the key type catalog, and holding its private key encrypted in memory. A platform without the algorithm
  refuses it with `PlatformNotSupportedException`.
  ([#15](https://github.com/NCodeGroup/Secrets/issues/15),
  [ADR-1597](docs/decisions/1597-ml-kem-and-slh-dsa-keys-are-key-types-of-their-own-created-through-the-key-factory-as-an-akp-key-is.md))

### Changed

- **Breaking:** `ISecretKeyFactory` declares `CreateMlKem`, `CreateMlKemPublicKey`, `CreateMlKemPem`,
  `CreateMlKemPkcs8`, `CreateMlKemSpki`, `CreateSlhDsa`, `CreateSlhDsaPublicKey`, `CreateSlhDsaPem`,
  `CreateSlhDsaPkcs8` and `CreateSlhDsaSpki`, none with a default body, so a class of the caller's own that implements
  `ISecretKeyFactory` implements them too.
  ([#176](https://github.com/NCodeGroup/Secrets/issues/176),
  [ADR-1597](docs/decisions/1597-ml-kem-and-slh-dsa-keys-are-key-types-of-their-own-created-through-the-key-factory-as-an-akp-key-is.md),
  [ADR-1709](docs/decisions/1709-a-change-before-1-0-0-that-breaks-a-callers-class-that-implements-or-derives-from-a-public-type-is-named-in-that-releases-section.md))

## [0.3.0] - 2026-12-11

### Added

- Importing a password-protected key: `ISecretKeyFactory` imports an encrypted PKCS#8 private key, as PEM or DER, for
  RSA, elliptic-curve and ML-DSA keys, and a PKCS#12 (`.pfx`) file with its issuers' certificates, each with its
  password as a `ReadOnlySpan<char>`; and `CreatePem`, `CreatePkcs8`, `CreateEncryptedPem` and `CreateEncryptedPkcs8`
  read a key's family from its PEM label or PKCS#8 algorithm identifier. Every PKCS#8 and SPKI import, including
  `CreateRsaPkcs8`, `CreateRsaSpki`, `CreateEccPkcs8` and `CreateEccSpki`, rejects bytes that follow the key with a
  `CryptographicException`.
  ([#14](https://github.com/NCodeGroup/Secrets/issues/14),
  [ADR-1596](docs/decisions/1596-a-protected-key-is-imported-through-the-key-factory-and-its-family-is-read-from-its-pem-label-or-pkcs8-algorithm.md))

### Changed

- **Breaking:** `ISecretKeyFactory` declares `CreatePem`, `CreatePkcs8`, `CreateEncryptedPem`, `CreateEncryptedPkcs8`,
  `CreatePkcs12`, `CreateRsaEncryptedPem`, `CreateRsaEncryptedPkcs8`, `CreateEccEncryptedPem`,
  `CreateEccEncryptedPkcs8`, `CreateAkpEncryptedPem` and `CreateAkpEncryptedPkcs8`, none with a default body, so a
  class of the caller's own that implements `ISecretKeyFactory` implements them too.
  ([#176](https://github.com/NCodeGroup/Secrets/issues/176),
  [ADR-1596](docs/decisions/1596-a-protected-key-is-imported-through-the-key-factory-and-its-family-is-read-from-its-pem-label-or-pkcs8-algorithm.md),
  [ADR-1709](docs/decisions/1709-a-change-before-1-0-0-that-breaks-a-callers-class-that-implements-or-derives-from-a-public-type-is-named-in-that-releases-section.md))

## [0.2.0] - 2026-12-11

### Added

- Choosing, comparing and generating keys: every asymmetric key's `HasPrivateKey` says whether it holds its private
  half; `SecretKeyCriteria` and `SecretKeyCollectionExtensions` choose keys from a collection by key id, key type,
  `use`, `alg` and lifecycle, and `TryGetCurrent` returns the active match that activated last;
  `TryComputeSubjectPublicKeyInfoHash` and `HasSamePublicKey` identify a key's public half; and `GenerateKey` on
  `ISecretKeyTypeCatalog` generates a key of any registered key type in one call.
  ([#13](https://github.com/NCodeGroup/Secrets/issues/13),
  [ADR-1595](docs/decisions/1595-every-asymmetric-key-says-whether-it-holds-its-private-half-and-a-collections-current-key-is-the-active-match-that-activated-last.md))

### Changed

- **Breaking:** `HasPrivateKey` moves from `AkpSecretKey` to `AsymmetricSecretKey`, where it is abstract, so a class
  that derives from `AsymmetricSecretKey`, `RsaSecretKey` or `EccSecretKey` overrides `HasPrivateKey` to return whether
  the key holds its private half. A class that derives from `AkpSecretKey` keeps its override, and code that reads the
  property compiles unchanged. ([#176](https://github.com/NCodeGroup/Secrets/issues/176),
  [ADR-1595](docs/decisions/1595-every-asymmetric-key-says-whether-it-holds-its-private-half-and-a-collections-current-key-is-the-active-match-that-activated-last.md),
  [ADR-1708](docs/decisions/1708-a-public-member-a-release-before-1-0-0-removed-or-moved-is-named-in-that-releases-section-and-stays-as-1-0-0-shipped-it.md))

## [0.1.0] - 2026-12-10

### Added

- `NCode.Secrets.Abstractions` and `NCode.Secrets`, the key model: RSA, elliptic-curve, symmetric and post-quantum AKP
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

### Security

- A secret key's private material stays encrypted in memory under an AES-256-GCM key made once per process, behind
  `ISecretKeyMaterialProtector`, and a key signs and encrypts only in its active window.
  ([#5](https://github.com/NCodeGroup/Secrets/issues/5),
  [ADR-1540](docs/decisions/1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md),
  [ADR-1579](docs/decisions/1579-a-key-signs-and-encrypts-only-in-its-active-window-and-verifies-and-decrypts-only-in-its-validity-window.md))
- A remote key acts only as its row's kind, and every result its service returns is checked locally against the key's
  public half. ([#5](https://github.com/NCodeGroup/Secrets/issues/5),
  [ADR-1575](docs/decisions/1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md))

[unreleased]: https://github.com/NCodeGroup/Secrets/compare/v2.0.1...HEAD
[2.0.1]: https://github.com/NCodeGroup/Secrets/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/NCodeGroup/Secrets/compare/v1.16.0...v2.0.0
[1.16.0]: https://github.com/NCodeGroup/Secrets/compare/v1.15.1...v1.16.0
[1.15.1]: https://github.com/NCodeGroup/Secrets/compare/v1.15.0...v1.15.1
[1.15.0]: https://github.com/NCodeGroup/Secrets/compare/v1.14.0...v1.15.0
[1.14.0]: https://github.com/NCodeGroup/Secrets/compare/v1.13.0...v1.14.0
[1.13.0]: https://github.com/NCodeGroup/Secrets/compare/v1.12.0...v1.13.0
[1.12.0]: https://github.com/NCodeGroup/Secrets/compare/v1.11.1...v1.12.0
[1.11.1]: https://github.com/NCodeGroup/Secrets/compare/v1.11.0...v1.11.1
[1.11.0]: https://github.com/NCodeGroup/Secrets/compare/v1.10.2...v1.11.0
[1.10.2]: https://github.com/NCodeGroup/Secrets/compare/v1.10.1...v1.10.2
[1.10.1]: https://github.com/NCodeGroup/Secrets/compare/v1.10.0...v1.10.1
[1.10.0]: https://github.com/NCodeGroup/Secrets/compare/v1.9.0...v1.10.0
[1.9.0]: https://github.com/NCodeGroup/Secrets/compare/v1.8.0...v1.9.0
[1.8.0]: https://github.com/NCodeGroup/Secrets/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/NCodeGroup/Secrets/compare/v1.6.1...v1.7.0
[1.6.1]: https://github.com/NCodeGroup/Secrets/compare/v1.6.0...v1.6.1
[1.6.0]: https://github.com/NCodeGroup/Secrets/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/NCodeGroup/Secrets/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/NCodeGroup/Secrets/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/NCodeGroup/Secrets/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/NCodeGroup/Secrets/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/NCodeGroup/Secrets/compare/v1.0.3...v1.1.0
[1.0.3]: https://github.com/NCodeGroup/Secrets/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/NCodeGroup/Secrets/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/NCodeGroup/Secrets/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/NCodeGroup/Secrets/releases/tag/v1.0.0
[0.14.1]: https://github.com/NCodeGroup/Secrets/compare/v0.14.0...v0.14.1
[0.14.0]: https://github.com/NCodeGroup/Secrets/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/NCodeGroup/Secrets/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/NCodeGroup/Secrets/compare/v0.11.1...v0.12.0
[0.11.1]: https://github.com/NCodeGroup/Secrets/compare/v0.11.0...v0.11.1
[0.11.0]: https://github.com/NCodeGroup/Secrets/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/NCodeGroup/Secrets/compare/v0.9.1...v0.10.0
[0.9.1]: https://github.com/NCodeGroup/Secrets/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/NCodeGroup/Secrets/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/NCodeGroup/Secrets/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/NCodeGroup/Secrets/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/NCodeGroup/Secrets/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/NCodeGroup/Secrets/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/NCodeGroup/Secrets/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/NCodeGroup/Secrets/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/NCodeGroup/Secrets/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/NCodeGroup/Secrets/releases/tag/v0.1.0
