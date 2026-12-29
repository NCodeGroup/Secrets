# 1710. An OS key store provider reaches TPM and HSM keys through CNG and OpenSSL providers, and creates, lists and destroys none

- **Status:** Accepted (amended by 1746)
- **Date:** 2026-12-21
- **Deciders:** NCode Group
- **Amends:** 1568

## Context

Every remote key provider reaches a key management service over the network with the host's cloud identity
([ADR-1569](1569-each-key-management-service-has-a-remote-key-provider-package-whose-client-is-its-public-seam.md)). A
host on one machine, at the edge, on an air-gapped network or beside its own hardware security module (HSM) has no such
service, but its operating system reaches a TPM or an HSM through a key store that .NET's own types use. These forces
shape a provider over it:

- **Two key stores reach both devices.** On Windows, a CNG key storage provider (KSP) opens a named key through
  `CngKey.Open(name, provider, options)`, and `RSACng`, `ECDsaCng` and `ECDiffieHellmanCng` use it; the Microsoft
  Platform Crypto Provider is the TPM, and an HSM vendor installs a KSP of its own. On Linux, an OpenSSL 3 provider
  opens a key through `SafeEvpPKeyHandle.OpenKeyFromProvider(providerName, keyUri)`, and `RSAOpenSsl`, `ECDsaOpenSsl`
  and `ECDiffieHellmanOpenSsl` use it; `tpm2-openssl` serves a TPM and `pkcs11-provider` serves the tokens of a PKCS#11
  module. The method is unsupported on Windows, throws `PlatformNotSupportedException` where the platform has no
  OpenSSL providers, and its documentation says that both arguments "must be trusted inputs"; the release after the
  current LTS adds an overload with several provider names and a property query
  ([Microsoft Learn](https://learn.microsoft.com/dotnet/api/system.security.cryptography.safeevppkeyhandle.openkeyfromprovider),
  read 2026-12-21). .NET on macOS has no OpenSSL providers. Windows and Linux are the platforms CI runs
  (`.github/workflows/ci.yml`).
- **One open is one library context.** For each call, .NET creates an `OSSL_LIB_CTX`, loads the one named provider into
  it, opens the key through `OSSL_STORE_open_ex` and unloads the provider when the key's handle is disposed
  ([`pal_evp_pkey.c`](https://github.com/dotnet/runtime/blob/release/10.0/src/native/libs/System.Security.Cryptography.Native/pal_evp_pkey.c),
  read 2026-12-21). It loads no OpenSSL configuration file into that context and passes no password callback, so a
  provider's settings reach it through its environment variables, such as `PKCS11_PROVIDER_MODULE` and
  `TPM2OPENSSL_TCTI`, or through the key's URI, such as `pin-source`. A variable that .NET code sets doesn't reach
  native `getenv` on Linux: it must be in the environment of the process that runs the code (experiment, 2026-12-21).
- **What the .NET types serve differs by store.** An experiment on 2026-12-21 signed, decrypted and agreed keys with
  keys provisioned in each store, in the Windows 11 development machine's TPM and in the Linux image
  `mcr.microsoft.com/dotnet/sdk:N.0-resolute` (OpenSSL 3.5.5, `tpm2-openssl` and `pkcs11-provider` from the image's
  Ubuntu 26.04 packages, swtpm as the TPM, SoftHSM2 as the HSM), and checked each result with a public key. Its results:

  | Store | RSA sizes | RS and PS, three hashes | RSA-OAEP, SHA-1 and SHA-256 | ES256, ES384, ES512 | ECDH raw Z | ML-DSA, ML-KEM |
  | ----- | --------- | ----------------------- | --------------------------- | ------------------- | ---------- | -------------- |
  | Windows, Microsoft Software KSP | 2048, 3072, 4096 | all pass | pass | all pass | P-256, P-384, P-521 pass; equals the peer's | persisted keys pass |
  | Windows, Microsoft Platform Crypto Provider (a TPM) | 2048 only | RS all pass; PS256 and PS384 pass; PS512 refused (`NTE_NOT_SUPPORTED`) | pass | ES256, ES384 pass; P-521 refused | key creation refused | creation refused |
  | Linux, `tpm2-openssl` over swtpm | 2048, 3072; 4096 refused | all pass | pass | ES256 passes; ES384 and ES512 fail with TPM response `0x1d5` | P-256, P-384, P-521 pass; equals the peer's | not tried |
  | Linux, `pkcs11-provider` over SoftHSM2 | 2048, 3072, 4096 | all pass | fails (`provider asym cipher failure`) | all pass, with the public half read from a public-key object | fails | not tried |

  A PSS signature verifies with a salt as long as its hash in every case that passes, which JOSE requires. Three
  further facts hold on Linux: exporting the public half of an elliptic-curve key through its private-key object fails
  with `pkcs11-provider` and works with `tpm2-openssl`; reading it through a `type=public` URI works; and disposing one
  opened `pkcs11-provider` key makes every other open key of the process fail with `CKR_CRYPTOKI_NOT_INITIALIZED`,
  where disposing a second `tpm2-openssl` handle leaves the first working. The causes of the OAEP and ECDH failures on
  SoftHSM2 are not established.
- **Post-quantum keys have no hardware path yet.** The TCG's TPM 2.0 Library Specification Version 185, March 2026
  ([TCG](https://trustedcomputinggroup.org/resource/tpm-library-specification), read 2026-12-21), is implemented with
  ML-KEM and ML-DSA by an emulator project; no TPM part with them is known here, and the Platform Crypto Provider
  refuses both in the experiment. `MLDsaOpenSsl`, `MLKemOpenSsl`, `SlhDsaOpenSsl`, `MLDsaCng`, `MLKemCng` and
  `SlhDsaCng` exist in the current LTS, and the Microsoft Software KSP holds persisted ML-DSA and ML-KEM keys, but a
  software store gives no device protection. `pkcs11-provider` lists ML-DSA and ML-KEM among its releases'
  features ([releases](https://github.com/openssl-projects/pkcs11-provider/releases), read 2026-12-21), and no token
  that holds them was tried.
- **A device is bound to its place.** A TPM key works only on the machine whose TPM made it, and a virtual machine's TPM
  keeps its keys only as long as its state; a network HSM serves every node that reaches it. A TPM runs one command at a
  time, and an HSM limits its sessions.
- **The remote-key model fixes the rest.** A remote key stores a reference that holds no secret and is stored
  unencrypted ([ADR-1575](1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md)
  decision 5), acts as its row's kind alone, has every result checked locally, and is proved before a host binds it
  ([ADR-1578](1578-one-resolver-reads-every-remote-key-one-prover-proves-it-and-one-exception-refuses-it.md)).
  Telemetry names no key identifier
  ([ADR-1599](1599-remote-key-calls-are-traced-and-measured-through-one-static-activity-source-and-meter-and-no-secret-reaches-telemetry.md)),
  a secret goes straight into the caller's buffer, every await takes `ConfigureAwait(false)`
  ([ADR-1603](1603-the-key-models-helpers-live-in-ncode-secrets-and-every-await-in-its-packages-takes-configureawait-false.md)),
  a package of the product sets `IsAotCompatible`
  ([ADR-1654](1654-every-package-but-the-google-cloud-kms-provider-is-trim-and-aot-compatible-and-configuration-binds-through-the-source-generator.md)
  decision 4), and the public API is stable from 1.0.0
  ([ADR-1608](1608-the-public-api-is-stable-from-1-0-0-its-members-that-name-an-experimental-dotnet-type-included.md)).
- **A .NET algorithm object is not safe for concurrent use**, and one whose handle is non-exportable holds no private
  material to protect
  ([ADR-1702](1702-a-public-key-verifies-with-net-objects-it-keeps-in-a-pool-each-used-by-one-caller-at-a-time-and-released-with-the-key.md)).

## Decision

**One package, `NCode.Secrets.KeyRing`, holds one remote key provider, `key-ring`, that signs, decrypts and
agrees with RSA and elliptic-curve keys an operator provisioned in a store of the operating system, a Windows CNG KSP or
an OpenSSL 3 provider, through .NET's `RSA`, `ECDsa` and `ECDiffieHellman` alone. A stored identifier holds a store's
configured name and the key's own name, and the provider creates, lists, retags and destroys no key and holds no
post-quantum row.**

1. **A remote key provider is the seam, not a local key type.** A key in a store is a `RemoteRsaSecretKey` or a
   `RemoteEccSecretKey`: it holds the public half, signs, decrypts or agrees only as its row says, and has every result
   verified locally (ADR-1575). A local key type that held a handle would break ADR-1701, which has every key export a
   fresh object and keep none between operations; would have no PKCS#8 for the protector of
   [ADR-1540](1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md)
   to hold; and would repeat ADR-1575's checks, ADR-1578's proof and ADR-1599's telemetry for a second key family.
2. **One provider, one package, two kinds of store.** The package is `NCode.Secrets.KeyRing`, the provider's name is
   `key-ring` (`RemoteKeyProviderNames.KeyRing`, added to `NCode.Secrets.Abstractions`), and the provider uses
   CNG on Windows and OpenSSL providers on Linux. A host that runs on both names the same store in its configuration
   for each platform, with that platform's provider, and keeps one stored reference as long as it provisions the key
   under the same name on both. The package references the
   contracts package and the packages the other providers take, no service SDK, so `build/NCode.Secrets.Boundary.targets`
   gains no line (ADR-1594), and it sets `IsAotCompatible` and `EnableConfigurationBindingGenerator`. macOS and every
   other platform have no store: a store configured there fails the options validator when the host starts (decision 9).
   The name is the key ring: the operating system's key stores taken together, each named in the configuration as a
   `<store>`; the record's title names what the provider reaches.
3. **A stored identifier is `<store>/<key>`, and the reference is `key-ring:<store>/<key>`.** `<store>` is the name
   of a store in the options and follows `RemoteKeyReference.IsValidProviderName`'s rule; `<key>` is the key's own name,
   1 to 256 characters with no control character, `/` or `\`, and not `.` or `..`. The provider splits at the first
   `/`. A store's options hold what the stored identifier must not:
   - **Windows.** `Provider` is the KSP's name, such as `Microsoft Platform Crypto Provider`, and `<key>` is the CNG key
     name. The key is opened with `CngKeyOpenOptions.Silent`, so a service never shows a prompt, and with
     `MachineKey` when the store's option says so.
   - **Linux.** `Provider` is the OpenSSL provider's name, such as `tpm2` or `pkcs11`, and `KeyUriTemplate` is the
     provider's key URI with one `{key}`, such as `handle:{key}` or `pkcs11:token=hsm;object={key};type=private`. The
     provider percent-encodes `<key>` as one URI component, so it can't add an attribute. `PublicKeyUriTemplate`
     names the public key's URI for a provider whose private-key object doesn't export its public half to .NET, as
     `pkcs11-provider`'s doesn't for an elliptic-curve key (`type=public`); without it, the public half is read from
     the private key's handle.
   - **No secret anywhere.** The identifier and the options hold no PIN and no authorization value. The options
     validator refuses a template that holds `pin-value`, in any letter case; a PIN reaches the provider through
     `pin-source=file:` or `pin-source=env:` in the template, or through the module's own login. A TPM key that has an
     authorization value is out of reach of this record, since .NET passes no password callback.
   - **The stored identifier never names a provider to load.** The store name picks the options, so whoever can write a
     stored reference can pick only a store the operator configured; ADR-1575 decision 5 stores the reference
     unencrypted, and .NET requires a trusted provider name and URI.
4. **Rows are the vocabulary .NET can express; the proof tells what a key's device serves.** The source describes the
   provider with `CreatesKeys` set to `false` and these rows: `RS256`, `RS384` and `RS512`, and `PS256`, `PS384` and
   `PS512`, on RSA keys of 2048, 3072 and 4096 bits; `ES256` on `P-256`, `ES384` on `P-384` and `ES512` on `P-521`;
   `RSA-OAEP` and `RSA-OAEP-256` on the three RSA sizes; and `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A192KW` and
   `ECDH-ES+A256KW` on the three curves. A signing row names its digest and `IsDerEncodedSignature` is `false`, since
   `SignHash` of `RSACng`, `ECDsaCng`, `RSAOpenSsl` and `ECDsaOpenSsl` returns `r‖s`. A device serves a subset: the
   operator provisions only the keys the device holds, and a key whose device refuses its row's operation, such as a TPM
   that refuses `PS512` or the hash of an `ES384` signature, throws a `CryptographicException`, which ADR-1578
   decision 3 turns into `RemoteKeyRefusedException` when a host proves the key before it binds or loads it.
   No row is per device, since a row selects by provider, algorithm, key type, size and curve alone.
5. **Each member.**
   - `GetPublicKeyAsync` opens the key for the row's kind, checks the key's type, size and curve (and on CNG that an
     ECDSA key is used for signing and an ECDH key for agreement) and writes `ExportSubjectPublicKeyInfo()`.
   - `SignAsync` receives the digest the key computes (ADR-1568 decision 11) and calls `SignHash` with the row's hash
     and, for a `PS` row, `RSASignaturePadding.Pss`; `DecryptAsync` calls `RSA.TryDecrypt` with
     `RSAEncryptionPadding.OaepSHA1` or `OaepSHA256` into the caller's buffer; `DeriveSharedSecretAsync` imports the
     peer's `SubjectPublicKeyInfo` and calls `DeriveRawSecretAgreement`, whose result is raw `Z`.
   - `DecapsulateAsync` throws `NotSupportedException`, as no row selects it (ADR-1604 decision 6).
   - `CreateKeyAsync`, `ListKeysAsync` and `RetagKeyAsync` throw `InvalidOperationException`, as a provider that
     creates no keys does (ADR-1568 decisions 6 and 7), since .NET has no key generation in an OpenSSL provider and
     neither store has tags. `IsInLocation` returns `false`.
   - `DestroyKeyAsync` throws `InvalidOperationException`: "The key-ring provider destroys no keys: the operator
     who provisioned a key removes it." A `CngKey.Delete`, a TPM evict and a PKCS#11 destroy are all final, which
     ADR-1577 decision 4's recoverable destruction can't be, and the keys are the operator's, shared with other
     software on the device. This amends ADR-1568 decision 7: destroying a key by its identifier works in a provider that
     destroys keys, and a provider that creates none may refuse it, as `ExampleKmsProvider` in the write-a-provider guide
     does. No sweep reaches this provider's keys: a consumer that lists keys asks the descriptor catalog first and
     leaves out a provider that creates none (ADR-1568 decision 7).
6. **Open keys are pooled, gated per store and never disposed before the provider is.** The provider keeps, for each
   store, key and .NET type (`RSA`, `ECDsa` or `ECDiffieHellman`), a pool of up to `MaxConcurrency` opened objects, each
   leased to one call at a time (ADR-1702). A store has a gate of `MaxConcurrency` permits, 1 by default, which suits a
   TPM and is the value an HSM's operator raises. A call waits for a permit with `WaitAsync(cancellationToken)`, runs the
   blocking .NET call on the thread pool through `Task.Run`, and releases the permit in a `finally`, so the caller's
   thread is never blocked; cancellation is honored while the call waits and before it starts, and a started call isn't
   interrupted. An object is disposed only when the provider is, never after a failure, because disposing one
   `pkcs11-provider` key finalizes the module under every other open key. An object holds a handle to a non-exportable
   key and no private material, so ADR-1701's reason for keeping none doesn't apply, and a key replaced in place at the
   device keeps its old object until the host restarts: an operator rotates by provisioning a key under another name.
   The open objects therefore add up with the keys a host uses, up to `MaxConcurrency` for each key's public half and
   as many for the whole key, and stay until the provider is disposed: nothing caps or evicts them, since evicting one
   would dispose it.
7. **The opener is the package's public seam**, as ADR-1569 decision 2 makes a service's client. `IKeyRingKeyOpener`
   opens a key's `RSA`, `ECDsa` or `ECDiffieHellman` for a store's options and a key name, and
   `DefaultKeyRingKeyOpener` does it through CNG on Windows and OpenSSL providers on Linux. The registration adds it
   with `TryAddSingleton`, so a host registers its own to supply a PIN its own way, such as through
   `CngKey.SetProperty` or a `pin-source` file it writes.
8. **Options and registration.** `KeyRingRemoteKeyProviderOptions` binds from
   `SecretProtection:RemoteKeyProviders:KeyRing` and holds `Stores`, a map from a store's name to its `Provider`,
   `KeyUriTemplate`, `PublicKeyUriTemplate`, `MachineKey` and `MaxConcurrency`. `AddKeyRingRemoteKeyProvider` and
   `AddKeyRingRemoteKeyProviderIfConfigured` extend `IServiceBuilder<SecretsLibrary>` as ADR-1568 decision 13 says,
   bind through a binder of the package's own that calls `ConfigurationBinder.Bind` with `ErrorOnUnknownConfiguration`
   (ADR-1654 decision 2), and register the validator, the opener, the provider and the source. The validator refuses a
   section without a store, an invalid store name, a store without a `Provider`, a `KeyUriTemplate` that lacks one
   `{key}` or holds `pin-value`, a `MaxConcurrency` below 1, and a setting of the other platform (`KeyUriTemplate` and
   `PublicKeyUriTemplate` on Windows, `MachineKey` on Linux). It reads no key and calls no store.
9. **Platform.** The CNG code is `[SupportedOSPlatform("windows")]` and the OpenSSL code
   `[SupportedOSPlatform("linux")]`, each reached through `OperatingSystem.IsWindows()` or `IsLinux()`, so CA1416 is
   satisfied and no call reaches an unsupported API. The validator refuses any store on another platform with a
   message that names the store, so a host never meets `PlatformNotSupportedException` in a request.
10. **Secrets and telemetry.** A plaintext goes straight into the caller's buffer through `TryDecrypt`, and a shared
    secret, which `DeriveRawSecretAgreement` returns in an array, is copied into the caller's buffer and the array is
    zeroed in a `finally` (the convention in `AGENTS.md`). The package adds no telemetry: the catalog's recording
    provider and the resolver already record each call under ADR-1599, tagged with the provider's name `key-ring`,
    the operation, the row's algorithm and the outcome. The wait for a store's gate and the device's time are part of a
    call's duration. No message the provider writes names a key's URI, a template or a PIN, and no tag does.
11. **Tests and CI.** Each key store test runs the provider through the resolver, as the write-a-provider guide's tests
    do, and the provider's own logic is tested on every platform through an opener that holds its keys in memory.
    - Windows: the Microsoft Software KSP, with keys the test creates under a unique name and deletes. No test needs a
      TPM, which a hosted runner isn't promised.
    - The next two bullets land in a later change, with their CI provisioning: until then, no test runs the OpenSSL
      path of `DefaultKeyRingKeyOpener`, and `.github/workflows/ci.yml` names no key store.
    - Linux: SoftHSM2 with `pkcs11-provider` and swtpm with `tpm2-openssl`, installed by the job from the image's
      repositories and provisioned by a script under `build/`, in the `…-resolute` image locally. The provider's
      variables are set in the environment of the test process, as the second Context force requires. A row a store
      can't serve skips through `Assert.SkipUnless` with a reason that names the store and the row, as ADR-1606
      decision 2 has a post-quantum test skip.
    - `RequiredKeyStoresTests` reads `NCODE_SECRETS_REQUIRED_KEY_STORES`, a comma-separated list of `cng-software`,
      `softhsm2` and `swtpm`, fails for each store it names that the machine lacks and for any other name, and skips
      where the variable is unset, as ADR-1606 decision 4 does for algorithms. `.github/workflows/ci.yml` names
      `softhsm2` and `swtpm` for the Linux job and `cng-software` for the Windows job.
    - The AOT smoke application of ADR-1654 decision 5 registers and resolves the provider.

## Options considered

| Option | BCL only, AOT | TPM | HSM | Windows, Linux, macOS | Costs |
| ------ | ------------- | --- | --- | --------------------- | ----- |
| A. Do nothing; hosts write a provider from the guide | Yes | Per host | Per host | Per host | Every host meets the pitfalls of the Context itself |
| B. TPM-only through a TPM software stack | No: native or stale | Yes | No | Varies | A second dependency and one device |
| C. OS key stores through CNG and OpenSSL providers (chosen) | Yes | Yes, where the store serves it | Yes, where a KSP or PKCS#11 module exists | Windows and Linux | Subset by device; Linux EC and ECDH depend on the provider |
| D. PKCS#11 through Pkcs11Interop | No: warns under AOT | Through `tpm2-pkcs11` | Yes | All three | A package and a native library path |

- **A. Do nothing.** Rejected: the contract is documented, but the facts that decide whether a store works are not
  in it: one library context per open, `pkcs11-provider` finalizing under other keys, an elliptic-curve public half
  that a private-key object doesn't export, environment variables that .NET code can't set, and a TPM that serves a
  subset. Each host would learn them again.
- **B. A TPM-only provider.** Rejected. Microsoft.TSS's newest release is 2.1.1, published 2019-06-03, and wolfTPM is
  dual-licensed GPLv3 and commercial, with a C# wrapper that calls its natively built library
  ([NuGet](https://www.nuget.org/packages/Microsoft.TSS),
  [wolfSSL](https://www.wolfssl.com/products/wolftpm/), read 2026-12-21). Both stay on one machine's TPM, and the
  Platform Crypto Provider and `tpm2-openssl` already reach it with no dependency.
- **D. Pkcs11Interop.** Rejected for this package: its newest release, 5.3.0, was published 2025-02-02, it is
  Apache-2.0 and targets .NET Standard 2.0, and an open report
  ([Pkcs11Interop#241](https://github.com/Pkcs11Interop/Pkcs11Interop/issues/241), read 2026-12-21) shows `IL3050`
  warnings from its `UnmanagedLibrary`, so it would keep the package off `IsAotCompatible` (ADR-1654 decision 4) and add
  a line to the allowed-package list (ADR-1594). Its advantage is one path for HSMs on macOS; a later record may add a
  package for it.
- **One provider per platform.** Rejected: the rows, the options and the key reads are the same, and per-platform
  names would make a stored reference name its platform.
- **An identifier that carries the KSP or provider name and a URI**, such as `<KSP>/<key>` or `<provider>/<URI>`.
  Rejected: the reference is stored unencrypted and read from places a less trusted party may write, .NET requires a
  trusted provider name and URI, and a URI can carry `pin-value`.
- **`DestroyKeyAsync` as a no-op, or as a final delete.** Rejected: a no-op leaves a key usable that a caller believes
  destroyed, and a final delete breaks ADR-1577's recoverable destruction on keys the operator shares with other
  software.
- **Opening a key for each call.** Rejected: each open loads an OpenSSL provider into a library context of its own,
  and disposing it finalizes a PKCS#11 module under the other open keys.
- **Post-quantum rows.** Rejected until a hardware store passes the experiment's checks: the TPM refuses them, the
  Microsoft Software KSP is software, and no token was tried.

## Consequences

- A host signs, decrypts and agrees keys held in a TPM or an HSM through the base class library alone, and a
  multi-node host shares keys in a network HSM, which the TPM's machine-bound keys can't give.
- The device decides what works: the guide lists, per store, what the experiment served and what failed, as data
  that CI's tests reproduce once the Linux tests of decision 11 land, and a host proves a key before it binds it.
- Linux elliptic-curve and ECDH keys through `pkcs11-provider` depend on a provider fix or a change to .NET's export
  of an elliptic-curve public half: the plan diagnoses the OAEP and ECDH failures on SoftHSM2 before the guide
  promises them, and the tests skip those rows with a reason until a store serves them.
- ADR-1568 decision 7 reads "destroying a key by its identifier works in a provider that destroys keys";
  `IRemoteKeyProvider.DestroyKeyAsync`'s documentation, the write-a-provider guide and the remote-keys concept page say a
  provider may refuse it with `InvalidOperationException`. ADR-1577 decision 4 holds for every provider that destroys.
- The public API gains one provider package: its options, opener and registration are promises from 1.0.0
  (ADR-1608), so the plan keeps them to what this record names.
- A TPM key with an authorization value, a PIN a host's code supplies through the opener, and a key replaced in
  place at a device are the host's to handle.
- The guide "Use a key ring" and the site's decisions page, API map and metrics catalog gain this package's
  entries in the same change.
- A decision to add post-quantum rows, a macOS store or a PKCS#11 package is a record of its own.
- Smell: a PIN or an authorization value in an identifier, a template or an option; a provider that disposes an open
  key before itself; an `await` without `ConfigureAwait(false)`; a call that blocks the caller's thread; a destroy that
  deletes at a device; or a `{key}` placed outside the template's one component.

## References

- [ADR-1568](1568-a-remote-key-provider-is-described-by-data-and-reads-signs-and-decrypts-by-key-identifier.md): A
  remote key provider is described by data and reads, signs and decrypts by key identifier — amended: decision 7's
  destruction
- [ADR-1569](1569-each-key-management-service-has-a-remote-key-provider-package-whose-client-is-its-public-seam.md): Each
  key management service has a remote-key provider package whose client is its public seam — the opener as the seam
- [ADR-1575](1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md):
  A remote key is an RSA or ECC key that holds its public half, acts only as its row's kind, and has every result
  checked locally — the reference and the remote key
- [ADR-1577](1577-a-remote-key-provider-lists-only-its-configured-locations-keys-retags-a-key-by-its-identifier-and-destroys-keys-recoverably.md):
  A remote key provider lists only its configured location's keys, retags a key by its identifier, and destroys keys
  recoverably — the destruction this provider leaves out
- [ADR-1578](1578-one-resolver-reads-every-remote-key-one-prover-proves-it-and-one-exception-refuses-it.md): One
  resolver reads every remote key, one prover proves it, and one exception refuses it — the proof of a key's device
- [ADR-1594](1594-the-product-carries-ncode-joses-analyzer-rules-banned-api-lists-and-build-guards-as-copies-of-its-own.md):
  The product carries NCode.Jose's analyzer rules, banned-API lists and build guards as copies of its own — the
  allowed-package list
- [ADR-1599](1599-remote-key-calls-are-traced-and-measured-through-one-static-activity-source-and-meter-and-no-secret-reaches-telemetry.md):
  Remote key calls are traced and measured through one static activity source and meter, and no secret reaches
  telemetry — the telemetry the provider inherits
- [ADR-1604](1604-a-remote-key-is-also-an-ml-dsa-slh-dsa-or-ml-kem-key-and-an-ml-kem-key-decapsulates-through-an-operation-of-its-own.md):
  A remote key is also an ML-DSA, SLH-DSA or ML-KEM key, and an ML-KEM key decapsulates through an operation of its
  own — the post-quantum rows this record leaves out
- [ADR-1606](1606-a-test-is-skipped-where-the-platform-lacks-what-it-needs-and-ci-requires-each-post-quantum-algorithm-its-runner-has.md):
  A test is skipped where the platform lacks what it needs, and CI requires each post-quantum algorithm its runner has
  — the skips and the required list
- [ADR-1654](1654-every-package-but-the-google-cloud-kms-provider-is-trim-and-aot-compatible-and-configuration-binds-through-the-source-generator.md):
  Every package but the Google Cloud KMS provider is trim and AOT compatible, and configuration binds through the
  source generator — the package's AOT and binding rules
- [ADR-1702](1702-a-public-key-verifies-with-net-objects-it-keeps-in-a-pool-each-used-by-one-caller-at-a-time-and-released-with-the-key.md):
  A public key verifies with .NET objects it keeps in a pool, each used by one caller at a time and released with the
  key — the pool
- [project-template ADR-0155](project-template/0155-dotnet-code-targets-only-lts-releases-and-prose-names-no-dotnet-version.md):
  .NET code targets only LTS releases and prose names no .NET version — the package's target framework
- [docs/site/guides/write-a-remote-key-provider.mdx](../site/guides/write-a-remote-key-provider.mdx) — the provider
  contract's guide
- [`SafeEvpPKeyHandle.OpenKeyFromProvider`](https://learn.microsoft.com/dotnet/api/system.security.cryptography.safeevppkeyhandle.openkeyfromprovider)
  and [`pal_evp_pkey.c`](https://github.com/dotnet/runtime/blob/release/10.0/src/native/libs/System.Security.Cryptography.Native/pal_evp_pkey.c)
  — the open and its library context
- [tpm2-openssl](https://github.com/tpm2-software/tpm2-openssl) and
  [pkcs11-provider](https://github.com/openssl-projects/pkcs11-provider) — the providers
