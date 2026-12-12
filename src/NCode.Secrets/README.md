<!-- template:package-header -->
# NCode.Secrets

[![CI](https://github.com/NCodeGroup/Secrets/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Secrets/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FSecrets%2Fmain%2Fsrc%2FNCode.Secrets%2FNCode.Secrets.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Secrets#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-secrets.ncode.io-512BD4)](https://secrets.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Secrets)](https://github.com/NCodeGroup/Secrets/blob/main/LICENSE.txt)
<!-- /template:package-header -->

Post-quantum keys for .NET, in the key model of NCode.Secrets: post-quantum signatures with ML-DSA (FIPS 204) and
SLH-DSA (FIPS 205), and post-quantum key exchange with ML-KEM (FIPS 203), beside RSA, elliptic-curve and symmetric
keys, with their collections, providers and factories, and the resolution of remote keys that a key management service
holds. An ML-DSA key is the `akp` key type of RFC 9964, an ML-KEM key encapsulates a shared secret, an SLH-DSA key
signs with a stateless hash-based signature, and a composite ML-DSA key (RFC 10073) signs with ML-DSA and an RSA,
ECDSA or EdDSA key at once. A key's private material stays encrypted in memory under a key the library makes once per
process, through `ISecretKeyMaterialProtector`; a host replaces it by registering its own before `AddSecretsLibrary()`,
and the package uses no ASP.NET Core Data Protection.

## Registration

`services.AddSecretsLibrary()` registers `ISecretKeyMaterialProtector`, `ISecretKeyFactory`,
`ISecretKeyCollectionFactory`, the secret key collection providers, and the remote-key catalogs and resolver, and
returns `IServiceBuilder<SecretsLibrary>`, which `AddJoseLibrary()` and the remote key providers' registrations, such
as `AddAwsKmsRemoteKeyProvider(configuration)`, extend. Its registrations keep any made before them.

`AddConfiguredSecretKeys(configuration)` on that builder loads the keys a host lists in `SecretProtection:Keys`, each
from a PEM or PKCS#12 file, base64url symmetric material or a remote key reference, into the default
`ISecretKeyCollectionProvider`. They load as the host starts, where an entry the key model refuses fails the start, and
reload on each change of the configuration.

## Related Packages

- `NCode.Secrets.Abstractions` holds the contracts this package implements.

## Documentation

- [NCode.Secrets](https://github.com/NCodeGroup/Secrets#readme), the product's overview.
- [Post-quantum keys](https://secrets.ncode.io/concepts/post-quantum-keys/): which post-quantum key fits each job, what
  each costs and where each runs.
- [ADR-1598](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1598-keys-listed-in-configuration-load-as-the-host-starts-and-reload-on-change-and-an-entry-the-model-refuses-fails-the-load.md):
  keys listed in configuration load as the host starts and reload on change, and an entry the model refuses fails the
  load.
- [ADR-1582](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1582-a-generated-key-returns-its-public-half-beside-it-and-only-material-without-a-secret-is-stored-unencrypted.md):
  a generated key returns its public half beside it, and only material without a secret is stored unencrypted.
- [ADR-1578](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1578-one-resolver-reads-every-remote-key-one-prover-proves-it-and-one-exception-refuses-it.md):
  one resolver reads every remote key, one prover proves it, and one exception refuses it.
- [ADR-1579](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1579-a-key-signs-and-encrypts-only-in-its-active-window-and-verifies-and-decrypts-only-in-its-validity-window.md):
  a key signs and encrypts only in its active window, and verifies and decrypts only in its validity window.
- [ADR-1595](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1595-every-asymmetric-key-says-whether-it-holds-its-private-half-and-a-collections-current-key-is-the-active-match-that-activated-last.md):
  every asymmetric key says whether it holds its private half, and a collection's current key is the active match that
  activated last.
- [ADR-1568](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1568-a-remote-key-provider-is-described-by-data-and-reads-signs-and-decrypts-by-key-identifier.md):
  a remote key provider is described by data and reads, signs and decrypts by key identifier.
- [ADR-1604](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1604-a-remote-key-is-also-an-ml-dsa-slh-dsa-or-ml-kem-key-and-an-ml-kem-key-decapsulates-through-an-operation-of-its-own.md):
  a remote key is also an ML-DSA, SLH-DSA or ML-KEM key, and an ML-KEM key decapsulates through an operation of its own.
- [ADR-1540](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1540-a-secret-keys-private-material-stays-encrypted-in-memory-under-a-per-process-aes-gcm-key-behind-the-key-models-seam.md):
  a secret key's private material stays encrypted in memory under a per-process AES-GCM key behind the key model's seam.
- [NCodeGroup/Jose ADR-1592](https://github.com/NCodeGroup/Jose/blob/v0.8.1/docs/decisions/1592-the-key-model-is-the-product-ncode-secrets-in-a-repository-of-its-own-and-a-keys-json-web-key-form-is-ncode-joses.md):
  the key model is the product NCode.Secrets in a repository of its own, and a key's JSON Web Key form is NCode.Jose's.
- NCode.Secrets is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([project-template ADR-0015](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/project-template/0015-a-pre-release-project-describes-the-product-as-it-is.md)).
