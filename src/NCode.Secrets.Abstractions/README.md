<!-- template:package-header -->
# NCode.Secrets.Abstractions

[![CI](https://github.com/NCodeGroup/Secrets/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Secrets/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FSecrets%2Fmain%2Fsrc%2FNCode.Secrets.Abstractions%2FNCode.Secrets.Abstractions.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Secrets.Abstractions#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-secrets.ncode.io-512BD4)](https://secrets.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Secrets)](https://github.com/NCodeGroup/Secrets/blob/main/LICENSE.txt)
<!-- /template:package-header -->

The contracts of the NCode.Secrets key model, which holds post-quantum keys: post-quantum signatures with ML-DSA
(FIPS 204) and SLH-DSA (FIPS 205), and post-quantum key exchange with ML-KEM (FIPS 203), beside RSA, elliptic-curve and
symmetric keys. An `AkpSecretKey` holds an ML-DSA key, the `akp` key type of RFC 9964, an `SlhDsaSecretKey` an SLH-DSA
stateless hash-based signature key, a `CompositeMlDsaSecretKey` a composite ML-DSA key (RFC 10073), which pairs ML-DSA
with RSA, ECDSA or EdDSA, and an `MlKemSecretKey` an ML-KEM key encapsulation key. The package holds `SecretKey` and
its kinds (`RsaSecretKey`, `EccSecretKey`, `SymmetricSecretKey`, `AkpSecretKey`, `MlKemSecretKey`, `SlhDsaSecretKey`,
`CompositeMlDsaSecretKey`), key generation and import parameters, `ISecretKeyFactory`, `ISecretKeyMaterialProtector`,
which protects a key's private material in memory, `ISecretKeyCollection` and its providers, the key type and curve
catalogs (`ISecretKeyTypeCatalog` and `IEccCurveCatalog`), the remote-key contracts (`IRemoteSecretKey`,
`IRemoteKeyProvider`, `IRemoteKeyResolver` and their catalogs), and the `SecretsLibrary` marker.

## Registration

The package holds contracts only and registers nothing: `AddSecretsLibrary()` from `NCode.Secrets` registers
their implementations. A key type a package contributes is an `ISecretKeyTypeDescriptor` it registers.

## Related Packages

- `NCode.Secrets` is the implementation.
- `NCode.Jose.Abstractions` holds a key's JSON Web Key form: the projection of each key type, which reads and writes
  the public key material this package imports and exports.

## Documentation

- [NCode.Secrets](https://github.com/NCodeGroup/Secrets#readme), the product's overview.
- [Write a remote key provider](https://secrets.ncode.io/guides/write-a-remote-key-provider/): reach a key management
  service of your own with one `IRemoteKeyProvider` and one `IRemoteKeyDescriptorSource`.
- [ADR-1575](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md):
  a remote key is an RSA or ECC key that holds its public half, acts only as its row's kind, and has every result
  checked locally.
- [ADR-1604](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1604-a-remote-key-is-also-an-ml-dsa-slh-dsa-or-ml-kem-key-and-an-ml-kem-key-decapsulates-through-an-operation-of-its-own.md):
  a remote key is also an ML-DSA, SLH-DSA or ML-KEM key, and an ML-KEM key decapsulates through an operation of its own.
- [ADR-1579](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1579-a-key-signs-and-encrypts-only-in-its-active-window-and-verifies-and-decrypts-only-in-its-validity-window.md):
  a key signs and encrypts only in its active window, and verifies and decrypts only in its validity window.
- [ADR-1596](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1596-a-protected-key-is-imported-through-the-key-factory-and-its-family-is-read-from-its-pem-label-or-pkcs8-algorithm.md):
  a protected key is imported through the key factory, and its family is read from its PEM label or PKCS#8 algorithm.
- [ADR-1603](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1603-the-key-models-helpers-live-in-ncode-secrets-and-every-await-in-its-packages-takes-configureawait-false.md):
  the package holds the key model's contracts and the rules they define over their own data, and the helpers that act
  on them live in NCode.Secrets.
- [NCodeGroup/Jose ADR-1592](https://github.com/NCodeGroup/Jose/blob/v0.8.1/docs/decisions/1592-the-key-model-is-the-product-ncode-secrets-in-a-repository-of-its-own-and-a-keys-json-web-key-form-is-ncode-joses.md):
  the key model is the product NCode.Secrets in a repository of its own, and a key's JSON Web Key form is NCode.Jose's.
- NCode.Secrets is pre-release: its API and formats change without a deprecation cycle until 1.0.0
  ([project-template ADR-0015](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/project-template/0015-a-pre-release-project-describes-the-product-as-it-is.md)).
