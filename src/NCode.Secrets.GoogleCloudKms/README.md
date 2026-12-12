<!-- template:package-header -->
# NCode.Secrets.GoogleCloudKms

[![CI](https://github.com/NCodeGroup/Secrets/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Secrets/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FSecrets%2Fmain%2Fsrc%2FNCode.Secrets.GoogleCloudKms%2FNCode.Secrets.GoogleCloudKms.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Secrets.GoogleCloudKms#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-secrets.ncode.io-512BD4)](https://secrets.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Secrets)](https://github.com/NCodeGroup/Secrets/blob/main/LICENSE.txt)
<!-- /template:package-header -->

The opt-in Google Cloud Key Management Service remote key provider for NCode.Secrets. It holds RSA, elliptic-curve,
ML-DSA and SLH-DSA keys in the service, creates them there, signs with them, decrypts content keys with them through
`RSA-OAEP`, `RSA-OAEP-256` and `RSA-OAEP-512`, and destroys them. Cloud KMS agrees no keys, so the provider holds no
`ECDH-ES` key: a host encrypts to a Cloud KMS key with one of its `RSA-OAEP` rows. Credentials come from Application
Default Credentials, never from configuration.

## Registration

`builder.AddGoogleCloudKmsRemoteKeyProvider(configuration)` extends the `IServiceBuilder<SecretsLibrary>` that
`AddSecretsLibrary()` returns and binds the `SecretProtection:RemoteKeyProviders:GoogleCloudKms` section strictly,
validated when the host starts; `AddGoogleCloudKmsRemoteKeyProviderIfConfigured(configuration)` registers it only when
that section exists:

```csharp
var configuration = new ConfigurationBuilder()
    .AddInMemoryCollection(
        new Dictionary<string, string?>
        {
            ["SecretProtection:RemoteKeyProviders:GoogleCloudKms:KeyRing"] =
                "projects/my-project/locations/us-central1/keyRings/my-key-ring",
            ["SecretProtection:RemoteKeyProviders:GoogleCloudKms:LabelPrefix"] = "my-app",
        }
    )
    .Build();
var services = new ServiceCollection();
services.AddSecretsLibrary().AddGoogleCloudKmsRemoteKeyProvider(configuration);
```

`LabelPrefix` names the application that owns the keys and is required when `KeyRing` is set: 1 to 32 lowercase letters
and digits in groups separated by single hyphens, beginning with a letter, such as `my-app`. The provider labels each
crypto key it creates `<LabelPrefix>-group`, `<LabelPrefix>-algorithm` and `<LabelPrefix>-deployment`. It lists only
the crypto keys whose labels carry the prefix, so two applications in one key ring never list each other's keys.
Retagging writes the `<LabelPrefix>-deployment` label on the crypto key of the version that the identifier names,
whether or not that crypto key carries the prefix.

The service's client seam, `IGoogleCloudKmsClientFactory`, and the key name and checksum helpers,
`GoogleCloudKmsKeyName` and `GoogleCloudKmsChecksum`, are public.

## Algorithms

`RS256` and `PS256` sign with RSA keys of 2048, 3072 and 4096 bits, `RS512` and `PS512` with RSA keys of 4096 bits, and
`ES256` and `ES384` with `P-256` and `P-384` keys. `RSA-OAEP` and `RSA-OAEP-256` decrypt content keys with RSA keys of
2048, 3072 and 4096 bits, and `RSA-OAEP-512` with RSA keys of 4096 bits. Cloud KMS agrees no keys. `ML-DSA-44`,
`ML-DSA-65` and `ML-DSA-87` sign with ML-DSA keys of those parameter sets: the service signs the message representative
μ that the key computes, as its `externalMu` digest. `SLH-DSA-SHA2-128s` signs with an SLH-DSA key of that parameter
set: the service signs the whole signing input. Cloud KMS holds these keys as software keys alone, so creating one
throws an `InvalidOperationException` while `HardwareProtected` is `true`.

## Permissions

The host's identity needs only the permissions of the calls it makes: `cloudkms.cryptoKeys.create` and
`cloudkms.cryptoKeyVersions.create` to create a key; `cloudkms.cryptoKeyVersions.get`,
`cloudkms.cryptoKeyVersions.viewPublicKey`, `cloudkms.cryptoKeyVersions.useToSign` and
`cloudkms.cryptoKeyVersions.useToDecrypt` to use one; `cloudkms.cryptoKeyVersions.destroy` to destroy one;
`cloudkms.cryptoKeys.list` and `cloudkms.cryptoKeyVersions.list` to list keys; and `cloudkms.cryptoKeys.get` and
`cloudkms.cryptoKeys.update` to retag one. An ML-DSA or SLH-DSA key needs no other permission.

Grant `cloudkms.cryptoKeyVersions.destroy` and `cloudkms.cryptoKeys.update` on a key ring that holds only the
application's keys: a grant on a key ring reaches every crypto key in it, and one on a project every key in the project,
so the identity could otherwise destroy or retag another application's keys.

## Related Packages

- `NCode.Secrets` resolves the remote keys this package holds.

## Documentation

- [NCode.Secrets](https://github.com/NCodeGroup/Secrets#readme), the product's overview.
- [Use Google Cloud KMS](https://secrets.ncode.io/guides/use-google-cloud-kms/): the provider from adding the package
  to a key that signs, with its options, permissions and algorithms.
- [ADR-1569](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1569-each-key-management-service-has-a-remote-key-provider-package-whose-client-is-its-public-seam.md):
  each key management service has a remote-key provider package whose client is its public seam.
- [ADR-1574](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1574-a-remote-key-provider-names-the-keys-it-creates-under-a-prefix-the-host-configures.md):
  a remote key provider names the keys it creates under a prefix the host configures.
- [ADR-1576](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1576-each-remote-key-provider-creates-its-rows-keys-with-the-matching-usage-and-needs-only-the-permissions-of-its-calls.md):
  each remote key provider creates its rows' keys with the matching usage and needs only the permissions of its calls.
- [ADR-1575](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md):
  a remote key is an RSA or ECC key that holds its public half, acts only as its row's kind, and has every result
  checked locally.
- [ADR-1604](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1604-a-remote-key-is-also-an-ml-dsa-slh-dsa-or-ml-kem-key-and-an-ml-kem-key-decapsulates-through-an-operation-of-its-own.md):
  a remote key is also an ML-DSA, SLH-DSA or ML-KEM key, and an ML-KEM key decapsulates through an operation of its own.
- [ADR-1577](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1577-a-remote-key-provider-lists-only-its-configured-locations-keys-retags-a-key-by-its-identifier-and-destroys-keys-recoverably.md):
  a remote key provider lists only its configured location's keys, retags a key by its identifier, and destroys keys
  recoverably.
- [ADR-1608](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1608-the-public-api-is-stable-from-1-0-0-its-members-that-name-an-experimental-dotnet-type-included.md):
  the public API follows Semantic Versioning from 1.0.0, its members that name an experimental .NET type included.
