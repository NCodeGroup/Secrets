<!-- template:package-header -->
# NCode.Secrets.AwsKms

[![CI](https://github.com/NCodeGroup/Secrets/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NCodeGroup/Secrets/actions/workflows/ci.yml?query=branch%3Amain) [![Target framework](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fraw.githubusercontent.com%2FNCodeGroup%2FSecrets%2Fmain%2Fsrc%2FNCode.Secrets.AwsKms%2FNCode.Secrets.AwsKms.csproj&query=%2F%2FTargetFramework%20%7C%20%2F%2FTargetFrameworks&label=target&logo=dotnet&color=512BD4)](https://www.nuget.org/packages/NCode.Secrets.AwsKms#supportedframeworks-body-tab) [![Documentation](https://img.shields.io/badge/docs-secrets.ncode.io-512BD4)](https://secrets.ncode.io/) [![License](https://img.shields.io/github/license/NCodeGroup/Secrets)](https://github.com/NCodeGroup/Secrets/blob/main/LICENSE.txt)
<!-- /template:package-header -->

The opt-in AWS Key Management Service remote key provider for NCode.Secrets. It holds RSA, elliptic-curve, ML-DSA and
ML-KEM keys in the service, creates them there, signs, decrypts, agrees and decapsulates with them and destroys them.
Credentials come from the default credential chain of the AWS SDK, never from configuration.

## Registration

`builder.AddAwsKmsRemoteKeyProvider(configuration)` extends the `IServiceBuilder<SecretsLibrary>` that
`AddSecretsLibrary()` returns and binds the `SecretProtection:RemoteKeyProviders:AwsKms` section strictly, validated
when the host starts; `AddAwsKmsRemoteKeyProviderIfConfigured(configuration)` registers it only when that section
exists:

```csharp
var configuration = new ConfigurationBuilder()
    .AddInMemoryCollection(
        new Dictionary<string, string?>
        {
            ["SecretProtection:RemoteKeyProviders:AwsKms:Region"] = "us-west-2",
            ["SecretProtection:RemoteKeyProviders:AwsKms:TagPrefix"] = "my-app",
        }
    )
    .Build();
var services = new ServiceCollection();
services.AddSecretsLibrary().AddAwsKmsRemoteKeyProvider(configuration);
```

`TagPrefix` names the application that owns the keys and is required when `Region` is set: 1 to 32 lowercase letters and
digits in groups separated by single hyphens, beginning with a letter, and not `aws`, such as `my-app`. The provider
tags each key it creates `<TagPrefix>:owner`, `<TagPrefix>:secret`, `<TagPrefix>:algorithm`, `<TagPrefix>:group` and
`<TagPrefix>:deployment`, and describes it as `<TagPrefix> key <secret> of <owner>`. It lists only the keys whose tags
carry the prefix, so two applications in one region never list each other's keys. Retagging writes the
`<TagPrefix>:deployment` tag on the key that the identifier names, whether or not that key carries the prefix.

The service's client seam, `IAwsKmsClientFactory`, and the key ARN parser, `AwsKmsKeyArn`, are public.

## Algorithms

`RS256`, `RS384`, `RS512`, `PS256`, `PS384` and `PS512` sign with RSA keys of 2048, 3072 and 4096 bits, and `ES256`,
`ES384` and `ES512` with `P-256`, `P-384` and `P-521` keys. `RSA-OAEP` and `RSA-OAEP-256` decrypt content keys with RSA
keys of those sizes, and `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A192KW` and `ECDH-ES+A256KW` agree keys with `P-256`,
`P-384` and `P-521` keys. `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` sign with ML-DSA keys of those parameter sets: the
service signs the message representative μ that the key computes, so a signing input may be longer than 4096 bytes.
`ML-KEM-512`, `ML-KEM-768` and `ML-KEM-1024` decapsulate with ML-KEM keys of those parameter sets.

## Permissions

The host's identity needs only the permissions of the calls it makes: `kms:CreateKey` and `kms:TagResource` to create
a key; `kms:GetPublicKey`, `kms:Sign`, `kms:Decrypt`, `kms:DeriveSharedSecret` and, for an ML-KEM key,
`kms:Decapsulate` to use one; `kms:ScheduleKeyDeletion` and `kms:DescribeKey` to destroy one; `kms:ListKeys`,
`kms:ListResourceTags` and `kms:DescribeKey` to list keys; and `kms:TagResource` to retag one. No call needs
`kms:Encapsulate`: an ML-KEM key's public half encapsulates on the host.

Grant `kms:ScheduleKeyDeletion` with an IAM policy condition on the `<TagPrefix>:deployment` resource tag, so the
identity destroys only its own deployment's keys, and limit `kms:TagResource` with conditions on the tags it may write,
since a tag it writes can widen that grant.

## Related Packages

- `NCode.Secrets` resolves the remote keys this package holds.

## Documentation

- [NCode.Secrets](https://github.com/NCodeGroup/Secrets#readme), the product's overview.
- [Use AWS KMS](https://secrets.ncode.io/guides/use-aws-kms/): the provider from adding the package to a key that
  signs, with its options, permissions and algorithms.
- [ADR-1569](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1569-each-key-management-service-has-a-remote-key-provider-package-whose-client-is-its-public-seam.md):
  each key management service has a remote-key provider package whose client is its public seam.
- [ADR-1574](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1574-a-remote-key-provider-names-the-keys-it-creates-under-a-prefix-the-host-configures.md):
  a remote key provider names the keys it creates under a prefix the host configures.
- [ADR-1576](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1576-each-remote-key-provider-creates-its-rows-keys-with-the-matching-usage-and-needs-only-the-permissions-of-its-calls.md):
  each remote key provider creates its rows' keys with the matching usage and needs only the permissions of its calls.
- [ADR-1575](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1575-a-remote-key-is-an-rsa-or-ecc-key-that-holds-its-public-half-acts-only-as-its-rows-kind-and-has-every-result-checked-locally.md):
  a remote key is an RSA or ECC key that holds its public half, acts only as its row's kind, and has every result
  checked locally.
- [ADR-1577](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1577-a-remote-key-provider-lists-only-its-configured-locations-keys-retags-a-key-by-its-identifier-and-destroys-keys-recoverably.md):
  a remote key provider lists only its configured location's keys, retags a key by its identifier, and destroys keys
  recoverably.
- [ADR-1604](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1604-a-remote-key-is-also-an-ml-dsa-slh-dsa-or-ml-kem-key-and-an-ml-kem-key-decapsulates-through-an-operation-of-its-own.md):
  a remote key is also an ML-DSA, SLH-DSA or ML-KEM key, and an ML-KEM key decapsulates through an operation of its own.
- [ADR-1608](https://github.com/NCodeGroup/Secrets/blob/main/docs/decisions/1608-the-public-api-is-stable-from-1-0-0-its-members-that-name-an-experimental-dotnet-type-included.md):
  the public API follows Semantic Versioning from 1.0.0, its members that name an experimental .NET type included.
