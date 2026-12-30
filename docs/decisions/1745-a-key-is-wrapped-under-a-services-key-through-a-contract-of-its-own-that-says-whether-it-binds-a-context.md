# 1745. A key is wrapped under a service's key through a contract of its own that says whether it binds a context

- **Status:** Accepted (amended by 1750)
- **Date:** 2026-12-29
- **Deciders:** NCode Group
- **Amends:** 1568, 1576, 1599

## Context

An application that keeps a key hierarchy wraps its root key under a key that AWS KMS, Azure Key Vault or Google Cloud
KMS holds. NCode.Identity does it in three packages of its own, over this product's public clients, which ADR-1746
makes internal. Wrapping isn't decryption: it uses a symmetric key where the service has one, binds a context to the
result, names its key on each call rather than through a descriptor's row, and may reach the key through an identity
its holder grants (ADR-1744 decision 4).

## Decision

**`IRemoteKeyWrapper` wraps and unwraps a caller's key under a key that a cloud service holds, named on each call,
binds the caller's context where the service can and says where it can't, and shares no type with decryption.**

1. **The contract.** `IRemoteKeyWrapper : IRemoteKeyService` (ADR-1744) has `BindsContext`,
   `WrapAsync(RemoteKeyWrapRequest, ReadOnlyMemory<byte> key, IBufferWriter<byte> ciphertext, CancellationToken)`,
   which returns a sealed `RemoteKeyWrapResult` with `KeyId`, and `UnwrapAsync(RemoteKeyWrapRequest,
   ReadOnlyMemory<byte> ciphertext, IBufferWriter<byte> key, CancellationToken)`. The sealed `RemoteKeyWrapRequest`
   holds a required `KeyId`, an `Access`, a required `Label` and a `Context`. Both directions take it, since an unwrap
   names the same key, access, label and context as its wrap.
2. **The key is named on each call.** `RemoteKeyWrapResult.KeyId` is the identifier that unwraps the result without
   any configuration: the key's ARN for AWS KMS, the key version's identifier for Azure Key Vault, and the crypto key
   version's name for Google Cloud KMS. A wrapper reads no location setting.
3. **Context.** AWS KMS stores the context under the label in the request's encryption context, and Google Cloud KMS
   takes it as additional authenticated data. Azure Key Vault's `RSA-OAEP-256` binds none: its `BindsContext` is
   `false`, it ignores the label and the context, and a caller that needs a bound context checks `BindsContext` first.
4. **Access.** For a request with an access, AWS KMS assumes the IAM role the identity names, with the binding as the
   external ID and the session name as the role session's name, and throws `ArgumentException`, making no call, for
   an access with no binding, so no role is assumed without the external ID that ties it to its owner. Google Cloud
   KMS impersonates the service account the identity names, and Azure Key Vault requests tokens for the directory the
   identity names; both ignore the binding. A client is cached per access: an identity that never works leaves
   nothing cached, a transient failure doesn't discard a working client, and a client unused for a day expires. Every
   operation of ADR-1744 that takes an access reaches the key this way.
5. **Service rules.** AWS KMS and Google Cloud KMS wrap with a symmetric key, through `Encrypt` and `Decrypt`. Azure
   Key Vault wraps with `RSA-OAEP-256`, through `wrapKey` and `unwrapKey`, and refuses an RSA key under 3072 bits. It
   also refuses a key whose host doesn't end with a suffix of `AllowedHostSuffixes` (ADR-1746 decision 3), however
   the key was named.
6. **Failures.** Only a ciphertext or a context that the service rejects is a `CryptographicException`. A response
   that fails an integrity check, or names another key than the request, is an `IOException`. Every other failure
   propagates unchanged, so an outage is never read as a wrong key. A failed unwrap doesn't advance the caller's
   writer. A wrapper calls its service through the same internal code as the service's other contracts, Google Cloud
   KMS's retry of a damaged request included.
7. **Registration.** `AddAwsKmsRemoteKeyWrapper`, `AddAzureKeyVaultRemoteKeyWrapper` and
   `AddGoogleCloudKmsRemoteKeyWrapper` extend `IServiceBuilder<SecretsLibrary>` apart from the provider's
   registration, so a host that only signs registers no wrapper. The key ring has no wrapper. A name registered twice
   fails when the catalog is built, and no client is created before the first call.
8. **Telemetry.** Wrapping and unwrapping are recorded as the operations `wrap_key` and `unwrap_key` of ADR-1599's
   counter, histogram and span, tagged with the service's name and the outcome, and with no key identifier, label,
   context or algorithm.
9. **Permissions.** A host's identity that wraps needs `kms:Encrypt` and `kms:Decrypt` on AWS KMS, the `wrapKey` and
   `unwrapKey` key permissions on Azure Key Vault, and `cloudkms.cryptoKeyVersions.useToEncrypt` and
   `cloudkms.cryptoKeyVersions.useToDecrypt` on Google Cloud KMS. An access also needs the host's right to take on the
   identity, such as `sts:AssumeRole` on the role or `iam.serviceAccounts.getAccessToken` on the service account.

This amends ADR-1568 decision 13, which registers a service's other contracts, ADR-1576 decision 5, which lists the
permissions of each call, and ADR-1599 decision 2, which lists the operations a call is recorded as.

## Options considered

- **Wrap through `IRemoteKeyDecryptor` and an added encryption.** Rejected: a decryption request names a row that the
  descriptor catalog resolves, and binds no context; a wrapped key names its key alone and needs one.
- **A request type for each direction.** Rejected: an unwrap names the same key, access, label and context as its
  wrap, under a configured key and under a key a tenant names alike, so the two types would hold the same members.
- **Azure Key Vault throws for a context.** Rejected: a caller whose design accepts an unbound context couldn't use
  Azure Key Vault at all; `BindsContext` lets each caller decide.
- **A contract of its own, with one request type (chosen).**

## Consequences

- NCode.Identity implements its own key wrapper over `IRemoteKeyWrapper`, for both its configured key and a key a
  tenant names, and its three wrapping packages can go.
- A host that wraps registers a wrapper and grants its identity the wrapping permissions; one that only signs does
  neither.
- Smell: a wrapper that reads a location setting, binds a context in Azure Key Vault, reports an outage as a
  `CryptographicException`, or records a key identifier.

## References

- ADR-1568, ADR-1576 and ADR-1599, which this record amends
- ADR-1744 and ADR-1746
- [#262](https://github.com/NCodeGroup/Secrets/issues/262), which builds the wrappers, and NCodeGroup/Identity ADR-1260,
  the wrapping it replaces
