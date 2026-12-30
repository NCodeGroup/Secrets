# 1746. The provider packages' vendor types are internal, and each service has one configuration section for every role

- **Status:** Accepted (amended by 1750)
- **Date:** 2026-12-29
- **Deciders:** NCode Group
- **Amends:** 1569, 1710

## Context

ADR-1569 decision 2 makes each service's client, its configuration and its key identifier parsers public in the
provider package, so code outside the product can make its own calls; ADR-1710 decision 7 does the same for the key
ring's opener. NCode.Jose uses none of them, and NCode.Identity uses them only for the wrapping that ADR-1745 takes
over. Each public type is a promise until the next major version (ADR-1608). Each provider reads
`SecretProtection:RemoteKeyProviders:<Vendor>`, and in 2.0 a service has more than one role: its key contracts
(ADR-1744) and its wrapper (ADR-1745).

## Decision

**The vendor types become internal, the contracts answer what a caller still needs, and each service keeps one
configuration section and one options class that every role reads.**

1. **Internal.** These become `internal`, and the tests reach them through `InternalsVisibleTo`:

   | Package | Types |
   |---|---|
   | `NCode.Secrets.AwsKms` | `AwsKmsKeyArn`, `AwsKmsClientConfiguration`, `IAwsKmsClientFactory`, `DefaultAwsKmsClientFactory` |
   | `NCode.Secrets.AzureKeyVault` | `AzureKeyVaultKeyId`, `AzureDirectoryClients`, `IAzureKeyVaultClientFactory`, `DefaultAzureKeyVaultClientFactory` |
   | `NCode.Secrets.GoogleCloudKms` | `GoogleCloudKmsKeyName`, `GoogleCloudKmsChecksum`, `IGoogleCloudKmsClientFactory`, `DefaultGoogleCloudKmsClientFactory` |
   | `NCode.Secrets.KeyRing` | `IKeyRingKeyOpener`, `DefaultKeyRingKeyOpener` |

   A caller that checked an identifier with a parser calls `TryValidateKeyId`, `TryValidateIdentity` or
   `TryGetLocation` (ADR-1744 decision 5), and one that called a service through a client uses a contract. A host no
   longer replaces a client factory.
2. **Public.** Each package's `DefaultRegistration` and its options classes stay public:
   `AwsKmsRemoteKeyProviderOptions`, `AzureKeyVaultRemoteKeyProviderOptions`, `GoogleCloudKmsRemoteKeyProviderOptions`,
   `KeyRingRemoteKeyProviderOptions` and `KeyRingStoreOptions`. A host that keeps keys in some regions alone
   post-configures `AllowedRegions` or `AllowedLocations`, as NCode.Identity's residency setup does.
3. **One section per service.** `SecretProtection:RemoteKeyProviders:<Vendor>` (`AwsKms`, `AzureKeyVault`,
   `GoogleCloudKms`, `KeyRing`) binds the service's one options class, which every role's registration reads, so a
   setting is written once however many roles a host registers. The location, tag, protection and destruction
   settings are management's (ADR-1744 decision 3), and a role that doesn't use a setting ignores it. A setting only
   wrapping uses joins the same class: `AzureKeyVaultRemoteKeyProviderOptions.AllowedHostSuffixes`, whose default is
   the Key Vault and Managed HSM domains of the public, China and US government clouds, and which a configured list
   replaces. The section and class names keep `RemoteKeyProvider`, since deployed configuration names them.

This amends ADR-1569 decision 2 and ADR-1710 decision 7, which made those types the packages' public seam.

## Options considered

- **Keep the vendor types public.** Rejected: no product of NCode Group needs them once wrapping is a contract, and
  each one would hold its shape through the whole of 2.x.
- **A section per role, such as `SecretProtection:RemoteKeyWrappers:<Vendor>`.** Rejected: a host that signs and
  wraps with one service would write the same settings twice, and the two could disagree.
- **Rename the options to `<Vendor>RemoteKeyServiceOptions`.** Rejected: every deployed configuration and every host
  that configures the options in code would change for a name alone.
- **Internal vendor types and one section per service (chosen).**

## Consequences

- NCode.Identity's own AWS KMS and Azure Key Vault packages, which use the vendor types, stop compiling against 2.0
  and go once it wraps through ADR-1745's contract.
- A change to a vendor's SDK, such as a new client type, changes no public type of NCode.Secrets.
- Smell: a public type in a provider package other than its `DefaultRegistration` and options classes, or a second
  configuration section for one service.

## References

- ADR-1569 and ADR-1710, which this record amends
- ADR-1608, ADR-1744 and ADR-1745
