// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Secrets.AzureKeyVault.Options;

/// <summary>
/// Contains the options for the Azure Key Vault remote key provider, bound from the <see cref="DefaultSectionName"/>
/// configuration section.
/// </summary>
/// <seealso href="/guides/use-azure-key-vault/"/>
// See ADR-1576.
[PublicAPI]
public sealed class AzureKeyVaultRemoteKeyProviderOptions
{
    /// <summary>
    /// Gets the name of the configuration section the options are bound from.
    /// </summary>
    public const string DefaultSectionName = "SecretProtection:RemoteKeyProviders:AzureKeyVault";

    /// <summary>
    /// Gets or sets the URI of the Key Vault or Managed HSM in which the provider creates and lists keys, such as
    /// <c>https://contoso.vault.azure.net</c>. When it is not set, the provider creates and lists no keys and still
    /// reads, signs with, decrypts with and disables keys in the vault each key identifier names.
    /// </summary>
    public string? VaultUri { get; set; }

    /// <summary>
    /// Gets or sets the prefix of the names of the tags that the provider writes on each key it creates and reads to
    /// list and retag its keys, such as <c>my-app</c> for the tag <c>my-app-deployment</c>: 1 to 32 lowercase letters
    /// and digits in groups separated by single hyphens, beginning with a letter. It names the application that owns
    /// the keys, so no other application's keys in the vault are listed. It is required when <see cref="VaultUri"/>
    /// is set.
    /// </summary>
    public string? TagPrefix { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the keys that the provider creates are protected by a hardware security
    /// module. The default is <see langword="true"/>.
    /// </summary>
    public bool HardwareProtected { get; set; } = true;

    /// <summary>
    /// Gets or sets the number of versions, from 1 to 1000, that one Key Vault key may hold before the provider creates
    /// the next key of a group under a fresh name, such as <c>group-1-h-2</c>, so the disabled versions that Key Vault
    /// keeps stay bounded. The default is 25.
    /// </summary>
    // See ADR-1733.
    public int MaxKeyVersions { get; set; } = 25;

    /// <summary>
    /// Gets or sets the suffixes, each starting with a dot, that the host of a key a wrap or unwrap names must end
    /// with, compared without regard to case, so the deployment's identity is never presented to another endpoint.
    /// When it is empty, the default, the hosts of Key Vault and Managed HSM in the public, China and US government
    /// clouds are allowed: <c>.vault.azure.net</c>, <c>.managedhsm.azure.net</c>, <c>.vault.azure.cn</c>,
    /// <c>.managedhsm.azure.cn</c>, <c>.vault.usgovcloudapi.net</c> and <c>.managedhsm.usgovcloudapi.net</c>. A
    /// configured list replaces the default.
    /// </summary>
    /// <seealso href="/guides/wrap-a-key/"/>
    // See ADR-1745 decision 5 and ADR-1746 decision 3.
    public List<string> AllowedHostSuffixes { get; set; } = [];
}
