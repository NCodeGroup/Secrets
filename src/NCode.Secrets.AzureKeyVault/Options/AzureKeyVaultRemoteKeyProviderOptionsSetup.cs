// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;

namespace NCode.Secrets.AzureKeyVault.Options;

/// <summary>
/// Binds the <c>SecretProtection:RemoteKeyProviders:AzureKeyVault</c> section onto
/// <see cref="AzureKeyVaultRemoteKeyProviderOptions"/>. The provider's and the wrapper's registrations add it once
/// between them, so a list in the section is bound once however many roles a host registers.
/// </summary>
/// <param name="configuration">The configuration that holds the section.</param>
// See ADR-1746 decision 3.
internal sealed class AzureKeyVaultRemoteKeyProviderOptionsSetup(IConfiguration configuration)
    : IConfigureOptions<AzureKeyVaultRemoteKeyProviderOptions>
{
    /// <summary>
    /// Gets the configuration that holds the section.
    /// </summary>
    private IConfiguration Configuration { get; } = configuration;

    /// <inheritdoc />
    public void Configure(AzureKeyVaultRemoteKeyProviderOptions options) =>
        AzureKeyVaultRemoteKeyProviderOptionsBinder.Bind(Configuration, options);
}
