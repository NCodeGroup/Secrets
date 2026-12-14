// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.AotSmoke;

/// <summary>
/// Checks that the AWS KMS and Azure Key Vault providers resolve, with their options bound from configuration that
/// names no region and no vault.
/// </summary>
internal static class RemoteProviderCheck
{
    /// <summary>
    /// Runs the check.
    /// </summary>
    /// <param name="services">The host's services.</param>
    /// <returns><c>true</c> when both providers resolve and no other; otherwise, <c>false</c>.</returns>
    public static bool Run(IServiceProvider services)
    {
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var provider in services.GetServices<IRemoteKeyProvider>())
        {
            names.Add(provider.Name);
        }

        return names.SetEquals([
            RemoteKeyProviderNames.AwsKms,
            RemoteKeyProviderNames.AzureKeyVault,
        ]);
    }
}
