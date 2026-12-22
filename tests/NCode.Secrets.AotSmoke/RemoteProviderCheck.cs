// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.AotSmoke;

/// <summary>
/// Checks that the AWS KMS, Azure Key Vault and key ring providers resolve, with their options bound from configuration
/// that names no region, no vault and one key store of the platform.
/// </summary>
internal static class RemoteProviderCheck
{
    /// <summary>
    /// Gets the configuration that gives the key ring provider one store of the platform: the Windows Platform Crypto
    /// Provider on Windows, otherwise the OpenSSL <c>tpm2</c> provider with a <c>handle:{key}</c> key URI template.
    /// </summary>
    public static Dictionary<string, string?> KeyRingSettings { get; } =
        OperatingSystem.IsWindows()
            ? new()
            {
                ["SecretProtection:RemoteKeyProviders:KeyRing:Stores:tpm:Provider"] =
                    "Microsoft Platform Crypto Provider",
            }
            : new()
            {
                ["SecretProtection:RemoteKeyProviders:KeyRing:Stores:tpm:Provider"] = "tpm2",
                ["SecretProtection:RemoteKeyProviders:KeyRing:Stores:tpm:KeyUriTemplate"] =
                    "handle:{key}",
            };

    /// <summary>
    /// Runs the check.
    /// </summary>
    /// <param name="services">The host's services.</param>
    /// <returns><c>true</c> when the three providers resolve and no other; otherwise, <c>false</c>.</returns>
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
            RemoteKeyProviderNames.KeyRing,
        ]);
    }
}
