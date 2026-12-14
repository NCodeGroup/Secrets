// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.Collections;
using NCode.Secrets.Keys;

namespace NCode.Secrets.AotSmoke;

/// <summary>
/// Checks that the symmetric key the configuration lists loaded as the host started, through the source-generated
/// configuration binding.
/// </summary>
internal static class ConfiguredKeyCheck
{
    /// <summary>
    /// Gets the configuration that lists the key: 32 bytes, 0 to 31, in base64url.
    /// </summary>
    public static Dictionary<string, string?> Settings { get; } =
        new()
        {
            ["SecretProtection:Keys:0:KeyId"] = "mac-2027",
            ["SecretProtection:Keys:0:Algorithm"] = "HS256",
            ["SecretProtection:Keys:0:SymmetricKey"] =
                "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
        };

    /// <summary>
    /// Runs the check.
    /// </summary>
    /// <param name="services">The host's services.</param>
    /// <returns><c>true</c> when the key loaded; otherwise, <c>false</c>.</returns>
    public static bool Run(IServiceProvider services)
    {
        var keys = services.GetRequiredService<ISecretKeyCollectionProvider>().Collection;
        return keys.TryGetByKeyId("mac-2027", out var key)
            && key is SymmetricSecretKey { KeySizeBits: 256 };
    }
}
