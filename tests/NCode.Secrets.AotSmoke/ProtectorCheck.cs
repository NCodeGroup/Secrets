// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.KeyMaterial;

namespace NCode.Secrets.AotSmoke;

/// <summary>
/// Protects material with the protector that keeps every key's private material encrypted in memory, and unprotects it
/// again.
/// </summary>
internal static class ProtectorCheck
{
    /// <summary>
    /// Runs the check.
    /// </summary>
    /// <param name="services">The host's services.</param>
    /// <returns><c>true</c> when the material round-trips; otherwise, <c>false</c>.</returns>
    public static bool Run(IServiceProvider services)
    {
        var protector = services.GetRequiredService<ISecretKeyMaterialProtector>();
        var material = "NCode.Secrets native AOT smoke"u8;
        var protectedMaterial = protector.Protect(material);
        using var lease = protector.RentUnprotected(protectedMaterial.Span, out var unprotected);
        return CryptographicOperations.FixedTimeEquals(unprotected, material);
    }
}
