// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.AotSmoke;

/// <summary>
/// Generates a P-256 key, whose private material the key keeps encrypted in memory, signs with it, and verifies the
/// signature with a key made from its public half alone.
/// </summary>
internal static class GeneratedKeyCheck
{
    /// <summary>
    /// Runs the check.
    /// </summary>
    /// <param name="services">The host's services.</param>
    /// <returns><c>true</c> when the signature verifies; otherwise, <c>false</c>.</returns>
    public static bool Run(IServiceProvider services)
    {
        var catalog = services.GetRequiredService<ISecretKeyTypeCatalog>();
        var factory = services.GetRequiredService<ISecretKeyFactory>();
        var metadata = new KeyMetadata { KeyId = "signing-2027", Use = SecretKeyUses.Signature };
        var parameters = new SecretKeyGenerationParameters { KeySizeBits = 256, Curve = "P-256" };
        var generated = catalog.GenerateKey(SecretKeyTypes.Ecc, metadata, parameters);
        if (generated is not EccSecretKey { HasPrivateKey: true } signingKey)
        {
            return false;
        }

        var data = "NCode.Secrets native AOT smoke"u8.ToArray();
        byte[] signature;
        using (var signer = signingKey.ExportECDsa())
        {
            signature = signer.SignData(data, HashAlgorithmName.SHA256);
        }

        var publicKeyPem = signingKey.ExportSubjectPublicKeyInfoPem();
        using var publicEcdsa = ECDsa.Create();
        publicEcdsa.ImportFromPem(publicKeyPem);
        var verifyingKey = factory.CreateEccPublicKey(metadata, publicEcdsa);
        using var verifier = verifyingKey.ExportECDsa();
        var valid = verifier.VerifyData(data, signature, HashAlgorithmName.SHA256);
        return valid && !verifyingKey.HasPrivateKey;
    }
}
