// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Tests.Site;

// begin-snippet: SiteOtpSeedKeyTypeDescriptor
// The descriptor that registers the key type: it validates, generates and reads back an otp-seed key.
public sealed class OtpSeedKeyTypeDescriptor(ISecretKeyMaterialProtector protector)
    : SecretKeyTypeDescriptor
{
    public const string OtpSeed = "otp-seed";

    private const int SeedSizeBytes = 20;

    private ISecretKeyMaterialProtector Protector { get; } = protector;

    public override string KeyType => OtpSeed;

    public override Type KeyClrType => typeof(OtpSeedKey);

    public override string? ValidateGeneration(SecretKeyGenerationParameters parameters) =>
        RejectCurveIfPresent(parameters)
        ?? (parameters.KeySizeBits == SeedSizeBytes * 8 ? null : "An otp-seed key is 160 bits.");

    public override GeneratedSecretKeyMaterial GenerateKeyMaterial<TWriter>(
        SecretKeyGenerationParameters parameters,
        ref TWriter keyMaterial
    )
    {
        var span = keyMaterial.GetSpan(SeedSizeBytes);
        RandomNumberGenerator.Fill(span[..SeedSizeBytes]);
        keyMaterial.Advance(SeedSizeBytes);
        return new GeneratedSecretKeyMaterial
        {
            KeySizeBits = SeedSizeBytes * 8,
            SecretEncoding = SecretEncodings.SymmetricRaw,
            SecretMaterial = null,
            PublicKey = null,
        };
    }

    public override SecretKey DeserializeKeyMaterial(
        KeyMetadata metadata,
        string secretEncoding,
        ReadOnlySpan<byte> keyMaterial
    )
    {
        if (secretEncoding != SecretEncodings.SymmetricRaw)
            throw new InvalidOperationException(
                $"An otp-seed key is stored as '{SecretEncodings.SymmetricRaw}', not '{secretEncoding}'."
            );

        var protectedSeed = Protector.Protect(keyMaterial);
        return new OtpSeedKey(Protector, metadata, keyMaterial.Length, protectedSeed);
    }
}
// end-snippet
