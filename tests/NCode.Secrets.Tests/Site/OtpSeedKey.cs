// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Secrets.Tests.Site;

// begin-snippet: SiteOtpSeedKey
// The seed of a one-time password generator (RFC 6238): a key type of its own, its material encrypted in memory.
public sealed class OtpSeedKey(
    ISecretKeyMaterialProtector protector,
    KeyMetadata metadata,
    int keySizeBytes,
    ReadOnlyMemory<byte> protectedSeed
) : SymmetricSecretKey
{
    private ISecretKeyMaterialProtector Protector { get; } = protector;

    private ReadOnlyMemory<byte> ProtectedSeed { get; } = protectedSeed;

    public override string KeyType => OtpSeedKeyTypeDescriptor.OtpSeed;

    public override KeyMetadata Metadata { get; } = metadata;

    public override int KeySizeBits => KeySizeBytes * 8;

    public override int KeySizeBytes { get; } = keySizeBytes;

    // Writes the seed in plaintext into the caller's writer, which the caller clears after use.
    public override void ExportPrivateKey<TWriter>(ref TWriter destination) =>
        Protector.Unprotect(ProtectedSeed.Span, ref destination);
}
// end-snippet
