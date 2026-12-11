// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Secrets.KeyMaterial;

namespace NCode.Secrets.Keys;

/// <summary>
/// Provides a default implementation for the <see cref="SymmetricSecretKey"/> abstraction that holds its key protected
/// in memory.
/// </summary>
internal class DefaultSymmetricSecretKey(
    ISecretKeyMaterialProtector protector,
    KeyMetadata metadata,
    int keySizeBytes,
    ReadOnlyMemory<byte> protectedPrivateKey
) : SymmetricSecretKey
{
    /// <summary>
    /// Gets the protector that unprotects the key when <see cref="ExportPrivateKey{TWriter}"/> is called.
    /// </summary>
    private ISecretKeyMaterialProtector Protector { get; } = protector;

    /// <summary>
    /// Gets the symmetric key as protected bytes.
    /// </summary>
    private ReadOnlyMemory<byte> ProtectedPrivateKey { get; } = protectedPrivateKey;

    /// <inheritdoc />
    public override KeyMetadata Metadata { get; } = metadata;

    /// <inheritdoc />
    public override int KeySizeBits => KeySizeBytes << 3;

    /// <inheritdoc />
    public override int KeySizeBytes { get; } = keySizeBytes;

    /// <inheritdoc />
    public override void ExportPrivateKey<TWriter>(ref TWriter destination) =>
        Protector.Unprotect(ProtectedPrivateKey.Span, ref destination);
}
