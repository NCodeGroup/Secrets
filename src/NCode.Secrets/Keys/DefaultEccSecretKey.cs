// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.KeyMaterial;

namespace NCode.Secrets.Keys;

/// <summary>
/// Provides a default implementation of the <see cref="EccSecretKey"/> abstraction that holds the <c>PKCS#8</c> private
/// key protected in memory.
/// </summary>
/// <remarks>
/// Can be used for either <see cref="ECDsa"/> or <see cref="ECDiffieHellman"/> keys.
/// </remarks>
internal class DefaultEccSecretKey(
    ISecretKeyMaterialProtector protector,
    KeyMetadata metadata,
    string? curveName,
    int curveSizeBits,
    ReadOnlyMemory<byte> protectedPkcs8PrivateKey,
    ReadOnlyMemory<byte>? certificateRawData,
    IReadOnlyList<ReadOnlyMemory<byte>>? issuerCertificatesRawData = null
) : EccSecretKey(metadata, curveName, curveSizeBits, certificateRawData, issuerCertificatesRawData)
{
    /// <summary>
    /// Gets the protector that unprotects the private key when <see cref="ExportECDsa"/> or
    /// <see cref="ExportECDiffieHellman"/> is called.
    /// </summary>
    private ISecretKeyMaterialProtector Protector { get; } = protector;

    /// <summary>
    /// Gets the private key as protected <c>PKCS#8</c> DER.
    /// </summary>
    private ReadOnlyMemory<byte> ProtectedPkcs8PrivateKey { get; } = protectedPkcs8PrivateKey;

    /// <inheritdoc />
    public override bool HasPrivateKey => true;

    /// <inheritdoc />
    public override ECDsa ExportECDsa() =>
        Protector.UnprotectPkcs8PrivateKey(ProtectedPkcs8PrivateKey.Span, ECDsa.Create);

    /// <inheritdoc />
    public override ECDiffieHellman ExportECDiffieHellman() =>
        Protector.UnprotectPkcs8PrivateKey(ProtectedPkcs8PrivateKey.Span, ECDiffieHellman.Create);
}
