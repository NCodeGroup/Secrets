// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.KeyMaterial;

namespace NCode.Secrets.Keys;

// ML-DSA's PKCS#8, SubjectPublicKeyInfo and PEM members are [Experimental] (SYSLIB5006) in .NET 10, but RFC 9881 fixes
// their encoding (NCodeGroup/Jose ADR-1118 and ADR-1590). Each member that calls one suppresses SYSLIB5006 around
// itself; remove the suppressions once .NET drops the attribute.

/// <summary>
/// An <see cref="AkpSecretKey"/> that holds the ML-DSA private key as <c>PKCS#8</c> DER, protected in memory. Can both
/// sign and verify.
/// </summary>
internal sealed class DefaultAkpSecretKey(
    ISecretKeyMaterialProtector protector,
    KeyMetadata metadata,
    MLDsaAlgorithm algorithm,
    ReadOnlyMemory<byte> protectedPkcs8PrivateKey,
    ReadOnlyMemory<byte> publicKey,
    ReadOnlyMemory<byte>? certificateRawData,
    IReadOnlyList<ReadOnlyMemory<byte>>? issuerCertificatesRawData = null
) : AkpSecretKey(metadata, algorithm, publicKey, certificateRawData, issuerCertificatesRawData)
{
    /// <summary>
    /// Gets the protector that unprotects the private key when <see cref="ExportMLDsa"/> is called.
    /// </summary>
    private ISecretKeyMaterialProtector Protector { get; } = protector;

    /// <summary>
    /// Gets the ML-DSA private key as protected <c>PKCS#8</c> DER.
    /// </summary>
    private ReadOnlyMemory<byte> ProtectedPkcs8PrivateKey { get; } = protectedPkcs8PrivateKey;

    /// <inheritdoc />
    public override bool HasPrivateKey => true;

#pragma warning disable SYSLIB5006 // See the note above the type.
    /// <inheritdoc />
    public override MLDsa ExportMLDsa()
    {
        using var lease = Protector.RentUnprotected(ProtectedPkcs8PrivateKey.Span, out var pkcs8);
        return MLDsa.ImportPkcs8PrivateKey(pkcs8);
    }
#pragma warning restore SYSLIB5006
}
