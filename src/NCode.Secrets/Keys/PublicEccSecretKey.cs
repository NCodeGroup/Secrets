// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;

namespace NCode.Secrets.Keys;

/// <summary>
/// Provides an <see cref="EccSecretKey"/> that holds only the <b>public</b> half of an elliptic-curve key (as a
/// <c>SubjectPublicKeyInfo</c>). It can verify <c>ECDSA</c> signatures but not produce them or derive shared secrets;
/// it holds a key that a host only verifies signatures with, such as a partner's public key. The public key is not
/// secret, so it is stored unprotected.
/// </summary>
internal sealed class PublicEccSecretKey(
    KeyMetadata metadata,
    string? curveName,
    int curveSizeBits,
    ReadOnlyMemory<byte> subjectPublicKeyInfo,
    ReadOnlyMemory<byte>? certificateRawData
) : EccSecretKey(metadata, curveName, curveSizeBits, certificateRawData)
{
    /// <summary>
    /// Gets the <c>SubjectPublicKeyInfo</c> DER of the public key, which is not secret and is stored unprotected.
    /// </summary>
    private ReadOnlyMemory<byte> SubjectPublicKeyInfo { get; } = subjectPublicKeyInfo;

    /// <inheritdoc />
    public override bool HasPrivateKey => false;

    /// <inheritdoc />
    public override ECDsa ExportECDsa()
    {
        var ecdsa = ECDsa.Create();
        try
        {
            ecdsa.ImportSubjectPublicKeyInfo(SubjectPublicKeyInfo.Span, out _);
            return ecdsa;
        }
        catch
        {
            ecdsa.Dispose();
            throw;
        }
    }

    /// <inheritdoc />
    public override ECDiffieHellman ExportECDiffieHellman()
    {
        var ecDiffieHellman = ECDiffieHellman.Create();
        try
        {
            ecDiffieHellman.ImportSubjectPublicKeyInfo(SubjectPublicKeyInfo.Span, out _);
            return ecDiffieHellman;
        }
        catch
        {
            ecDiffieHellman.Dispose();
            throw;
        }
    }
}
