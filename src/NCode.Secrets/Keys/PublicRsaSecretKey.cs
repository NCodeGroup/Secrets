// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;

namespace NCode.Secrets.Keys;

/// <summary>
/// Provides an <see cref="RsaSecretKey"/> that holds only the <b>public</b> half of an RSA key (as a
/// <c>SubjectPublicKeyInfo</c>). It can verify signatures but not produce them; it holds a key that a host only
/// verifies signatures with, such as a partner's public key. The public key is not secret, so it is stored
/// unprotected.
/// </summary>
internal sealed class PublicRsaSecretKey(
    KeyMetadata metadata,
    int modulusSizeBits,
    ReadOnlyMemory<byte> subjectPublicKeyInfo,
    ReadOnlyMemory<byte>? certificateRawData
) : RsaSecretKey(metadata, modulusSizeBits, certificateRawData)
{
    /// <summary>
    /// Gets the <c>SubjectPublicKeyInfo</c> DER of the public key, which is not secret and is stored unprotected.
    /// </summary>
    private ReadOnlyMemory<byte> SubjectPublicKeyInfo { get; } = subjectPublicKeyInfo;

    /// <inheritdoc />
    public override bool HasPrivateKey => false;

    /// <inheritdoc />
    public override RSA ExportRSA()
    {
        var rsa = RSA.Create();
        try
        {
            rsa.ImportSubjectPublicKeyInfo(SubjectPublicKeyInfo.Span, out _);
            return rsa;
        }
        catch
        {
            rsa.Dispose();
            throw;
        }
    }
}
