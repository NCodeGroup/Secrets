// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;

namespace NCode.Secrets.Keys;

/// <summary>
/// Provides an <see cref="RsaSecretKey"/> that holds only the <b>public</b> half of an RSA key (as a
/// <c>SubjectPublicKeyInfo</c>). It can verify signatures and encrypt, but not sign or decrypt; it holds a key that a
/// host only verifies signatures with or encrypts to, such as a partner's public key. The public key is not secret,
/// so it is stored unprotected.
/// </summary>
internal sealed class PublicRsaSecretKey : RsaSecretKey
{
    /// <summary>
    /// Initializes a new instance of the <see cref="PublicRsaSecretKey"/> class.
    /// </summary>
    /// <param name="metadata">The metadata of the key.</param>
    /// <param name="modulusSizeBits">The size of the key's modulus, in bits.</param>
    /// <param name="subjectPublicKeyInfo">The <c>SubjectPublicKeyInfo</c> DER of the public key.</param>
    /// <param name="certificateRawData">The optional DER-encoded certificate of the key, or <see langword="null"/>.</param>
    public PublicRsaSecretKey(
        KeyMetadata metadata,
        int modulusSizeBits,
        ReadOnlyMemory<byte> subjectPublicKeyInfo,
        ReadOnlyMemory<byte>? certificateRawData
    )
        : base(metadata, modulusSizeBits, certificateRawData)
    {
        SubjectPublicKeyInfo = subjectPublicKeyInfo;
        Pool = new PublicKeyPool<RSA>(ExportRSA, Environment.ProcessorCount);
    }

    /// <summary>
    /// Gets the <c>SubjectPublicKeyInfo</c> DER of the public key, which is not secret and is stored unprotected.
    /// </summary>
    private ReadOnlyMemory<byte> SubjectPublicKeyInfo { get; }

    /// <summary>
    /// Gets the pool of the <see cref="RSA"/> objects that <see cref="VerifyData"/> verifies with and
    /// <see cref="Encrypt"/> encrypts with.
    /// </summary>
    // See ADR-1702 decision 2 and ADR-1706 decision 2. The pool serves verification and encryption, which is why this
    // key names it Pool, while the other key kinds only verify and keep theirs in Verifiers.
    internal PublicKeyPool<RSA> Pool { get; }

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

    /// <inheritdoc />
    /// <remarks>
    /// The key verifies with an <see cref="RSA"/> it keeps for later verifications, and imports a new one only when
    /// every one it keeps is in use.
    /// </remarks>
    public override bool VerifyData(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding
    )
    {
        using var lease = Pool.Lease();
        return lease.Value.VerifyData(data, signature, hashAlgorithm, padding);
    }

    /// <inheritdoc />
    /// <remarks>
    /// The key encrypts with an <see cref="RSA"/> it keeps for later encryptions and verifications, and imports a new
    /// one only when every one it keeps is in use.
    /// </remarks>
    public override int Encrypt(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        RSAEncryptionPadding padding
    )
    {
        using var lease = Pool.Lease();
        return lease.Value.Encrypt(data, destination, padding);
    }
}
