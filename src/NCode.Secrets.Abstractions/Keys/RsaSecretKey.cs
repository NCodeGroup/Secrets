// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using JetBrains.Annotations;

namespace NCode.Secrets.Keys;

/// <summary>
/// Represents an <see cref="AsymmetricSecretKey"/> implementation using <c>RSA</c> cryptographic keys.
/// </summary>
/// <seealso href="/concepts/keys/"/>
[PublicAPI]
public abstract class RsaSecretKey(
    KeyMetadata metadata,
    int modulusSizeBits,
    ReadOnlyMemory<byte>? certificateRawData,
    IReadOnlyList<ReadOnlyMemory<byte>>? issuerCertificatesRawData = null
) : AsymmetricSecretKey(metadata, modulusSizeBits, certificateRawData, issuerCertificatesRawData)
{
    /// <summary>
    /// OID for <c>RSA</c> public key cryptography.
    /// </summary>
    public const string Oid = "1.2.840.113549.1.1.1";

    /// <inheritdoc />
    public override string KeyType => SecretKeyTypes.Rsa;

    /// <summary>
    /// Creates an <see cref="RSA"/> instance from this key's material. A private key yields an instance with its
    /// private half; a public-only key yields one with only its public half. The caller owns the returned instance
    /// and must dispose it.
    /// </summary>
    /// <returns>The newly created <see cref="RSA"/> instance.</returns>
    public abstract RSA ExportRSA();

    /// <summary>
    /// Verifies that an <c>RSA</c> signature is valid for the data, as
    /// <see cref="RSA.VerifyData(ReadOnlySpan{byte}, ReadOnlySpan{byte}, HashAlgorithmName, RSASignaturePadding)"/>
    /// does.
    /// </summary>
    /// <param name="data">The data that was signed.</param>
    /// <param name="signature">The signature to verify.</param>
    /// <param name="hashAlgorithm">The hash algorithm that hashed the data.</param>
    /// <param name="padding">The padding of the signature, <c>PKCS #1 v1.5</c> or <c>PSS</c>.</param>
    /// <returns><see langword="true"/> when the signature is valid for the data; otherwise,
    /// <see langword="false"/>.</returns>
    /// <remarks>
    /// This implementation exports an <see cref="RSA"/> through <see cref="ExportRSA"/> for each call and disposes it.
    /// A key that holds only its public half reuses the objects it verifies with, so a verification doesn't import the
    /// key again.
    /// </remarks>
    // See ADR-1702 decision 1.
    public virtual bool VerifyData(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding
    )
    {
        using var key = ExportRSA();
        return key.VerifyData(data, signature, hashAlgorithm, padding);
    }

    /// <summary>
    /// Encrypts the data with the key's public half, as
    /// <see cref="RSA.Encrypt(ReadOnlySpan{byte}, Span{byte}, RSAEncryptionPadding)"/> does.
    /// </summary>
    /// <param name="data">The data to encrypt, such as a content encryption key.</param>
    /// <param name="destination">The buffer that receives the encrypted data, at least as long as the key's
    /// modulus.</param>
    /// <param name="padding">The padding of the encryption, <c>PKCS #1 v1.5</c> or <c>OAEP</c>.</param>
    /// <returns>The number of bytes written to <paramref name="destination"/>.</returns>
    /// <remarks>
    /// This implementation exports an <see cref="RSA"/> through <see cref="ExportRSA"/> for each call and disposes it.
    /// A key that holds only its public half encrypts with the objects it verifies with, so an encryption doesn't
    /// import the key again.
    /// </remarks>
    // See ADR-1706 decision 1.
    public virtual int Encrypt(
        ReadOnlySpan<byte> data,
        Span<byte> destination,
        RSAEncryptionPadding padding
    )
    {
        using var key = ExportRSA();
        return key.Encrypt(data, destination, padding);
    }

    /// <inheritdoc />
    public override void ExportSubjectPublicKeyInfo<TWriter>(ref TWriter destination)
    {
        using var key = ExportRSA();
        WriteSubjectPublicKeyInfo(key, ref destination);
    }
}
