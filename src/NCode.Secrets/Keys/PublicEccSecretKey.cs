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
internal sealed class PublicEccSecretKey : EccSecretKey
{
    /// <summary>
    /// Initializes a new instance of the <see cref="PublicEccSecretKey"/> class.
    /// </summary>
    /// <param name="metadata">The metadata of the key.</param>
    /// <param name="curveName">The <c>JWK</c> <c>crv</c> name of the key's curve, or <see langword="null"/> when the
    /// catalog does not know the curve.</param>
    /// <param name="curveSizeBits">The size of the key's curve, in bits.</param>
    /// <param name="subjectPublicKeyInfo">The <c>SubjectPublicKeyInfo</c> DER of the public key.</param>
    /// <param name="certificateRawData">The optional DER-encoded certificate of the key, or <see langword="null"/>.</param>
    public PublicEccSecretKey(
        KeyMetadata metadata,
        string? curveName,
        int curveSizeBits,
        ReadOnlyMemory<byte> subjectPublicKeyInfo,
        ReadOnlyMemory<byte>? certificateRawData
    )
        : base(metadata, curveName, curveSizeBits, certificateRawData)
    {
        SubjectPublicKeyInfo = subjectPublicKeyInfo;
        Verifiers = new PublicKeyPool<ECDsa>(ExportECDsa, Environment.ProcessorCount);
    }

    /// <summary>
    /// Gets the <c>SubjectPublicKeyInfo</c> DER of the public key, which is not secret and is stored unprotected.
    /// </summary>
    private ReadOnlyMemory<byte> SubjectPublicKeyInfo { get; }

    /// <summary>
    /// Gets the pool of the <see cref="ECDsa"/> objects that <see cref="VerifyData"/> verifies with.
    /// </summary>
    // See ADR-1701 decision 2.
    internal PublicKeyPool<ECDsa> Verifiers { get; }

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

    /// <inheritdoc />
    /// <remarks>
    /// The key verifies with an <see cref="ECDsa"/> it keeps for later verifications, and imports a new one only when
    /// every one it keeps is in use.
    /// </remarks>
    public override bool VerifyData(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        HashAlgorithmName hashAlgorithm
    )
    {
        var verifier = Verifiers.Rent();
        try
        {
            return verifier.VerifyData(data, signature, hashAlgorithm);
        }
        finally
        {
            Verifiers.Return(verifier);
        }
    }
}
