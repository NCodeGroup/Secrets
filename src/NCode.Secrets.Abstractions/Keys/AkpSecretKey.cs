// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using JetBrains.Annotations;

namespace NCode.Secrets.Keys;

// ML-DSA's PKCS#8, SubjectPublicKeyInfo and PEM members are [Experimental] (SYSLIB5006) in .NET 10, but RFC 9881 fixes
// their encoding (NCodeGroup/Jose ADR-1118 and ADR-1590). Each member that calls one suppresses SYSLIB5006 around
// itself; remove the suppressions once .NET drops the attribute.

/// <summary>
/// Represents an <c>AKP</c> (Algorithm Key Pair) secret key backing a post-quantum <c>ML-DSA</c> (FIPS 204 / RFC 9964)
/// signature. The key material is the raw public key (always present) and, for a private key, the
/// <see cref="System.Security.Cryptography.MLDsa"/> private key reached through <see cref="ExportMLDsa"/>. AKP keys
/// have no <see cref="AsymmetricAlgorithm"/> representation; their public material is produced as
/// <c>SubjectPublicKeyInfo</c> DER (RFC 9881).
/// </summary>
/// <seealso href="/concepts/keys/"/>
[PublicAPI]
public abstract class AkpSecretKey : AsymmetricSecretKey
{
    /// <summary>
    /// The <see cref="SecretKey.KeyType"/> value for an AKP key.
    /// </summary>
    public const string TypeName = SecretKeyTypes.Akp;

    /// <summary>
    /// Initializes a new AKP key without the certificates of the authorities that issued its certificate.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the key.</param>
    /// <param name="algorithm">The ML-DSA parameter set (<c>ML-DSA-44</c>, <c>ML-DSA-65</c>, or
    /// <c>ML-DSA-87</c>).</param>
    /// <param name="publicKey">The raw ML-DSA public key bytes.</param>
    /// <param name="certificateRawData">The optional DER-encoded certificate bytes, or <see langword="null"/>.</param>
    public AkpSecretKey(
        KeyMetadata metadata,
        MLDsaAlgorithm algorithm,
        ReadOnlyMemory<byte> publicKey,
        ReadOnlyMemory<byte>? certificateRawData
    )
        : this(metadata, algorithm, publicKey, certificateRawData, issuerCertificatesRawData: null)
    { }

    /// <summary>
    /// Initializes a new AKP key with the certificates of the authorities that issued its certificate.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the key.</param>
    /// <param name="algorithm">The ML-DSA parameter set (<c>ML-DSA-44</c>, <c>ML-DSA-65</c>, or
    /// <c>ML-DSA-87</c>).</param>
    /// <param name="publicKey">The raw ML-DSA public key bytes.</param>
    /// <param name="certificateRawData">The optional DER-encoded certificate bytes, or <see langword="null"/>.</param>
    /// <param name="issuerCertificatesRawData">The DER-encoded certificates of the authorities that issued the key's
    /// certificate, such as an intermediate CA's, or <see langword="null"/> for none.</param>
    // See ADR-1620 decision 1: the shipped constructor keeps its signature, and this one carries the issuers.
    protected AkpSecretKey(
        KeyMetadata metadata,
        MLDsaAlgorithm algorithm,
        ReadOnlyMemory<byte> publicKey,
        ReadOnlyMemory<byte>? certificateRawData,
        IReadOnlyList<ReadOnlyMemory<byte>>? issuerCertificatesRawData
    )
        : base(
            metadata,
            algorithm.PublicKeySizeInBytes * 8,
            certificateRawData,
            issuerCertificatesRawData
        )
    {
        Algorithm = algorithm;
        RawPublicKey = publicKey;
    }

    /// <inheritdoc />
    public override string KeyType => TypeName;

    /// <summary>
    /// Gets the ML-DSA parameter set this key uses.
    /// </summary>
    public MLDsaAlgorithm Algorithm { get; }

    /// <summary>
    /// Gets the JOSE <c>alg</c> / JWK <c>alg</c> identifier of the key (for example <c>ML-DSA-65</c>).
    /// </summary>
    public string AlgorithmName => Algorithm.Name;

    /// <summary>
    /// Gets the raw ML-DSA public key as read-only memory (the JWK <c>pub</c> material).
    /// </summary>
    protected ReadOnlyMemory<byte> RawPublicKey { get; }

    /// <summary>
    /// Writes the raw ML-DSA public key bytes to the destination (the JWK <c>pub</c> material).
    /// </summary>
    /// <typeparam name="TWriter">The type of the buffer writer that receives the bytes.</typeparam>
    /// <param name="destination">The buffer writer that receives the raw public key bytes.</param>
    public void ExportPublicKey<TWriter>(ref TWriter destination)
        where TWriter : IBufferWriter<byte>, allows ref struct
    {
        var source = RawPublicKey.Span;
        var span = destination.GetSpan(source.Length);
        source.CopyTo(span);
        destination.Advance(source.Length);
    }

    /// <summary>
    /// Creates an <see cref="MLDsa"/> instance from this key's material. A private key yields a signing instance; a
    /// public-only key yields a verify-only instance. The caller owns the returned instance and must dispose it.
    /// </summary>
    /// <returns>The newly created <see cref="MLDsa"/> instance.</returns>
    public abstract MLDsa ExportMLDsa();

    /// <summary>
    /// Verifies that an ML-DSA signature is valid for the data and the context, as
    /// <see cref="MLDsa.VerifyData(ReadOnlySpan{byte}, ReadOnlySpan{byte}, ReadOnlySpan{byte})"/> does.
    /// </summary>
    /// <param name="data">The data that was signed.</param>
    /// <param name="signature">The signature to verify.</param>
    /// <param name="context">The context the data was signed with, empty when none was given.</param>
    /// <returns><see langword="true"/> when the signature is valid for the data and the context; otherwise,
    /// <see langword="false"/>.</returns>
    /// <remarks>
    /// This implementation imports the key's public half into a new <see cref="MLDsa"/> for each call and disposes it,
    /// so a key that holds its private half verifies without exporting it. A key that holds only its public half reuses
    /// the objects it verifies with, so a verification doesn't import the key again.
    /// </remarks>
    // See ADR-1702 decision 1.
    public virtual bool VerifyData(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> context = default
    )
    {
        using var key = MLDsa.ImportMLDsaPublicKey(Algorithm, RawPublicKey.Span);
        return key.VerifyData(data, signature, context);
    }

#pragma warning disable SYSLIB5006 // See the note above the type.
    /// <inheritdoc />
    public override void ExportSubjectPublicKeyInfo<TWriter>(ref TWriter destination)
    {
        using var key = MLDsa.ImportMLDsaPublicKey(Algorithm, RawPublicKey.Span);
        WriteSubjectPublicKeyInfo(
            key,
            static (source, span) =>
                source.TryExportSubjectPublicKeyInfo(span, out var bytesWritten)
                    ? bytesWritten
                    : null,
            ref destination
        );
    }
#pragma warning restore SYSLIB5006
}
