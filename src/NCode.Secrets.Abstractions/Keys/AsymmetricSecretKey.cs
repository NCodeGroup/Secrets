// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using JetBrains.Annotations;
using NCode.Buffers;
using NCode.Secrets.KeyMaterial;

namespace NCode.Secrets.Keys;

/// <summary>
/// Common abstractions for all secret keys using <c>asymmetric</c> cryptographic keys. Holds the shared
/// <see cref="SecretKey.Metadata"/>, <see cref="SecretKey.KeySizeBits"/>, the optional public certificate, and the
/// certificates of the authorities that issued it, so concrete keys only supply their key-material export.
/// </summary>
/// <param name="metadata">The metadata of the key.</param>
/// <param name="keySizeBits">The size of the key, in bits.</param>
/// <param name="certificateRawData">The optional DER-encoded certificate of the key, or <see langword="null"/>.</param>
/// <param name="issuerCertificatesRawData">The DER-encoded certificates of the authorities that issued the key's
/// certificate, such as an intermediate CA's, or <see langword="null"/> for none.</param>
/// <seealso href="/concepts/keys/"/>
[PublicAPI]
public abstract class AsymmetricSecretKey(
    KeyMetadata metadata,
    int keySizeBits,
    ReadOnlyMemory<byte>? certificateRawData,
    IReadOnlyList<ReadOnlyMemory<byte>>? issuerCertificatesRawData = null
) : SecretKey
{
    /// <summary>
    /// The number of bytes a <c>SubjectPublicKeyInfo</c> export first asks the writer for before it doubles the request.
    /// </summary>
    private const int SubjectPublicKeyInfoInitialSizeHint = 512;

    /// <summary>
    /// Gets the DER-encoded certificates of the authorities that issued <see cref="CertificateRawData"/>, such as an
    /// intermediate CA's, or an empty list. A TLS client presents them with its certificate, so a server that trusts
    /// only the root can build the chain (RFC 8446 §4.4.2). They are public; no private key material is included.
    /// </summary>
    // See ADR-1581 decision 1. The key owns its list: a copy, so a later change to the caller's list doesn't reach it.
    public IReadOnlyList<ReadOnlyMemory<byte>> IssuerCertificatesRawData { get; } =
        issuerCertificatesRawData is null ? [] : [.. issuerCertificatesRawData];

    /// <summary>
    /// Gets the certificates of the authorities that issued this key's certificate, each with only its public portion.
    /// The caller owns, and disposes, the returned certificates.
    /// </summary>
    /// <returns>The issuer certificates, empty when there are none.</returns>
    public X509Certificate2Collection ExportIssuerCertificates()
    {
        var collection = new X509Certificate2Collection();
        foreach (var rawData in IssuerCertificatesRawData)
        {
            var certificate = X509CertificateLoader.LoadCertificate(rawData.Span);
            collection.Add(certificate);
        }

        return collection;
    }

    /// <summary>
    /// Gets the raw DER-encoded bytes of the optional public certificate, or <see langword="null"/> when this
    /// asymmetric key has no associated certificate. Consuming the bytes directly (for example to compute a certificate
    /// thumbprint) avoids materializing an <see cref="X509Certificate2"/> via <see cref="ExportCertificate"/>.
    /// </summary>
    public ReadOnlyMemory<byte>? CertificateRawData { get; } = certificateRawData;

    /// <summary>
    /// Gets the DER-encoded certificate chain of this key: <see cref="CertificateRawData"/> first, then
    /// <see cref="IssuerCertificatesRawData"/> in order, as a TLS <c>Certificate</c> message (RFC 8446 §4.4.2) or a
    /// JOSE <c>x5c</c> header (RFC 7515 §4.1.6) lists them. Empty when the key has no certificate. They are public; no
    /// private key material is included.
    /// </summary>
    public IReadOnlyList<ReadOnlyMemory<byte>> CertificateChainRawData { get; } =
        certificateRawData is { } leaf ? [leaf, .. issuerCertificatesRawData ?? []] : [];

    /// <inheritdoc />
    public override KeyMetadata Metadata { get; } = metadata;

    /// <inheritdoc />
    public override int KeySizeBits { get; } = keySizeBits;

    /// <summary>
    /// Gets the <c>JWK</c> <c>crv</c> name of the curve the key is on (for example <c>P-256</c>, <c>secp256k1</c> or
    /// <c>X25519</c>), or <see langword="null"/> when the key's family has no curve, as for <c>RSA</c>, or the key is
    /// on a curve that has no registered name. Two curves can share a key size, so an algorithm bound to a curve checks
    /// this name rather than the size.
    /// </summary>
    public virtual string? CurveName => null;

    /// <summary>
    /// Gets a value indicating whether this key holds its private half in this process, so it signs, decrypts, agrees
    /// keys or decapsulates itself. A key made from a public key, or from a certificate without its private key, holds
    /// none, and neither does a remote key (<see cref="IRemoteSecretKey"/>), whose key management service holds its
    /// private half.
    /// </summary>
    public abstract bool HasPrivateKey { get; }

    /// <summary>
    /// Gets a value indicating whether this asymmetric key has an associated certificate.
    /// </summary>
    [MemberNotNullWhen(true, nameof(CertificateRawData))]
    public bool HasCertificate => CertificateRawData.HasValue;

    /// <summary>
    /// Gets the optional <see cref="X509Certificate2"/> for this asymmetric key.
    /// </summary>
    /// <remarks>
    /// This certificate only contains the public portion. To create a certificate with both the private and public
    /// portions, use <c>CopyWithPrivateKey</c>. Doing so will create certificates with ephemeral keys and not persist
    /// keys to disk.
    /// </remarks>
    public X509Certificate2? ExportCertificate() =>
        HasCertificate
            ? X509CertificateLoader.LoadCertificate(CertificateRawData.Value.Span)
            : null;

    /// <summary>
    /// Computes the hash of <see cref="CertificateRawData"/> into <paramref name="destination"/>, such as the SHA-256
    /// certificate thumbprint of a JOSE <c>x5t#S256</c> header (RFC 7515 §4.1.8), without loading the certificate.
    /// </summary>
    /// <param name="hashAlgorithm">The hash algorithm, such as <see cref="HashAlgorithmName.SHA256"/>.</param>
    /// <param name="destination">The buffer to write the hash to.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, the number of bytes written;
    /// otherwise, zero.</param>
    /// <returns>
    /// <see langword="true"/> when <paramref name="destination"/> is large enough for the hash; otherwise,
    /// <see langword="false"/>.
    /// </returns>
    /// <exception cref="InvalidOperationException">The key has no certificate.</exception>
    /// <exception cref="ArgumentException">The hash algorithm's name is empty.</exception>
    /// <exception cref="CryptographicException">The hash algorithm is not supported.</exception>
    public bool TryComputeCertificateHash(
        HashAlgorithmName hashAlgorithm,
        Span<byte> destination,
        out int bytesWritten
    )
    {
        if (!HasCertificate)
            throw new InvalidOperationException("The key has no certificate to hash.");

        return CryptographicOperations.TryHashData(
            hashAlgorithm,
            CertificateRawData.Value.Span,
            destination,
            out bytesWritten
        );
    }

    /// <summary>
    /// Writes the <b>public</b> half of this asymmetric key as <c>SubjectPublicKeyInfo</c> (SPKI) DER to
    /// <paramref name="destination"/>. This is the universal public-key-material primitive for every asymmetric family:
    /// classical keys backed by an <see cref="AsymmetricAlgorithm"/> (RSA/ECC) and families whose keys are <b>not</b>
    /// an <see cref="AsymmetricAlgorithm"/> instance (for example post-quantum ML-DSA / SLH-DSA, or Edwards-curve OKP
    /// keys), which expose their key material only as SPKI / PKCS#8 DER. No private key material is included.
    /// </summary>
    /// <param name="destination">The destination buffer writer that receives the SPKI DER bytes.</param>
    public abstract void ExportSubjectPublicKeyInfo<TWriter>(ref TWriter destination)
        where TWriter : IBufferWriter<byte>, allows ref struct;

    /// <summary>
    /// Exports the <b>public</b> half of this asymmetric key as a <c>SubjectPublicKeyInfo</c> <c>PEM</c>
    /// (<c>-----BEGIN PUBLIC KEY-----</c>). No private key material is included.
    /// </summary>
    public virtual string ExportSubjectPublicKeyInfoPem()
    {
        using var buffer = RentSubjectPublicKeyInfo();
        return PemEncoding.WriteString(PublicKeyPem.Label, buffer.WrittenSpan);
    }

    /// <summary>
    /// Exports the <b>public</b> half of this asymmetric key as <c>SubjectPublicKeyInfo</c> (SPKI) DER. No private key
    /// material is included.
    /// </summary>
    /// <returns>The SPKI DER bytes.</returns>
    public byte[] ExportSubjectPublicKeyInfo()
    {
        using var buffer = RentSubjectPublicKeyInfo();
        return buffer.WrittenSpan.ToArray();
    }

    /// <summary>
    /// Attempts to export the <b>public</b> half of this asymmetric key as <c>SubjectPublicKeyInfo</c> (SPKI) DER into
    /// <paramref name="destination"/>. No private key material is included.
    /// </summary>
    /// <param name="destination">The buffer to write the SPKI DER bytes to.</param>
    /// <param name="bytesWritten">When this method returns <see langword="true"/>, the number of bytes written;
    /// otherwise, zero.</param>
    /// <returns>
    /// <see langword="true"/> when <paramref name="destination"/> is large enough for the SPKI DER; otherwise,
    /// <see langword="false"/>.
    /// </returns>
    // A key family may write its SPKI through a writer that asks for more room than the DER takes, so the export goes
    // through a rented buffer and is copied: writing into destination itself would refuse a destination that fits.
    public bool TryExportSubjectPublicKeyInfo(Span<byte> destination, out int bytesWritten)
    {
        using var buffer = RentSubjectPublicKeyInfo();
        var subjectPublicKeyInfo = buffer.WrittenSpan;
        if (!subjectPublicKeyInfo.TryCopyTo(destination))
        {
            bytesWritten = 0;
            return false;
        }

        bytesWritten = subjectPublicKeyInfo.Length;
        return true;
    }

    /// <summary>
    /// Exports the <c>SubjectPublicKeyInfo</c> (SPKI) DER of this key into a rented buffer, which holds no secret and
    /// which the caller disposes.
    /// </summary>
    /// <returns>The rented buffer that holds the SPKI DER bytes.</returns>
    private ContiguousBufferWriter<byte> RentSubjectPublicKeyInfo()
    {
        var buffer = BufferFactory.CreateContiguousBufferWriter(isSensitive: false);
        try
        {
            IBufferWriter<byte> writer = buffer;
            ExportSubjectPublicKeyInfo(ref writer);
            return buffer;
        }
        catch
        {
            buffer.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Writes the <c>SubjectPublicKeyInfo</c> (SPKI) DER of the specified <paramref name="algorithm"/> to
    /// <paramref name="destination"/>, growing the request until the export succeeds.
    /// </summary>
    /// <typeparam name="TWriter">The type of the buffer writer that receives the SPKI DER bytes.</typeparam>
    /// <param name="algorithm">The asymmetric algorithm whose public key is exported.</param>
    /// <param name="destination">The destination buffer writer that receives the SPKI DER bytes.</param>
    private protected static void WriteSubjectPublicKeyInfo<TWriter>(
        AsymmetricAlgorithm algorithm,
        ref TWriter destination
    )
        where TWriter : IBufferWriter<byte>, allows ref struct =>
        WriteSubjectPublicKeyInfo(
            algorithm,
            static (source, span, out written) =>
                source.TryExportSubjectPublicKeyInfo(span, out written),
            ref destination
        );

    /// <summary>
    /// Writes the <c>SubjectPublicKeyInfo</c> (SPKI) DER of the specified <paramref name="key"/> to
    /// <paramref name="destination"/>, asking the writer for twice as many bytes until the export succeeds.
    /// </summary>
    /// <typeparam name="TKey">The type of the key whose public key is exported.</typeparam>
    /// <typeparam name="TWriter">The type of the buffer writer that receives the SPKI DER bytes.</typeparam>
    /// <param name="key">The key whose public key is exported.</param>
    /// <param name="tryExport">The function that exports the SPKI DER of the key into a span and returns whether the
    /// span was large enough, with the number of bytes it wrote.</param>
    /// <param name="destination">The destination buffer writer that receives the SPKI DER bytes.</param>
    private protected static void WriteSubjectPublicKeyInfo<TKey, TWriter>(
        TKey key,
        TryWriteFunc<TKey> tryExport,
        ref TWriter destination
    )
        where TWriter : IBufferWriter<byte>, allows ref struct =>
        BufferWriter.WriteWithGrowth(
            ref destination,
            key,
            tryExport,
            SubjectPublicKeyInfoInitialSizeHint
        );
}
