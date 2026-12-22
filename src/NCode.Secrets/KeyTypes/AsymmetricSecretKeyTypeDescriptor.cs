// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using JetBrains.Annotations;
using NCode.Buffers;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Secrets.KeyTypes;

/// <summary>
/// Provides the common import and deserialization logic shared by the asymmetric (RSA / ECC) secret-key-type
/// descriptors: the <c>PEM</c> / certificate import dispatch (public-only), and the <c>PKCS#8</c> /
/// <c>SPKI</c> / <c>X.509</c> deserialization dispatch. Family-specific parsing is delegated to the abstract hooks a
/// concrete RSA or ECC descriptor implements. Applications can derive from this base to add support for custom
/// asymmetric key types.
/// </summary>
/// <seealso href="/guides/extend-the-model/"/>
// See ADR-1560.
[PublicAPI]
public abstract class AsymmetricSecretKeyTypeDescriptor(ISecretKeyFactory secretKeyFactory)
    : SecretKeyTypeDescriptor
{
    /// <summary>
    /// Gets the factory used to build runtime <see cref="SecretKey"/> instances during deserialization.
    /// </summary>
    protected ISecretKeyFactory SecretKeyFactory { get; } = secretKeyFactory;

    /// <inheritdoc />
    public override IReadOnlyCollection<string> PublicKeyImportFormats { get; } =
    [SecretKeyImportFormats.Pem, SecretKeyImportFormats.Certificate];

    /// <inheritdoc />
    public override ImportedSecretKeyMaterial ImportPublicKeyMaterial<TWriter>(
        SecretKeyImportParameters parameters,
        ref TWriter keyMaterial
    ) =>
        parameters.Format switch
        {
            SecretKeyImportFormats.Pem => ImportPem(parameters.KeyMaterial, ref keyMaterial),
            SecretKeyImportFormats.Certificate => ImportCertificate(
                parameters.KeyMaterial,
                ref keyMaterial
            ),
            _ => throw new ArgumentException(
                $"The import format '{parameters.Format}' is not supported.",
                nameof(parameters)
            ),
        };

    /// <inheritdoc />
    public override SecretKey DeserializeKeyMaterial(
        KeyMetadata metadata,
        string secretEncoding,
        ReadOnlySpan<byte> keyMaterial
    ) =>
        secretEncoding switch
        {
            SecretEncodings.Pkcs8 => CreatePrivateKeyFromPkcs8(metadata, keyMaterial),
            SecretEncodings.Spki => CreatePublicKeyFromSpki(metadata, keyMaterial),
            SecretEncodings.X509 => DeserializeCertificate(metadata, keyMaterial),
            _ => throw new InvalidOperationException(
                $"The '{secretEncoding}' encoding is not supported for a '{KeyType}' secret."
            ),
        };

    /// <inheritdoc />
    public override ExportedPublicKey? ExportPublicKey(SecretKey secretKey)
    {
        if (secretKey is not AsymmetricSecretKey asymmetricSecretKey)
            return null;

        var subjectPublicKeyInfo = BufferFactory.CreateArrayBufferWriter();
        asymmetricSecretKey.ExportSubjectPublicKeyInfo(ref subjectPublicKeyInfo);
        return new ExportedPublicKey
        {
            SubjectPublicKeyInfo = subjectPublicKeyInfo.WrittenMemory,
            Pem = asymmetricSecretKey.ExportSubjectPublicKeyInfoPem(),
        };
    }

    /// <summary>
    /// Imports public key material from a PEM document by its label: a <c>CERTIFICATE</c> is imported as a
    /// certificate, and a <c>PUBLIC KEY</c> is parsed by <see cref="ImportPublicKeyPem"/> and imported as
    /// <c>SPKI</c>.
    /// </summary>
    /// <typeparam name="TWriter">The type of the buffer writer that receives the imported key material.</typeparam>
    /// <param name="keyMaterial">The PEM document to import.</param>
    /// <param name="destination">The writer that receives the imported key material.</param>
    /// <returns>The encoding and key size of the key material written to <paramref name="destination"/>.</returns>
    /// <exception cref="ArgumentException">
    /// The PEM is malformed, its label is neither <c>PUBLIC KEY</c> nor <c>CERTIFICATE</c>, or its public key is not a
    /// valid key of this descriptor's key family.
    /// </exception>
    private ImportedSecretKeyMaterial ImportPem<TWriter>(
        string keyMaterial,
        ref TWriter destination
    )
        where TWriter : IBufferWriter<byte>, allows ref struct
    {
        if (!PemEncoding.TryFind(keyMaterial, out var fields))
            throw new ArgumentException(
                "The supplied PEM material is malformed.",
                nameof(keyMaterial)
            );

        var label = keyMaterial.AsSpan()[fields.Label];
        if (label.SequenceEqual("CERTIFICATE"))
            return ImportCertificate(keyMaterial, ref destination);

        if (!label.SequenceEqual("PUBLIC KEY"))
            throw new ArgumentException(
                $"Only 'PUBLIC KEY' or 'CERTIFICATE' PEM material may be imported; got '{label}'.",
                nameof(keyMaterial)
            );

        var (subjectPublicKeyInfo, keySizeBits) = ImportPublicKeyPem(keyMaterial);
        return Spki(subjectPublicKeyInfo, keySizeBits, ref destination);
    }

    /// <summary>
    /// Loads a certificate and writes its DER-encoded public certificate to the destination as <c>X.509</c> key
    /// material, provided its public key belongs to this descriptor's key family.
    /// </summary>
    /// <typeparam name="TWriter">The type of the buffer writer that receives the imported key material.</typeparam>
    /// <param name="keyMaterial">The certificate, as PEM or base64-encoded DER.</param>
    /// <param name="destination">The writer that receives the certificate's DER bytes.</param>
    /// <returns>The encoding and key size of the key material written to <paramref name="destination"/>.</returns>
    /// <exception cref="ArgumentException">
    /// The certificate is malformed, or its public key is not of this descriptor's key type.
    /// </exception>
    private ImportedSecretKeyMaterial ImportCertificate<TWriter>(
        string keyMaterial,
        ref TWriter destination
    )
        where TWriter : IBufferWriter<byte>, allows ref struct
    {
        using var certificate = LoadCertificate(keyMaterial);
        if (!TryGetCertificateKeySizeBits(certificate, out var keySizeBits))
            throw new ArgumentException(
                $"The certificate's public key is not a '{KeyType}' key.",
                nameof(keyMaterial)
            );

        var certificateDer = certificate.Export(X509ContentType.Cert);
        Write(certificateDer, ref destination);
        return new ImportedSecretKeyMaterial
        {
            KeySizeBits = keySizeBits,
            SecretEncoding = SecretEncodings.X509,
        };
    }

    /// <summary>
    /// Writes the <c>SubjectPublicKeyInfo</c> bytes to the destination, advancing the writer, and describes the
    /// imported key material as <c>SPKI</c> with the specified key size.
    /// </summary>
    /// <typeparam name="TWriter">The type of the buffer writer that receives the SPKI bytes.</typeparam>
    /// <param name="subjectPublicKeyInfo">The DER-encoded <c>SubjectPublicKeyInfo</c> to write.</param>
    /// <param name="keySizeBits">The size of the key, in bits.</param>
    /// <param name="destination">The writer that receives the <c>SubjectPublicKeyInfo</c>.</param>
    /// <returns>The <c>SPKI</c> encoding and the key size of the key material that was written.</returns>
    private static ImportedSecretKeyMaterial Spki<TWriter>(
        ReadOnlySpan<byte> subjectPublicKeyInfo,
        int keySizeBits,
        ref TWriter destination
    )
        where TWriter : IBufferWriter<byte>, allows ref struct
    {
        Write(subjectPublicKeyInfo, ref destination);
        return new ImportedSecretKeyMaterial
        {
            KeySizeBits = keySizeBits,
            SecretEncoding = SecretEncodings.Spki,
        };
    }

    /// <summary>
    /// Writes the source bytes to the destination and advances the writer by the number of bytes written.
    /// </summary>
    /// <typeparam name="TWriter">The type of the buffer writer that receives the bytes.</typeparam>
    /// <param name="source">The bytes to write.</param>
    /// <param name="destination">The writer that receives the bytes.</param>
    private static void Write<TWriter>(ReadOnlySpan<byte> source, ref TWriter destination)
        where TWriter : IBufferWriter<byte>, allows ref struct
    {
        var span = destination.GetSpan(source.Length);
        source.CopyTo(span);
        destination.Advance(source.Length);
    }

    /// <summary>
    /// Builds the runtime <see cref="SecretKey"/> from the DER bytes of a stored <c>X.509</c> certificate.
    /// </summary>
    /// <param name="metadata">The metadata of the key.</param>
    /// <param name="keyMaterial">The DER-encoded certificate.</param>
    /// <returns>The <see cref="AsymmetricSecretKey"/> that the key factory creates from the certificate.</returns>
    private AsymmetricSecretKey DeserializeCertificate(
        KeyMetadata metadata,
        ReadOnlySpan<byte> keyMaterial
    )
    {
        using var certificate = X509CertificateLoader.LoadCertificate(keyMaterial);
        return SecretKeyFactory.Create(metadata, certificate);
    }

    /// <summary>
    /// Loads a certificate from PEM text when it contains a <c>-----BEGIN</c> marker, and otherwise from base64-encoded
    /// DER.
    /// </summary>
    /// <param name="keyMaterial">The certificate, as PEM or base64-encoded DER.</param>
    /// <returns>The loaded certificate, which the caller disposes.</returns>
    /// <exception cref="ArgumentException">The certificate material is malformed.</exception>
    private static X509Certificate2 LoadCertificate(string keyMaterial)
    {
        try
        {
            if (keyMaterial.Contains("-----BEGIN", StringComparison.Ordinal))
                return X509Certificate2.CreateFromPem(keyMaterial);

            var trimmedKeyMaterial = keyMaterial.Trim();
            using var derLease = BinaryTextEncoding.RentDecoded(
                trimmedKeyMaterial,
                BinaryTextFormat.Base64,
                isSensitive: false,
                out Span<byte> der
            );
            return X509CertificateLoader.LoadCertificate(der);
        }
        catch (Exception exception) when (exception is CryptographicException or FormatException)
        {
            throw new ArgumentException(
                "The supplied certificate material is malformed.",
                nameof(keyMaterial),
                exception
            );
        }
    }

    /// <summary>
    /// Imports a family-specific <c>PUBLIC KEY</c> PEM into <c>SubjectPublicKeyInfo</c> (SPKI) DER and the key size in
    /// bits.
    /// </summary>
    /// <param name="pem">The <c>PUBLIC KEY</c> PEM document to import.</param>
    /// <returns>The DER-encoded <c>SubjectPublicKeyInfo</c> and the size of the key, in bits.</returns>
    /// <exception cref="ArgumentException">
    /// The PEM is not a valid public key of this descriptor's key family. The platform's exception, when it threw one,
    /// is the inner exception.
    /// </exception>
    protected abstract (byte[] SubjectPublicKeyInfo, int KeySizeBits) ImportPublicKeyPem(
        string pem
    );

    /// <summary>
    /// Returns the key size in bits when the certificate's public key matches this descriptor's family; otherwise
    /// returns <c>false</c>.
    /// </summary>
    /// <param name="certificate">The certificate whose public key is inspected.</param>
    /// <param name="keySizeBits">
    /// When this method returns <c>true</c>, the size of the certificate's public key, in bits.
    /// </param>
    /// <returns>
    /// <c>true</c> when the certificate's public key matches this descriptor's family; otherwise <c>false</c>.
    /// </returns>
    protected abstract bool TryGetCertificateKeySizeBits(
        X509Certificate2 certificate,
        out int keySizeBits
    );

    /// <summary>
    /// Builds the runtime <see cref="SecretKey"/> from a private <c>PKCS#8</c> key.
    /// </summary>
    /// <param name="metadata">The metadata of the key.</param>
    /// <param name="pkcs8">The DER-encoded <c>PKCS#8</c> private key.</param>
    /// <returns>The runtime <see cref="SecretKey"/> for the private key.</returns>
    protected abstract SecretKey CreatePrivateKeyFromPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> pkcs8
    );

    /// <summary>
    /// Builds the runtime verify-only <see cref="SecretKey"/> from a public <c>SubjectPublicKeyInfo</c> (SPKI) key.
    /// </summary>
    /// <param name="metadata">The metadata of the key.</param>
    /// <param name="subjectPublicKeyInfo">The DER-encoded <c>SubjectPublicKeyInfo</c> of the public key.</param>
    /// <returns>The runtime verify-only <see cref="SecretKey"/> for the public key.</returns>
    protected abstract SecretKey CreatePublicKeyFromSpki(
        KeyMetadata metadata,
        ReadOnlySpan<byte> subjectPublicKeyInfo
    );
}
