// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NCode.Buffers;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.KeyMaterial;

/// <summary>
/// Provides a default implementation of the <see cref="ISecretKeyFactory"/> abstraction. An elliptic-curve key is named
/// by the <see cref="IEccCurveCatalog"/>, so its <see cref="AsymmetricSecretKey.CurveName"/> is the <c>crv</c> the
/// catalog registers for its curve.
/// </summary>
/// <param name="secretKeyMaterialProtector">Protects the private key material each key holds in memory.</param>
/// <param name="eccCurveCatalog">The registered elliptic curves, which name each elliptic-curve key's curve.</param>
internal class DefaultSecretKeyFactory(
    ISecretKeyMaterialProtector secretKeyMaterialProtector,
    IEccCurveCatalog eccCurveCatalog
) : ISecretKeyFactory
{
    /// <summary>
    /// The algorithm identifier of an <c>RSA</c> key in <c>PKCS#8</c>, <c>rsaEncryption</c> (RFC 8017, appendix A.1),
    /// by which <see cref="CreatePkcs8"/> reads a key's family.
    /// </summary>
    // See ADR-1596 decision 3.
    private const string RsaEncryptionOid = "1.2.840.113549.1.1.1";

    /// <summary>
    /// The algorithm identifier of an elliptic-curve key in <c>PKCS#8</c>, <c>id-ecPublicKey</c> (RFC 5480, section
    /// 2.1.1).
    /// </summary>
    private const string EcPublicKeyOid = "1.2.840.10045.2.1";

    /// <summary>
    /// The algorithm identifier of an <c>ML-DSA-44</c> key in <c>PKCS#8</c>, <c>id-ml-dsa-44</c> (RFC 9881).
    /// </summary>
    private const string MlDsa44Oid = "2.16.840.1.101.3.4.3.17";

    /// <summary>
    /// The algorithm identifier of an <c>ML-DSA-65</c> key in <c>PKCS#8</c>, <c>id-ml-dsa-65</c> (RFC 9881).
    /// </summary>
    private const string MlDsa65Oid = "2.16.840.1.101.3.4.3.18";

    /// <summary>
    /// The algorithm identifier of an <c>ML-DSA-87</c> key in <c>PKCS#8</c>, <c>id-ml-dsa-87</c> (RFC 9881).
    /// </summary>
    private const string MlDsa87Oid = "2.16.840.1.101.3.4.3.19";

    /// <summary>
    /// Gets the algorithm identifier of each <c>ML-DSA</c> parameter set in <c>SubjectPublicKeyInfo</c>, by the
    /// parameter set's name.
    /// </summary>
    private static FrozenDictionary<string, string> MlDsaOidsByName { get; } =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["ML-DSA-44"] = MlDsa44Oid,
            ["ML-DSA-65"] = MlDsa65Oid,
            ["ML-DSA-87"] = MlDsa87Oid,
        }.ToFrozenDictionary(StringComparer.Ordinal);

    /// <summary>
    /// Gets the algorithm identifier of each <c>ML-KEM</c> parameter set in <c>PKCS#8</c> and
    /// <c>SubjectPublicKeyInfo</c>, <c>id-alg-ml-kem-512</c>, <c>-768</c> and <c>-1024</c> (RFC 9935), by the
    /// parameter set's name.
    /// </summary>
    // See ADR-1600 decision 2.
    private static FrozenDictionary<string, string> MlKemOidsByName { get; } =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["ML-KEM-512"] = "2.16.840.1.101.3.4.4.1",
            ["ML-KEM-768"] = "2.16.840.1.101.3.4.4.2",
            ["ML-KEM-1024"] = "2.16.840.1.101.3.4.4.3",
        }.ToFrozenDictionary(StringComparer.Ordinal);

    /// <summary>
    /// Gets the algorithm identifier of each <c>SLH-DSA</c> parameter set in <c>PKCS#8</c> and
    /// <c>SubjectPublicKeyInfo</c>, <c>id-slh-dsa-sha2-128s</c> to <c>id-slh-dsa-shake-256f</c> (RFC 9909), by the
    /// parameter set's name.
    /// </summary>
    // See ADR-1600 decision 2.
    private static FrozenDictionary<string, string> SlhDsaOidsByName { get; } =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["SLH-DSA-SHA2-128s"] = "2.16.840.1.101.3.4.3.20",
            ["SLH-DSA-SHA2-128f"] = "2.16.840.1.101.3.4.3.21",
            ["SLH-DSA-SHA2-192s"] = "2.16.840.1.101.3.4.3.22",
            ["SLH-DSA-SHA2-192f"] = "2.16.840.1.101.3.4.3.23",
            ["SLH-DSA-SHA2-256s"] = "2.16.840.1.101.3.4.3.24",
            ["SLH-DSA-SHA2-256f"] = "2.16.840.1.101.3.4.3.25",
            ["SLH-DSA-SHAKE-128s"] = "2.16.840.1.101.3.4.3.26",
            ["SLH-DSA-SHAKE-128f"] = "2.16.840.1.101.3.4.3.27",
            ["SLH-DSA-SHAKE-192s"] = "2.16.840.1.101.3.4.3.28",
            ["SLH-DSA-SHAKE-192f"] = "2.16.840.1.101.3.4.3.29",
            ["SLH-DSA-SHAKE-256s"] = "2.16.840.1.101.3.4.3.30",
            ["SLH-DSA-SHAKE-256f"] = "2.16.840.1.101.3.4.3.31",
        }.ToFrozenDictionary(StringComparer.Ordinal);

    /// <summary>
    /// The <c>PEM</c> label of an unencrypted <c>PKCS#8</c> private key of any family. A block whose label is none of
    /// the four private-key labels, such as a certificate, is skipped.
    /// </summary>
    private const string Pkcs8PemLabel = "PRIVATE KEY";

    /// <summary>
    /// The <c>PEM</c> label of an encrypted <c>PKCS#8</c> private key of any family.
    /// </summary>
    private const string EncryptedPkcs8PemLabel = "ENCRYPTED PRIVATE KEY";

    /// <summary>
    /// The <c>PEM</c> label of a <c>PKCS#1</c> <c>RSA</c> private key.
    /// </summary>
    private const string RsaPemLabel = "RSA PRIVATE KEY";

    /// <summary>
    /// The <c>PEM</c> label of a SEC 1 elliptic-curve private key.
    /// </summary>
    private const string EcPemLabel = "EC PRIVATE KEY";

    /// <summary>
    /// The message of the <see cref="ArgumentException"/> that a typed encrypted <c>PEM</c> import throws for a
    /// <c>PEM</c> that holds no encrypted private key, or more than one.
    /// </summary>
    private const string NotOneEncryptedPrivateKeyMessage =
        "The PEM holds no encrypted private key, or more than one.";

    /// <summary>
    /// The message of the <see cref="CryptographicException"/> that an elliptic-curve import throws in place of the
    /// platform's <see cref="PlatformNotSupportedException"/>.
    /// </summary>
    private const string UnsupportedCurveMessage =
        "The elliptic-curve key's curve is not one the platform supports, or its public point is not on its curve.";

    /// <summary>
    /// Gets the flags <see cref="CreatePkcs12"/> loads a <c>PKCS#12</c> file with:
    /// <see cref="X509KeyStorageFlags.Exportable"/>, so the private key exports as <c>PKCS#8</c> on Windows, and
    /// <see cref="X509KeyStorageFlags.EphemeralKeySet"/>, which keeps it out of the platform's key store, except on
    /// macOS, which refuses that flag.
    /// </summary>
    // See ADR-1596 decision 5.
    private static X509KeyStorageFlags Pkcs12KeyStorageFlags =>
        OperatingSystem.IsMacOS()
            ? X509KeyStorageFlags.Exportable
            : X509KeyStorageFlags.Exportable | X509KeyStorageFlags.EphemeralKeySet;

    /// <summary>
    /// Gets the protector that protects the private key material of each key this factory creates.
    /// </summary>
    private ISecretKeyMaterialProtector Protector { get; } = secretKeyMaterialProtector;

    /// <summary>
    /// Gets the registered elliptic curves, which name the curve of each elliptic-curve key this factory creates.
    /// </summary>
    private IEccCurveCatalog EccCurveCatalog { get; } = eccCurveCatalog;

    /// <summary>
    /// Gets the name of the curve of an elliptic-curve key, as the <see cref="IEccCurveCatalog"/> registers it.
    /// </summary>
    /// <param name="key">The elliptic-curve key whose curve to name.</param>
    /// <returns>The curve's name, or <see langword="null"/> when the catalog registers no such curve.</returns>
    // The curve is matched by its OID, so two curves of the same size are named apart.
    private string? GetCurveName(ECAlgorithm key)
    {
        var curve = key.ExportParameters(includePrivateParameters: false).Curve;
        return EccCurveCatalog.TryGetByCurve(curve, out var specification)
            ? specification.CurveName
            : null;
    }

    /// <inheritdoc />
    public SecretKey Empty => EmptySecretKey.Singleton;

    #region Symmetric

    /// <summary>
    /// Creates a symmetric key from key material that is already protected.
    /// </summary>
    /// <param name="metadata">The metadata of the key.</param>
    /// <param name="keySizeBytes">The size of the key in bytes.</param>
    /// <param name="protectedPrivateKey">The key material, as the <see cref="Protector"/> protected it.</param>
    /// <returns>The new symmetric key.</returns>
    private DefaultSymmetricSecretKey CreateSymmetric(
        KeyMetadata metadata,
        int keySizeBytes,
        ReadOnlyMemory<byte> protectedPrivateKey
    ) => new(Protector, metadata, keySizeBytes, protectedPrivateKey);

    /// <inheritdoc />
    public SymmetricSecretKey CreateSymmetric(KeyMetadata metadata, ReadOnlySpan<byte> bytes)
    {
        var keySizeBytes = bytes.Length;

        var protectedPrivateKey = Protector.Protect(bytes);

        return CreateSymmetric(metadata, keySizeBytes, protectedPrivateKey);
    }

    /// <inheritdoc />
    public SymmetricSecretKey CreateSymmetric(KeyMetadata metadata, ReadOnlySpan<char> password)
    {
        using var _ = SecureEncoding.UTF8.RentBytes(
            password,
            isSensitive: true,
            out Span<byte> span
        );
        return CreateSymmetric(metadata, span);
    }

    #endregion

    #region Asymmetric

    /// <inheritdoc />
    public AsymmetricSecretKey Create(KeyMetadata metadata, X509Certificate2 certificate) =>
        Create(metadata, certificate, issuerCertificatesRawData: []);

    /// <inheritdoc />
    public AsymmetricSecretKey Create(KeyMetadata metadata, X509Certificate2Collection certificates)
    {
        ArgumentNullException.ThrowIfNull(certificates);

        return Create(metadata, certificates, nameof(certificates));
    }

    /// <summary>
    /// Creates the key of the one certificate in the collection that has a private key, with the collection's other
    /// certificates as its issuers' certificates.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="certificates">The key's certificate, with its private key, and its issuers' certificates.</param>
    /// <param name="paramName">The name of the public member's parameter that the certificates come from, which the
    /// <see cref="ArgumentException"/> names.</param>
    /// <returns>The newly created <see cref="AsymmetricSecretKey"/> instance.</returns>
    /// <exception cref="ArgumentException">The collection does not hold exactly one certificate with a private
    /// key.</exception>
    private AsymmetricSecretKey Create(
        KeyMetadata metadata,
        X509Certificate2Collection certificates,
        string paramName
    )
    {
        X509Certificate2? leaf = null;
        foreach (var certificate in certificates)
        {
            if (!certificate.HasPrivateKey)
                continue;

            if (leaf is not null)
                throw new ArgumentException(
                    "The certificate collection holds more than one certificate with a private key.",
                    paramName
                );

            leaf = certificate;
        }

        if (leaf is null)
            throw new ArgumentException(
                "The certificate collection holds no certificate with a private key.",
                paramName
            );

        var issuers = new List<ReadOnlyMemory<byte>>(certificates.Count);
        foreach (var certificate in certificates)
        {
            if (
                ReferenceEquals(certificate, leaf)
                || certificate.RawDataMemory.Span.SequenceEqual(leaf.RawDataMemory.Span)
            )
                continue;

            var issuerRawData = certificate.Export(X509ContentType.Cert);
            issuers.Add(issuerRawData);
        }

        return Create(metadata, leaf, issuers);
    }

    /// <inheritdoc />
    public AsymmetricSecretKey CreatePkcs12(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        ReadOnlySpan<char> password
    )
    {
        var certificates = X509CertificateLoader.LoadPkcs12Collection(
            bytes,
            password,
            Pkcs12KeyStorageFlags
        );
        try
        {
            return Create(metadata, certificates, nameof(bytes));
        }
        finally
        {
            foreach (var certificate in certificates)
                certificate.Dispose();
        }
    }

    /// <summary>
    /// Creates the key of a certificate. A certificate without a private key yields a verify-only public key; one with
    /// a private key yields a key of its private key's family, which holds the certificate and its issuers. The key id
    /// defaults to the certificate's thumbprint, and the expiry to the certificate's expiry.
    /// </summary>
    /// <param name="metadata">The metadata of the key.</param>
    /// <param name="certificate">The certificate to create the key from.</param>
    /// <param name="issuerCertificatesRawData">The raw data of the certificates that issued the certificate.</param>
    /// <returns>The new key.</returns>
    /// <exception cref="NotSupportedException">The certificate uses a key algorithm that is not supported.</exception>
    private AsymmetricSecretKey Create(
        KeyMetadata metadata,
        X509Certificate2 certificate,
        IReadOnlyList<ReadOnlyMemory<byte>> issuerCertificatesRawData
    )
    {
        var newMetadata = metadata with
        {
            KeyId = metadata.KeyId ?? certificate.Thumbprint,
            ExpiresWhen = metadata.ExpiresWhen ?? certificate.NotAfter,
        };

        // A certificate without a private key (a relying party's registered public certificate) yields a
        // verify-only public key rather than being rejected.
        if (!certificate.HasPrivateKey)
            return CreatePublicFromCertificate(newMetadata, certificate);

        using var ecDiffieHellman = certificate.GetECDiffieHellmanPrivateKey();
        if (ecDiffieHellman != null)
            return CreateEcc(newMetadata, ecDiffieHellman, certificate, issuerCertificatesRawData);

        using var ecDsa = certificate.GetECDsaPrivateKey();
        if (ecDsa != null)
            return CreateEcc(newMetadata, ecDsa, certificate, issuerCertificatesRawData);

        using var rsa = certificate.GetRSAPrivateKey();
        if (rsa != null)
            return CreateRsa(newMetadata, rsa, certificate, issuerCertificatesRawData);

        // GetMLDsaPrivateKey is [Experimental] (SYSLIB5006), as the ML-DSA members ADR-1590 decision 5 suppresses
        // are. See ADR-1620 decisions 2 and 3.
#pragma warning disable SYSLIB5006
        using var mlDsa = certificate.GetMLDsaPrivateKey();
#pragma warning restore SYSLIB5006
        if (mlDsa != null)
            return CreateAkp(newMetadata, mlDsa, certificate, issuerCertificatesRawData);

        var algorithm = certificate.GetKeyAlgorithm();
        throw new NotSupportedException(
            $"The certificate uses a key algorithm '{algorithm}' that is not supported."
        );
    }

    /// <summary>
    /// Creates a verify-only public key from the public key of a certificate that has no private key.
    /// </summary>
    /// <param name="metadata">The metadata of the key.</param>
    /// <param name="certificate">The certificate whose <c>RSA</c>, <c>ECDSA</c>, <c>ECDH</c> or <c>ML-DSA</c> public
    /// key to use.</param>
    /// <returns>The new public key, which holds the certificate.</returns>
    /// <exception cref="NotSupportedException">The certificate uses a key algorithm that is not supported.</exception>
    private AsymmetricSecretKey CreatePublicFromCertificate(
        KeyMetadata metadata,
        X509Certificate2 certificate
    )
    {
        using var rsa = certificate.GetRSAPublicKey();
        if (rsa != null)
            return CreateRsaPublicKey(metadata, rsa, certificate);

        using var ecDsa = certificate.GetECDsaPublicKey();
        if (ecDsa != null)
            return CreateEccPublicKey(metadata, ecDsa, certificate);

        // .NET reads a certificate whose key usage is key agreement alone only as an ECDH key.
        using var ecDiffieHellman = certificate.GetECDiffieHellmanPublicKey();
        if (ecDiffieHellman != null)
            return CreateEccPublicKey(metadata, ecDiffieHellman, certificate);

        // GetMLDsaPublicKey is [Experimental] (SYSLIB5006), as the ML-DSA members ADR-1590 decision 5 suppresses are.
        // See ADR-1620 decisions 2 and 3.
#pragma warning disable SYSLIB5006
        using var mlDsa = certificate.GetMLDsaPublicKey();
#pragma warning restore SYSLIB5006
        if (mlDsa != null)
            return CreateAkpPublicKey(metadata, mlDsa, certificate);

        var algorithm = certificate.GetKeyAlgorithm();
        throw new NotSupportedException(
            $"The certificate uses a key algorithm '{algorithm}' that is not supported."
        );
    }

    /// <inheritdoc />
    public RsaSecretKey CreateRsaPublicKey(
        KeyMetadata metadata,
        RSA publicKey,
        X509Certificate2? certificate = null
    )
    {
        var subjectPublicKeyInfo = publicKey.ExportSubjectPublicKeyInfo();
        var certificateRawData = certificate?.Export(X509ContentType.Cert);
        return new PublicRsaSecretKey(
            metadata,
            publicKey.KeySize,
            subjectPublicKeyInfo,
            certificateRawData is null ? null : (ReadOnlyMemory<byte>?)certificateRawData
        );
    }

    /// <inheritdoc />
    public EccSecretKey CreateEccPublicKey(
        KeyMetadata metadata,
        ECAlgorithm publicKey,
        X509Certificate2? certificate = null
    )
    {
        var subjectPublicKeyInfo = publicKey.ExportSubjectPublicKeyInfo();
        var certificateRawData = certificate?.Export(X509ContentType.Cert);
        var curveName = GetCurveName(publicKey);
        return new PublicEccSecretKey(
            metadata,
            curveName,
            publicKey.KeySize,
            subjectPublicKeyInfo,
            certificateRawData is null ? null : (ReadOnlyMemory<byte>?)certificateRawData
        );
    }

    /// <summary>
    /// Exports the private key of an asymmetric algorithm as protected <c>PKCS#8</c>, and the raw data of its
    /// certificate if it has one, and passes both to a factory that creates the key.
    /// </summary>
    /// <typeparam name="T">The type of the key to create.</typeparam>
    /// <param name="asymmetricAlgorithm">The algorithm whose private key to export.</param>
    /// <param name="certificate">The certificate of the key, or <see langword="null"/> when it has none.</param>
    /// <param name="factory">Creates the key from its protected <c>PKCS#8</c> private key and its certificate.</param>
    /// <returns>The key that the factory created.</returns>
    private T CreateAsymmetric<T>(
        AsymmetricAlgorithm asymmetricAlgorithm,
        X509Certificate? certificate,
        Func<ReadOnlyMemory<byte>, ReadOnlyMemory<byte>?, T> factory
    )
        where T : AsymmetricSecretKey
    {
        var protectedPkcs8PrivateKey = ExportProtectedPkcs8PrivateKey(asymmetricAlgorithm);
        // The export holds no private key. A missing certificate stays a null ReadOnlyMemory<byte>?, because a null
        // byte[] converts to an empty memory, which would make HasCertificate report true.
        var certificateRawData = certificate?.Export(X509ContentType.Cert);
        return factory(
            protectedPkcs8PrivateKey,
            certificateRawData is null ? null : (ReadOnlyMemory<byte>?)certificateRawData
        );
    }

    /// <summary>
    /// Exports the private key of an asymmetric algorithm as <c>PKCS#8</c> into a sensitive buffer, which it grows
    /// until the key fits, and protects the exported bytes.
    /// </summary>
    /// <param name="asymmetricAlgorithm">The algorithm whose private key to export.</param>
    /// <returns>The <c>PKCS#8</c> private key, as the <see cref="Protector"/> protected it.</returns>
    private ReadOnlyMemory<byte> ExportProtectedPkcs8PrivateKey(
        AsymmetricAlgorithm asymmetricAlgorithm
    )
    {
        using var buffer = BufferFactory.CreateContiguousBufferWriter(isSensitive: true);
        BufferWriter.WriteWithGrowth(
            buffer,
            asymmetricAlgorithm,
            static (source, span, out written) =>
                source.TryExportPkcs8PrivateKey(span, out written),
            SecureMemoryPool<byte>.PageSize
        );
        return Protector.Protect(buffer.WrittenSpan);
    }

    /// <summary>
    /// Creates the <see cref="CryptographicException"/> for an encrypted key whose ciphertext the BCL's block cipher
    /// refused with an <see cref="ArgumentOutOfRangeException"/>, a malformed key like any other, which only
    /// <see cref="CryptographicException"/> documents. See ADR-1667 decision 3.
    /// </summary>
    /// <param name="exception">The exception the BCL threw, which becomes the inner exception.</param>
    /// <returns>The exception to throw.</returns>
    private static CryptographicException CreateMalformedEncryptedKeyException(
        ArgumentOutOfRangeException exception
    ) => new("The encrypted private key is malformed.", exception);

    // These post-quantum members are [Experimental] (SYSLIB5006) but spec-fixed. See NCodeGroup/Jose ADR-1118 and
    // ADR-1590 decision 5. Each import maps the exception separately because its parameters are ref structs, which a
    // generic wrapper can't take.
#pragma warning disable SYSLIB5006
    /// <summary>
    /// Imports an encrypted <c>PKCS#8</c> ML-DSA private key, and reports a ciphertext the BCL's block cipher refuses as a
    /// <see cref="CryptographicException"/>.
    /// </summary>
    /// <param name="bytes">The <c>PKCS#8</c> <c>EncryptedPrivateKeyInfo</c>.</param>
    /// <param name="password">The password that decrypts the private key.</param>
    /// <returns>The imported key, which the caller owns and disposes.</returns>
    /// <exception cref="CryptographicException">The encrypted key is malformed or the password is wrong.</exception>
    private static MLDsa ImportMLDsaEncryptedPkcs8(
        ReadOnlySpan<byte> bytes,
        ReadOnlySpan<char> password
    )
    {
        try
        {
            return MLDsa.ImportEncryptedPkcs8PrivateKey(password, bytes);
        }
        catch (ArgumentOutOfRangeException exception)
        {
            throw CreateMalformedEncryptedKeyException(exception);
        }
    }

    /// <summary>
    /// Imports an encrypted <c>PKCS#8</c> ML-KEM private key, and reports a ciphertext the BCL's block cipher refuses as a
    /// <see cref="CryptographicException"/>.
    /// </summary>
    /// <param name="bytes">The <c>PKCS#8</c> <c>EncryptedPrivateKeyInfo</c>.</param>
    /// <param name="password">The password that decrypts the private key.</param>
    /// <returns>The imported key, which the caller owns and disposes.</returns>
    /// <exception cref="CryptographicException">The encrypted key is malformed or the password is wrong.</exception>
    private static MLKem ImportMLKemEncryptedPkcs8(
        ReadOnlySpan<byte> bytes,
        ReadOnlySpan<char> password
    )
    {
        try
        {
            return MLKem.ImportEncryptedPkcs8PrivateKey(password, bytes);
        }
        catch (ArgumentOutOfRangeException exception)
        {
            throw CreateMalformedEncryptedKeyException(exception);
        }
    }

    /// <summary>
    /// Imports an encrypted <c>PKCS#8</c> SLH-DSA private key, and reports a ciphertext the BCL's block cipher refuses as a
    /// <see cref="CryptographicException"/>.
    /// </summary>
    /// <param name="bytes">The <c>PKCS#8</c> <c>EncryptedPrivateKeyInfo</c>.</param>
    /// <param name="password">The password that decrypts the private key.</param>
    /// <returns>The imported key, which the caller owns and disposes.</returns>
    /// <exception cref="CryptographicException">The encrypted key is malformed or the password is wrong.</exception>
    private static SlhDsa ImportSlhDsaEncryptedPkcs8(
        ReadOnlySpan<byte> bytes,
        ReadOnlySpan<char> password
    )
    {
        try
        {
            return SlhDsa.ImportEncryptedPkcs8PrivateKey(password, bytes);
        }
        catch (ArgumentOutOfRangeException exception)
        {
            throw CreateMalformedEncryptedKeyException(exception);
        }
    }

    /// <summary>
    /// Imports an encrypted <c>PKCS#8</c> composite ML-DSA private key, and reports a ciphertext the BCL's block cipher refuses as a
    /// <see cref="CryptographicException"/>.
    /// </summary>
    /// <param name="bytes">The <c>PKCS#8</c> <c>EncryptedPrivateKeyInfo</c>.</param>
    /// <param name="password">The password that decrypts the private key.</param>
    /// <returns>The imported key, which the caller owns and disposes.</returns>
    /// <exception cref="CryptographicException">The encrypted key is malformed or the password is wrong.</exception>
    private static CompositeMLDsa ImportCompositeMLDsaEncryptedPkcs8(
        ReadOnlySpan<byte> bytes,
        ReadOnlySpan<char> password
    )
    {
        try
        {
            return CompositeMLDsa.ImportEncryptedPkcs8PrivateKey(password, bytes);
        }
        catch (ArgumentOutOfRangeException exception)
        {
            throw CreateMalformedEncryptedKeyException(exception);
        }
    }
#pragma warning restore SYSLIB5006

    /// <summary>
    /// Throws when an import read fewer bytes than its caller passed, so bytes that follow a key are rejected instead
    /// of dropped.
    /// </summary>
    /// <param name="bytesRead">The number of bytes the import read.</param>
    /// <param name="length">The number of bytes the caller passed.</param>
    /// <param name="encoding">What the bytes hold, such as <c>PKCS#8 private key</c>, which the message names.</param>
    /// <exception cref="CryptographicException">The import read fewer bytes than the caller passed.</exception>
    private static void ThrowIfBytesRemain(int bytesRead, int length, string encoding)
    {
        if (bytesRead != length)
            throw new CryptographicException(
                $"The {encoding} is followed by bytes it does not account for."
            );
    }

    /// <summary>
    /// Imports the one encrypted private key of a <c>PEM</c> into the given key, and names <paramref name="chars"/> in
    /// the <see cref="ArgumentException"/> for a <c>PEM</c> that holds no encrypted private key, or more than one.
    /// </summary>
    /// <param name="key">The key of the family to import the private key as.</param>
    /// <param name="chars">The encrypted private key using <c>PEM</c> encoding.</param>
    /// <param name="password">The password that decrypts the private key.</param>
    /// <exception cref="ArgumentException">The <c>PEM</c> holds no encrypted private key, or more than one.</exception>
    /// <exception cref="CryptographicException">The private key's ciphertext is truncated.</exception>
    private static void ImportEncryptedPem(
        AsymmetricAlgorithm key,
        ReadOnlySpan<char> chars,
        ReadOnlySpan<char> password
    )
    {
        try
        {
            key.ImportFromEncryptedPem(chars, password);
        }
        catch (ArgumentOutOfRangeException exception)
        {
            throw CreateMalformedEncryptedKeyException(exception);
        }
        catch (ArgumentException exception)
        {
            throw new ArgumentException(NotOneEncryptedPrivateKeyMessage, nameof(chars), exception);
        }
    }

    #endregion

    #region RSA

    /// <summary>
    /// Creates an <c>RSA</c> key from a private key that is already protected.
    /// </summary>
    /// <param name="metadata">The metadata of the key.</param>
    /// <param name="modulusSizeBits">The size of the key's modulus in bits.</param>
    /// <param name="protectedPkcs8PrivateKey">The <c>PKCS#8</c> private key, as the <see cref="Protector"/> protected
    /// it.</param>
    /// <param name="certificateRawData">The raw data of the key's certificate, or <see langword="null"/> when it has
    /// none.</param>
    /// <param name="issuerCertificatesRawData">The raw data of the issuers of the key's certificate.</param>
    /// <returns>The new <c>RSA</c> key.</returns>
    private DefaultRsaSecretKey CreateRsa(
        KeyMetadata metadata,
        int modulusSizeBits,
        ReadOnlyMemory<byte> protectedPkcs8PrivateKey,
        ReadOnlyMemory<byte>? certificateRawData,
        IReadOnlyList<ReadOnlyMemory<byte>> issuerCertificatesRawData
    ) =>
        new(
            Protector,
            metadata,
            modulusSizeBits,
            protectedPkcs8PrivateKey,
            certificateRawData,
            issuerCertificatesRawData
        );

    /// <inheritdoc />
    public RsaSecretKey CreateRsa(
        KeyMetadata metadata,
        RSA key,
        X509Certificate2? certificate = null
    ) => CreateRsa(metadata, key, certificate, issuerCertificatesRawData: []);

    /// <summary>
    /// Creates an <c>RSA</c> key by exporting the private key of an <see cref="RSA"/> key and protecting it.
    /// </summary>
    /// <param name="metadata">The metadata of the key.</param>
    /// <param name="key">The <c>RSA</c> key whose private key to export.</param>
    /// <param name="certificate">The certificate of the key, or <see langword="null"/> when it has none.</param>
    /// <param name="issuerCertificatesRawData">The raw data of the issuers of the key's certificate.</param>
    /// <returns>The new <c>RSA</c> key.</returns>
    private RsaSecretKey CreateRsa(
        KeyMetadata metadata,
        RSA key,
        X509Certificate2? certificate,
        IReadOnlyList<ReadOnlyMemory<byte>> issuerCertificatesRawData
    ) =>
        CreateAsymmetric<RsaSecretKey>(key, certificate, (keyBytes, certificateBytes) =>
            CreateRsa(metadata, key.KeySize, keyBytes, certificateBytes, issuerCertificatesRawData)
        );

    /// <inheritdoc />
    public RsaSecretKey CreateRsaPem(
        KeyMetadata metadata,
        ReadOnlySpan<char> chars,
        X509Certificate2? certificate = null
    )
    {
        using var key = RSA.Create();
        key.ImportFromPem(chars);
        return CreateRsa(metadata, key, certificate);
    }

    /// <inheritdoc />
    public RsaSecretKey CreateRsaPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        X509Certificate2? certificate = null
    )
    {
        using var key = RSA.Create();
        key.ImportPkcs8PrivateKey(bytes, out var bytesRead);
        ThrowIfBytesRemain(bytesRead, bytes.Length, "PKCS#8 private key");

        return CreateRsa(metadata, key, certificate);
    }

    /// <inheritdoc />
    public RsaSecretKey CreateRsaEncryptedPem(
        KeyMetadata metadata,
        ReadOnlySpan<char> chars,
        ReadOnlySpan<char> password,
        X509Certificate2? certificate = null
    )
    {
        using var key = RSA.Create();
        ImportEncryptedPem(key, chars, password);
        return CreateRsa(metadata, key, certificate);
    }

    /// <inheritdoc />
    public RsaSecretKey CreateRsaEncryptedPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        ReadOnlySpan<char> password,
        X509Certificate2? certificate = null
    )
    {
        using var key = RSA.Create();
        int bytesRead;
        try
        {
            key.ImportEncryptedPkcs8PrivateKey(password, bytes, out bytesRead);
        }
        catch (ArgumentOutOfRangeException exception)
        {
            throw CreateMalformedEncryptedKeyException(exception);
        }
        ThrowIfBytesRemain(bytesRead, bytes.Length, "encrypted PKCS#8 private key");

        return CreateRsa(metadata, key, certificate);
    }

    /// <inheritdoc />
    public RsaSecretKey CreateRsaSpki(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        X509Certificate2? certificate = null
    )
    {
        using var key = RSA.Create();
        key.ImportSubjectPublicKeyInfo(bytes, out var bytesRead);
        ThrowIfBytesRemain(bytesRead, bytes.Length, "SubjectPublicKeyInfo public key");

        return CreateRsaPublicKey(metadata, key, certificate);
    }

    /// <inheritdoc />
    public RsaSecretKey CreateRsaRemote(
        KeyMetadata metadata,
        ReadOnlySpan<byte> subjectPublicKeyInfo,
        RemoteKeyBinding binding
    )
    {
        ArgumentNullException.ThrowIfNull(binding);
        if (binding.Algorithm is not (RemoteSigningAlgorithm or RemoteDecryptionAlgorithm))
            throw new ArgumentException(
                "The mapping row of an RSA key must sign or decrypt.",
                nameof(binding)
            );
        RequireSecretType(binding, SecretKeyTypes.Rsa);

        using var key = RSA.Create();
        key.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo, out _);
        RequireKeySizeBits(binding, key.KeySize);

        var subjectPublicKeyInfoBytes = subjectPublicKeyInfo.ToArray();
        return new RemoteRsaSecretKey(metadata, key.KeySize, subjectPublicKeyInfoBytes, binding);
    }

    #endregion

    #region ECC

    /// <summary>
    /// Creates an elliptic-curve key from a private key that is already protected.
    /// </summary>
    /// <param name="metadata">The metadata of the key.</param>
    /// <param name="curveName">The name of the key's curve, or <see langword="null"/> when the catalog registers no
    /// such curve.</param>
    /// <param name="curveSizeBits">The size of the key's curve in bits.</param>
    /// <param name="protectedPkcs8PrivateKey">The <c>PKCS#8</c> private key, as the <see cref="Protector"/> protected
    /// it.</param>
    /// <param name="certificateRawData">The raw data of the key's certificate, or <see langword="null"/> when it has
    /// none.</param>
    /// <param name="issuerCertificatesRawData">The raw data of the issuers of the key's certificate.</param>
    /// <returns>The new elliptic-curve key.</returns>
    private DefaultEccSecretKey CreateEcc(
        KeyMetadata metadata,
        string? curveName,
        int curveSizeBits,
        ReadOnlyMemory<byte> protectedPkcs8PrivateKey,
        ReadOnlyMemory<byte>? certificateRawData,
        IReadOnlyList<ReadOnlyMemory<byte>> issuerCertificatesRawData
    ) =>
        new(
            Protector,
            metadata,
            curveName,
            curveSizeBits,
            protectedPkcs8PrivateKey,
            certificateRawData,
            issuerCertificatesRawData
        );

    /// <inheritdoc />
    public EccSecretKey CreateEcc(
        KeyMetadata metadata,
        ECAlgorithm key,
        X509Certificate2? certificate = null
    ) => CreateEcc(metadata, key, certificate, issuerCertificatesRawData: []);

    /// <summary>
    /// Creates an elliptic-curve key by exporting the private key of an elliptic-curve key and protecting it, and
    /// names its curve through the <see cref="IEccCurveCatalog"/>.
    /// </summary>
    /// <param name="metadata">The metadata of the key.</param>
    /// <param name="key">The elliptic-curve key whose private key to export.</param>
    /// <param name="certificate">The certificate of the key, or <see langword="null"/> when it has none.</param>
    /// <param name="issuerCertificatesRawData">The raw data of the issuers of the key's certificate.</param>
    /// <returns>The new elliptic-curve key.</returns>
    private EccSecretKey CreateEcc(
        KeyMetadata metadata,
        ECAlgorithm key,
        X509Certificate2? certificate,
        IReadOnlyList<ReadOnlyMemory<byte>> issuerCertificatesRawData
    ) => CreateAsymmetric<EccSecretKey>(key, certificate, (keyBytes, certificateBytes) =>
        {
            var curveName = GetCurveName(key);
            return CreateEcc(
                metadata,
                curveName,
                key.KeySize,
                keyBytes,
                certificateBytes,
                issuerCertificatesRawData
            );
        });

    /// <summary>
    /// Creates the key that an elliptic-curve private key is imported into: an <see cref="ECDsa"/> key, which reads a
    /// <c>PKCS#8</c> key whatever key usage its attributes name. On Windows, an <see cref="ECDiffieHellman"/> key
    /// refuses a key whose key usage is signing alone, which Windows writes into an <see cref="ECDsa"/> key's
    /// encrypted export.
    /// </summary>
    /// <returns>A new <see cref="ECDsa"/> key without key material.</returns>
    // See ADR-1602.
    private static ECDsa CreateEccImportKey() => ECDsa.Create();

    /// <summary>
    /// Creates the <see cref="CryptographicException"/> that an elliptic-curve import throws in place of the platform's
    /// <see cref="PlatformNotSupportedException"/>, which the platform throws alike for a curve it lacks, for an object
    /// identifier that names no curve and, on Windows, for a public point that is not on its curve.
    /// </summary>
    /// <param name="exception">The platform's exception, which the new exception holds as its inner exception.</param>
    /// <returns>The exception for the import to throw.</returns>
    // See ADR-1609.
    private static CryptographicException CreateUnsupportedCurveException(
        PlatformNotSupportedException exception
    ) => new(UnsupportedCurveMessage, exception);

    /// <inheritdoc />
    public EccSecretKey CreateEccPem(
        KeyMetadata metadata,
        ReadOnlySpan<char> chars,
        X509Certificate2? certificate = null
    )
    {
        using var key = CreateEccImportKey();
        try
        {
            key.ImportFromPem(chars);
        }
        catch (PlatformNotSupportedException exception)
        {
            throw CreateUnsupportedCurveException(exception);
        }

        return CreateEcc(metadata, key, certificate);
    }

    /// <inheritdoc />
    public EccSecretKey CreateEccPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        X509Certificate2? certificate = null
    )
    {
        using var key = CreateEccImportKey();
        int bytesRead;
        try
        {
            key.ImportPkcs8PrivateKey(bytes, out bytesRead);
        }
        catch (PlatformNotSupportedException exception)
        {
            throw CreateUnsupportedCurveException(exception);
        }

        ThrowIfBytesRemain(bytesRead, bytes.Length, "PKCS#8 private key");

        return CreateEcc(metadata, key, certificate);
    }

    /// <inheritdoc />
    public EccSecretKey CreateEccEncryptedPem(
        KeyMetadata metadata,
        ReadOnlySpan<char> chars,
        ReadOnlySpan<char> password,
        X509Certificate2? certificate = null
    )
    {
        using var key = CreateEccImportKey();
        try
        {
            ImportEncryptedPem(key, chars, password);
        }
        catch (PlatformNotSupportedException exception)
        {
            throw CreateUnsupportedCurveException(exception);
        }

        return CreateEcc(metadata, key, certificate);
    }

    /// <inheritdoc />
    public EccSecretKey CreateEccEncryptedPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        ReadOnlySpan<char> password,
        X509Certificate2? certificate = null
    )
    {
        using var key = CreateEccImportKey();
        int bytesRead;
        try
        {
            key.ImportEncryptedPkcs8PrivateKey(password, bytes, out bytesRead);
        }
        catch (PlatformNotSupportedException exception)
        {
            throw CreateUnsupportedCurveException(exception);
        }
        catch (ArgumentOutOfRangeException exception)
        {
            throw CreateMalformedEncryptedKeyException(exception);
        }

        ThrowIfBytesRemain(bytesRead, bytes.Length, "encrypted PKCS#8 private key");

        return CreateEcc(metadata, key, certificate);
    }

    /// <inheritdoc />
    public EccSecretKey CreateEccSpki(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        X509Certificate2? certificate = null
    )
    {
        using var key = ECDsa.Create();
        int bytesRead;
        try
        {
            key.ImportSubjectPublicKeyInfo(bytes, out bytesRead);
        }
        catch (PlatformNotSupportedException exception)
        {
            throw CreateUnsupportedCurveException(exception);
        }

        ThrowIfBytesRemain(bytesRead, bytes.Length, "SubjectPublicKeyInfo public key");

        return CreateEccPublicKey(metadata, key, certificate);
    }

    /// <inheritdoc />
    public EccSecretKey CreateEccRemote(
        KeyMetadata metadata,
        ReadOnlySpan<byte> subjectPublicKeyInfo,
        RemoteKeyBinding binding
    )
    {
        ArgumentNullException.ThrowIfNull(binding);
        if (binding.Algorithm is not (RemoteSigningAlgorithm or RemoteKeyAgreementAlgorithm))
            throw new ArgumentException(
                "The mapping row of an elliptic-curve key must sign or agree keys.",
                nameof(binding)
            );
        RequireSecretType(binding, SecretKeyTypes.Ecc);

        using var key = ECDsa.Create();
        try
        {
            key.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo, out _);
        }
        catch (PlatformNotSupportedException exception)
        {
            throw CreateUnsupportedCurveException(exception);
        }

        RequireKeySizeBits(binding, key.KeySize);

        var curveName = GetCurveName(key);
        if (!string.Equals(curveName, binding.Algorithm.Curve, StringComparison.Ordinal))
            throw new ArgumentException(
                $"The remote key's curve '{curveName}' differs from the curve '{binding.Algorithm.Curve}' of its mapping row.",
                nameof(subjectPublicKeyInfo)
            );

        var subjectPublicKeyInfoBytes = subjectPublicKeyInfo.ToArray();
        return new RemoteEccSecretKey(
            metadata,
            curveName,
            key.KeySize,
            subjectPublicKeyInfoBytes,
            binding
        );
    }

    #endregion

    #region AKP

    // ML-DSA's PKCS#8, SubjectPublicKeyInfo and PEM members are [Experimental] (SYSLIB5006) but spec-fixed (RFC 9881).
    // See NCodeGroup/Jose ADR-1118 and ADR-1590.
#pragma warning disable SYSLIB5006

    /// <inheritdoc />
    public AkpSecretKey CreateAkp(
        KeyMetadata metadata,
        MLDsa key,
        X509Certificate2? certificate = null
    ) => CreateAkp(metadata, key, certificate, issuerCertificatesRawData: []);

    /// <summary>
    /// Creates an <c>AKP</c> key by exporting the private key of an <c>ML-DSA</c> key and protecting it.
    /// </summary>
    /// <param name="metadata">The metadata of the key.</param>
    /// <param name="key">The <c>ML-DSA</c> key whose private key to export.</param>
    /// <param name="certificate">The certificate of the key, or <see langword="null"/> when it has none.</param>
    /// <param name="issuerCertificatesRawData">The raw data of the issuers of the key's certificate.</param>
    /// <returns>The new <c>AKP</c> key.</returns>
    // See ADR-1620 decision 2.
    private DefaultAkpSecretKey CreateAkp(
        KeyMetadata metadata,
        MLDsa key,
        X509Certificate2? certificate,
        IReadOnlyList<ReadOnlyMemory<byte>> issuerCertificatesRawData
    )
    {
        ArgumentNullException.ThrowIfNull(key);

        var protectedPkcs8PrivateKey = ExportProtectedPkcs8PrivateKey(key);
        var publicKey = key.ExportMLDsaPublicKey();
        var certificateRawData = certificate?.Export(X509ContentType.Cert);
        return new DefaultAkpSecretKey(
            Protector,
            metadata,
            key.Algorithm,
            protectedPkcs8PrivateKey,
            publicKey,
            certificateRawData is null ? null : (ReadOnlyMemory<byte>?)certificateRawData,
            issuerCertificatesRawData
        );
    }

    /// <inheritdoc />
    public AkpSecretKey CreateAkpPublicKey(
        KeyMetadata metadata,
        MLDsa publicKey,
        X509Certificate2? certificate = null
    )
    {
        ArgumentNullException.ThrowIfNull(publicKey);

        var rawPublicKey = publicKey.ExportMLDsaPublicKey();
        var certificateRawData = certificate?.Export(X509ContentType.Cert);
        return new PublicAkpSecretKey(
            metadata,
            publicKey.Algorithm,
            rawPublicKey,
            certificateRawData is null ? null : (ReadOnlyMemory<byte>?)certificateRawData
        );
    }

    /// <inheritdoc />
    public AkpSecretKey CreateAkpPem(
        KeyMetadata metadata,
        ReadOnlySpan<char> chars,
        X509Certificate2? certificate = null
    )
    {
        using var key = MLDsa.ImportFromPem(chars);
        return CreateAkp(metadata, key, certificate);
    }

    /// <inheritdoc />
    public AkpSecretKey CreateAkpPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        X509Certificate2? certificate = null
    )
    {
        using var key = MLDsa.ImportPkcs8PrivateKey(bytes);
        return CreateAkp(metadata, key, certificate);
    }

    /// <inheritdoc />
    public AkpSecretKey CreateAkpEncryptedPem(
        KeyMetadata metadata,
        ReadOnlySpan<char> chars,
        ReadOnlySpan<char> password,
        X509Certificate2? certificate = null
    )
    {
        using var key = ImportMLDsaEncryptedPem(chars, password);
        return CreateAkp(metadata, key, certificate);
    }

    /// <summary>
    /// Imports the one encrypted private key of a <c>PEM</c> as an <c>ML-DSA</c> key, and names
    /// <paramref name="chars"/> in the <see cref="ArgumentException"/> for a <c>PEM</c> that holds no encrypted private
    /// key, or more than one.
    /// </summary>
    /// <param name="chars">The encrypted private key using <c>PEM</c> encoding.</param>
    /// <param name="password">The password that decrypts the private key.</param>
    /// <returns>The <c>ML-DSA</c> key.</returns>
    /// <exception cref="ArgumentException">The <c>PEM</c> holds no encrypted private key, or more than one.</exception>
    /// <exception cref="CryptographicException">The private key's ciphertext is truncated.</exception>
    private static MLDsa ImportMLDsaEncryptedPem(
        ReadOnlySpan<char> chars,
        ReadOnlySpan<char> password
    )
    {
        try
        {
            return MLDsa.ImportFromEncryptedPem(chars, password);
        }
        catch (ArgumentOutOfRangeException exception)
        {
            throw CreateMalformedEncryptedKeyException(exception);
        }
        catch (ArgumentException exception)
        {
            throw new ArgumentException(NotOneEncryptedPrivateKeyMessage, nameof(chars), exception);
        }
    }

    /// <inheritdoc />
    public AkpSecretKey CreateAkpEncryptedPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        ReadOnlySpan<char> password,
        X509Certificate2? certificate = null
    )
    {
        using var key = ImportMLDsaEncryptedPkcs8(bytes, password);
        return CreateAkp(metadata, key, certificate);
    }

    /// <summary>
    /// Decrypts an encrypted <c>PKCS#8</c> private key as an <c>ML-DSA</c> key.
    /// </summary>
    /// <param name="bytes">The encrypted private key using <c>PKCS#8</c> encoding.</param>
    /// <param name="password">The password that decrypts the private key.</param>
    /// <param name="failures">The failures of the families tried so far, which a failed decryption adds to.</param>
    /// <returns>The <c>ML-DSA</c> key, or <see langword="null"/> when the private key doesn't decrypt as
    /// one.</returns>
    private static MLDsa? TryImportMLDsaEncryptedPkcs8(
        ReadOnlySpan<byte> bytes,
        ReadOnlySpan<char> password,
        List<CryptographicException> failures
    )
    {
        try
        {
            return ImportMLDsaEncryptedPkcs8(bytes, password);
        }
        catch (CryptographicException exception)
        {
            failures.Add(exception);
            return null;
        }
    }

    /// <inheritdoc />
    public AkpSecretKey CreateAkpSpki(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        X509Certificate2? certificate = null
    )
    {
        using var key = MLDsa.ImportSubjectPublicKeyInfo(bytes);
        return CreateAkpPublicKey(metadata, key, certificate);
    }

    /// <inheritdoc />
    // See ADR-1604.
    public AkpSecretKey CreateAkpRemote(
        KeyMetadata metadata,
        ReadOnlySpan<byte> subjectPublicKeyInfo,
        RemoteKeyBinding binding
    )
    {
        ArgumentNullException.ThrowIfNull(binding);
        if (binding.Algorithm is not RemoteSigningAlgorithm { IsExternalMu: true })
            throw new ArgumentException(
                "The mapping row of an ML-DSA key must sign the message representative.",
                nameof(binding)
            );
        RequireSecretType(binding, SecretKeyTypes.Akp);

        if (
            !MlDsaParameterSets.TryGetByName(binding.Algorithm.Curve, out var algorithm)
            || !MlDsaOidsByName.TryGetValue(algorithm.Name, out var oid)
        )
            throw new ArgumentException(
                $"The mapping row's parameter set '{binding.Algorithm.Curve}' is not an ML-DSA parameter set.",
                nameof(binding)
            );
        RequireKeySizeBits(binding, algorithm.PublicKeySizeInBytes * 8);

        var publicKey = ReadRemotePublicKey(
            subjectPublicKeyInfo,
            oid,
            algorithm.PublicKeySizeInBytes
        );
        var subjectPublicKeyInfoBytes = subjectPublicKeyInfo.ToArray();
        return new RemoteAkpSecretKey(
            metadata,
            algorithm,
            publicKey,
            subjectPublicKeyInfoBytes,
            binding
        );
    }

    /// <summary>
    /// Exports the private key of an <c>ML-DSA</c> key as <c>PKCS#8</c> into a sensitive buffer, which it grows until
    /// the key fits, and protects the exported bytes.
    /// </summary>
    /// <param name="key">The <c>ML-DSA</c> key whose private key to export.</param>
    /// <returns>The <c>PKCS#8</c> private key, as the <see cref="Protector"/> protected it.</returns>
    private ReadOnlyMemory<byte> ExportProtectedPkcs8PrivateKey(MLDsa key)
    {
        using var buffer = BufferFactory.CreateContiguousBufferWriter(isSensitive: true);
        BufferWriter.WriteWithGrowth(
            buffer,
            key,
            static (source, span, out written) =>
                source.TryExportPkcs8PrivateKey(span, out written),
            SecureMemoryPool<byte>.PageSize
        );
        return Protector.Protect(buffer.WrittenSpan);
    }

#pragma warning restore SYSLIB5006

    #endregion

    #region Family Detection

    /// <inheritdoc />
    public AsymmetricSecretKey CreatePkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        X509Certificate2? certificate = null
    )
    {
        var algorithm = Pkcs8AlgorithmIdentifier.Read(bytes);
        return algorithm switch
        {
            RsaEncryptionOid => CreateRsaPkcs8(metadata, bytes, certificate),
            EcPublicKeyOid => CreateEccPkcs8(metadata, bytes, certificate),
            MlDsa44Oid or MlDsa65Oid or MlDsa87Oid => CreateAkpPkcs8(metadata, bytes, certificate),
            _ when MlKemOidsByName.Values.Contains(algorithm) => CreateMlKemPkcs8(
                metadata,
                bytes,
                certificate
            ),
            _ when SlhDsaOidsByName.Values.Contains(algorithm) => CreateSlhDsaPkcs8(
                metadata,
                bytes,
                certificate
            ),
            _ when CompositeMlDsaAlgorithms.TryGetByOid(algorithm, out _) =>
                CreateCompositeMlDsaPkcs8(metadata, bytes, certificate),
            _ => throw new NotSupportedException(
                $"The PKCS#8 private key's algorithm '{algorithm}' is of a family the model has no key type for."
            ),
        };
    }

    /// <inheritdoc />
    public AsymmetricSecretKey CreatePem(
        KeyMetadata metadata,
        ReadOnlySpan<char> chars,
        X509Certificate2? certificate = null
    )
    {
        var label = FindPrivateKeyPem(chars, out var block, out var base64Data);
        var privateKey = chars[block];
        switch (label)
        {
            case RsaPemLabel:
                return CreateRsaPem(metadata, privateKey, certificate);
            case EcPemLabel:
                return CreateEccPem(metadata, privateKey, certificate);
            case EncryptedPkcs8PemLabel:
                throw new ArgumentException(
                    "The PEM holds an encrypted private key, which CreateEncryptedPem imports with its password.",
                    nameof(chars)
                );
        }

        var base64 = chars[base64Data];
        using var _ = BinaryTextEncoding.RentDecoded(
            base64,
            BinaryTextFormat.Base64,
            isSensitive: true,
            out Span<byte> pkcs8
        );
        return CreatePkcs8(metadata, pkcs8, certificate);
    }

    /// <summary>
    /// Finds the one private key among a <c>PEM</c>'s blocks, skipping each block with another label, such as a
    /// certificate or a public key.
    /// </summary>
    /// <param name="chars">The <c>PEM</c> to search.</param>
    /// <param name="block">The range of the private key's whole block, as offsets into
    /// <paramref name="chars"/>.</param>
    /// <param name="base64Data">The range of the private key's base64 text, as offsets into
    /// <paramref name="chars"/>.</param>
    /// <returns>The private key's label: <see cref="Pkcs8PemLabel"/>, <see cref="EncryptedPkcs8PemLabel"/>,
    /// <see cref="RsaPemLabel"/> or <see cref="EcPemLabel"/>.</returns>
    /// <exception cref="ArgumentException">The <c>PEM</c> holds no private key, or more than one.</exception>
    private static string FindPrivateKeyPem(
        ReadOnlySpan<char> chars,
        out Range block,
        out Range base64Data
    )
    {
        string? privateKeyLabel = null;
        block = default;
        base64Data = default;
        var offset = 0;
        var remaining = chars;
        while (PemEncoding.TryFind(remaining, out var fields))
        {
            string? label = remaining[fields.Label] switch
            {
                Pkcs8PemLabel => Pkcs8PemLabel,
                EncryptedPkcs8PemLabel => EncryptedPkcs8PemLabel,
                RsaPemLabel => RsaPemLabel,
                EcPemLabel => EcPemLabel,
                _ => null,
            };
            if (label is not null)
            {
                if (privateKeyLabel is not null)
                    throw new ArgumentException(
                        "The PEM holds more than one private key.",
                        nameof(chars)
                    );

                privateKeyLabel = label;
                var blockStart = offset + fields.Location.Start.Value;
                var blockEnd = offset + fields.Location.End.Value;
                block = blockStart..blockEnd;
                var start = offset + fields.Base64Data.Start.Value;
                var end = offset + fields.Base64Data.End.Value;
                base64Data = start..end;
            }

            offset += fields.Location.End.Value;
            remaining = chars[offset..];
        }

        return privateKeyLabel
            ?? throw new ArgumentException("The PEM holds no private key.", nameof(chars));
    }

    /// <inheritdoc />
    public AsymmetricSecretKey CreateEncryptedPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        ReadOnlySpan<char> password,
        X509Certificate2? certificate = null
    )
    {
        // The algorithm identifier is inside the ciphertext, and the BCL decrypts a key only as the family it imports,
        // so each family's decryption is tried in turn; a failure after a family decrypts the key is thrown as it is.
        // See ADR-1596 decision 4, ADR-1600 decision 3, ADR-1602 and ADR-1605 decision 6.
        var failures = new List<CryptographicException>();

        using var rsa = RSA.Create();
        if (TryImportEncryptedPkcs8(rsa, bytes, password, failures))
            return CreateRsa(metadata, rsa, certificate);

        using var ecc = CreateEccImportKey();
        if (TryImportEncryptedPkcs8(ecc, bytes, password, failures))
            return CreateEcc(metadata, ecc, certificate);

        if (MLDsa.IsSupported)
        {
            using var mlDsa = TryImportMLDsaEncryptedPkcs8(bytes, password, failures);
            if (mlDsa is not null)
                return CreateAkp(metadata, mlDsa, certificate);
        }

        using var mlKem = TryImportMLKemEncryptedPkcs8(bytes, password, failures);
        if (mlKem is not null)
            return CreateMlKem(metadata, mlKem, certificate);

        using var slhDsa = TryImportSlhDsaEncryptedPkcs8(bytes, password, failures);
        if (slhDsa is not null)
            return CreateSlhDsa(metadata, slhDsa, certificate);

        using var compositeMLDsa = TryImportCompositeMLDsaEncryptedPkcs8(bytes, password, failures);
        if (compositeMLDsa is not null)
            return CreateCompositeMlDsa(metadata, compositeMLDsa, certificate);

        var innerException = new AggregateException(failures);
        throw new CryptographicException(
            "The password does not decrypt the private key, or the key is of a family the model has no key type for.",
            innerException
        );
    }

    /// <summary>
    /// Decrypts an encrypted <c>PKCS#8</c> private key as the family of the given key, which takes the private key,
    /// and rejects bytes that follow it.
    /// </summary>
    /// <param name="key">The key of the family to decrypt the private key as.</param>
    /// <param name="bytes">The encrypted private key using <c>PKCS#8</c> encoding.</param>
    /// <param name="password">The password that decrypts the private key.</param>
    /// <param name="failures">The failures of the families tried so far, which a failed decryption adds to.</param>
    /// <returns><see langword="true"/> when the private key decrypts as the key's family; otherwise
    /// <see langword="false"/>.</returns>
    /// <exception cref="CryptographicException">The private key decrypts, and bytes follow it.</exception>
    private static bool TryImportEncryptedPkcs8(
        AsymmetricAlgorithm key,
        ReadOnlySpan<byte> bytes,
        ReadOnlySpan<char> password,
        List<CryptographicException> failures
    )
    {
        int bytesRead;
        try
        {
            key.ImportEncryptedPkcs8PrivateKey(password, bytes, out bytesRead);
        }
        catch (CryptographicException exception)
        {
            failures.Add(exception);
            return false;
        }
        catch (ArgumentOutOfRangeException exception)
        {
            var malformed = CreateMalformedEncryptedKeyException(exception);
            failures.Add(malformed);
            return false;
        }
        catch (PlatformNotSupportedException exception) when (key is ECAlgorithm)
        {
            // See ADR-1609.
            var curveException = CreateUnsupportedCurveException(exception);
            failures.Add(curveException);
            return false;
        }

        ThrowIfBytesRemain(bytesRead, bytes.Length, "encrypted PKCS#8 private key");
        return true;
    }

    /// <inheritdoc />
    public AsymmetricSecretKey CreateEncryptedPem(
        KeyMetadata metadata,
        ReadOnlySpan<char> chars,
        ReadOnlySpan<char> password,
        X509Certificate2? certificate = null
    )
    {
        var label = FindPrivateKeyPem(chars, out _, out var base64Data);
        if (label != EncryptedPkcs8PemLabel)
            throw new ArgumentException(
                "The PEM holds a private key that is not encrypted, which CreatePem imports.",
                nameof(chars)
            );

        var base64 = chars[base64Data];
        using var lease = BinaryTextEncoding.RentDecoded(
            base64,
            BinaryTextFormat.Base64,
            isSensitive: false,
            out Span<byte> encryptedPkcs8
        );
        return CreateEncryptedPkcs8(metadata, encryptedPkcs8, password, certificate);
    }

    #endregion

    #region Remote

    /// <summary>
    /// Throws when the secret type of a remote key's mapping row is not the secret type that the key's family
    /// requires.
    /// </summary>
    /// <param name="binding">The remote key's binding, whose mapping row to check.</param>
    /// <param name="secretType">The secret type that the key's family requires.</param>
    /// <exception cref="ArgumentException">The mapping row's secret type is not the required one.</exception>
    private static void RequireSecretType(RemoteKeyBinding binding, string secretType)
    {
        if (!string.Equals(binding.Algorithm.SecretType, secretType, StringComparison.Ordinal))
            throw new ArgumentException(
                $"The mapping row's secret type '{binding.Algorithm.SecretType}' is not '{secretType}'.",
                nameof(binding)
            );
    }

    /// <summary>
    /// Throws when the size of a remote key differs from the size of its mapping row.
    /// </summary>
    /// <param name="binding">The remote key's binding, whose mapping row to check.</param>
    /// <param name="keySizeBits">The size of the remote key in bits.</param>
    /// <exception cref="ArgumentException">The remote key's size differs from the size of its mapping row.</exception>
    private static void RequireKeySizeBits(RemoteKeyBinding binding, int keySizeBits)
    {
        if (binding.Algorithm.KeySizeBits != keySizeBits)
            throw new ArgumentException(
                $"The remote key's size '{keySizeBits}' bits differs from the size '{binding.Algorithm.KeySizeBits}' bits of its mapping row.",
                nameof(binding)
            );
    }

    /// <summary>
    /// Reads the raw public key of a remote <c>ML-DSA</c>, <c>SLH-DSA</c> or <c>ML-KEM</c> key from its
    /// <c>SubjectPublicKeyInfo</c> without the platform's implementation of the algorithm, and checks the algorithm
    /// identifier and the length.
    /// </summary>
    /// <param name="subjectPublicKeyInfo">The public key encoded as <c>SubjectPublicKeyInfo</c> (SPKI) DER.</param>
    /// <param name="oid">The algorithm identifier that the key's parameter set requires.</param>
    /// <param name="publicKeySizeInBytes">The size in bytes of the raw public key of the parameter set.</param>
    /// <returns>The raw public key.</returns>
    /// <exception cref="ArgumentException">The algorithm identifier or the length of the public key is not the
    /// parameter set's.</exception>
    /// <exception cref="CryptographicException">The bytes are not a <c>SubjectPublicKeyInfo</c>.</exception>
    // See ADR-1604 decision 2.
    private static byte[] ReadRemotePublicKey(
        ReadOnlySpan<byte> subjectPublicKeyInfo,
        string oid,
        int publicKeySizeInBytes
    )
    {
        var publicKey = PublicKey.CreateFromSubjectPublicKeyInfo(
            subjectPublicKeyInfo,
            out var bytesRead
        );
        ThrowIfBytesRemain(
            bytesRead,
            subjectPublicKeyInfo.Length,
            "SubjectPublicKeyInfo public key"
        );

        if (!string.Equals(publicKey.Oid.Value, oid, StringComparison.Ordinal))
            throw new ArgumentException(
                $"The remote key's algorithm identifier '{publicKey.Oid.Value}' is not '{oid}'.",
                nameof(subjectPublicKeyInfo)
            );

        var rawPublicKey = publicKey.EncodedKeyValue.RawData;
        if (rawPublicKey.Length != publicKeySizeInBytes)
            throw new ArgumentException(
                $"The remote key's public key of {rawPublicKey.Length} bytes is not the {publicKeySizeInBytes} bytes of its parameter set.",
                nameof(subjectPublicKeyInfo)
            );

        return rawPublicKey;
    }

    #endregion

    #region ML-KEM

    // ML-KEM's PKCS#8, SubjectPublicKeyInfo and PEM members are [Experimental] (SYSLIB5006) but spec-fixed (RFC 9935).
    // See ADR-1597.
#pragma warning disable SYSLIB5006

    /// <inheritdoc />
    public MlKemSecretKey CreateMlKem(
        KeyMetadata metadata,
        MLKem key,
        X509Certificate2? certificate = null
    )
    {
        ArgumentNullException.ThrowIfNull(key);

        var protectedPkcs8PrivateKey = ExportProtectedPkcs8PrivateKey(key);
        var publicKey = key.ExportEncapsulationKey();
        var certificateRawData = certificate?.Export(X509ContentType.Cert);
        return new DefaultMlKemSecretKey(
            Protector,
            metadata,
            key.Algorithm,
            protectedPkcs8PrivateKey,
            publicKey,
            certificateRawData is null ? null : (ReadOnlyMemory<byte>?)certificateRawData
        );
    }

    /// <inheritdoc />
    public MlKemSecretKey CreateMlKemPublicKey(
        KeyMetadata metadata,
        MLKem publicKey,
        X509Certificate2? certificate = null
    )
    {
        ArgumentNullException.ThrowIfNull(publicKey);

        var rawPublicKey = publicKey.ExportEncapsulationKey();
        var certificateRawData = certificate?.Export(X509ContentType.Cert);
        return new PublicMlKemSecretKey(
            metadata,
            publicKey.Algorithm,
            rawPublicKey,
            certificateRawData is null ? null : (ReadOnlyMemory<byte>?)certificateRawData
        );
    }

    /// <inheritdoc />
    public MlKemSecretKey CreateMlKemPem(
        KeyMetadata metadata,
        ReadOnlySpan<char> chars,
        X509Certificate2? certificate = null
    )
    {
        using var key = MLKem.ImportFromPem(chars);
        return CreateMlKem(metadata, key, certificate);
    }

    /// <inheritdoc />
    public MlKemSecretKey CreateMlKemPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        X509Certificate2? certificate = null
    )
    {
        using var key = MLKem.ImportPkcs8PrivateKey(bytes);
        return CreateMlKem(metadata, key, certificate);
    }

    /// <inheritdoc />
    public MlKemSecretKey CreateMlKemEncryptedPem(
        KeyMetadata metadata,
        ReadOnlySpan<char> chars,
        ReadOnlySpan<char> password,
        X509Certificate2? certificate = null
    )
    {
        MLKem key;
        try
        {
            key = MLKem.ImportFromEncryptedPem(chars, password);
        }
        catch (ArgumentOutOfRangeException exception)
        {
            throw CreateMalformedEncryptedKeyException(exception);
        }
        catch (ArgumentException exception)
        {
            throw new ArgumentException(NotOneEncryptedPrivateKeyMessage, nameof(chars), exception);
        }

        using (key)
            return CreateMlKem(metadata, key, certificate);
    }

    /// <inheritdoc />
    public MlKemSecretKey CreateMlKemEncryptedPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        ReadOnlySpan<char> password,
        X509Certificate2? certificate = null
    )
    {
        using var key = ImportMLKemEncryptedPkcs8(bytes, password);
        return CreateMlKem(metadata, key, certificate);
    }

    /// <summary>
    /// Decrypts an encrypted <c>PKCS#8</c> private key as an <c>ML-KEM</c> key, where the platform supports
    /// <c>ML-KEM</c>.
    /// </summary>
    /// <param name="bytes">The encrypted private key using <c>PKCS#8</c> encoding.</param>
    /// <param name="password">The password that decrypts the private key.</param>
    /// <param name="failures">The failures of the families tried so far, which a failed decryption adds to.</param>
    /// <returns>The <c>ML-KEM</c> key, or <see langword="null"/> when the platform does not support <c>ML-KEM</c> or
    /// the private key doesn't decrypt as one.</returns>
    // See ADR-1600 decision 3.
    private static MLKem? TryImportMLKemEncryptedPkcs8(
        ReadOnlySpan<byte> bytes,
        ReadOnlySpan<char> password,
        List<CryptographicException> failures
    )
    {
        if (!MLKem.IsSupported)
            return null;

        try
        {
            return ImportMLKemEncryptedPkcs8(bytes, password);
        }
        catch (CryptographicException exception)
        {
            failures.Add(exception);
            return null;
        }
    }

    /// <inheritdoc />
    public MlKemSecretKey CreateMlKemSpki(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        X509Certificate2? certificate = null
    )
    {
        using var key = MLKem.ImportSubjectPublicKeyInfo(bytes);
        return CreateMlKemPublicKey(metadata, key, certificate);
    }

    /// <inheritdoc />
    // See ADR-1604.
    public MlKemSecretKey CreateMlKemRemote(
        KeyMetadata metadata,
        ReadOnlySpan<byte> subjectPublicKeyInfo,
        RemoteKeyBinding binding
    )
    {
        ArgumentNullException.ThrowIfNull(binding);
        if (binding.Algorithm is not RemoteKeyEncapsulationAlgorithm)
            throw new ArgumentException(
                "The mapping row of an ML-KEM key must decapsulate.",
                nameof(binding)
            );
        RequireSecretType(binding, SecretKeyTypes.MlKem);

        if (
            !MlKemParameterSets.TryGetByName(binding.Algorithm.Curve, out var algorithm)
            || !MlKemOidsByName.TryGetValue(algorithm.Name, out var oid)
        )
            throw new ArgumentException(
                $"The mapping row's parameter set '{binding.Algorithm.Curve}' is not an ML-KEM parameter set.",
                nameof(binding)
            );
        RequireKeySizeBits(binding, algorithm.EncapsulationKeySizeInBytes * 8);

        var publicKey = ReadRemotePublicKey(
            subjectPublicKeyInfo,
            oid,
            algorithm.EncapsulationKeySizeInBytes
        );
        var subjectPublicKeyInfoBytes = subjectPublicKeyInfo.ToArray();
        return new RemoteMlKemSecretKey(
            metadata,
            algorithm,
            publicKey,
            subjectPublicKeyInfoBytes,
            binding
        );
    }

    /// <summary>
    /// Exports the specified key as <c>PKCS#8</c> into a rented sensitive buffer, growing the buffer until the export
    /// succeeds, and returns the key protected in memory.
    /// </summary>
    /// <param name="key">The <see cref="MLKem"/> key to export.</param>
    /// <returns>The <c>PKCS#8</c> private key, protected in memory.</returns>
    private ReadOnlyMemory<byte> ExportProtectedPkcs8PrivateKey(MLKem key)
    {
        using var buffer = BufferFactory.CreateContiguousBufferWriter(isSensitive: true);
        BufferWriter.WriteWithGrowth(
            buffer,
            key,
            static (source, span, out written) =>
                source.TryExportPkcs8PrivateKey(span, out written),
            SecureMemoryPool<byte>.PageSize
        );
        return Protector.Protect(buffer.WrittenSpan);
    }

#pragma warning restore SYSLIB5006

    #endregion

    #region SLH-DSA

    // .NET 10's SlhDsa type is [Experimental] (SYSLIB5006), but FIPS 205 fixes the algorithm and RFC 9909 its
    // encodings.
    // See ADR-1597.
#pragma warning disable SYSLIB5006

    /// <inheritdoc />
    public SlhDsaSecretKey CreateSlhDsa(
        KeyMetadata metadata,
        SlhDsa key,
        X509Certificate2? certificate = null
    )
    {
        ArgumentNullException.ThrowIfNull(key);

        var protectedPkcs8PrivateKey = ExportProtectedPkcs8PrivateKey(key);
        var publicKey = key.ExportSlhDsaPublicKey();
        var certificateRawData = certificate?.Export(X509ContentType.Cert);
        return new DefaultSlhDsaSecretKey(
            Protector,
            metadata,
            key.Algorithm,
            protectedPkcs8PrivateKey,
            publicKey,
            certificateRawData is null ? null : (ReadOnlyMemory<byte>?)certificateRawData
        );
    }

    /// <inheritdoc />
    public SlhDsaSecretKey CreateSlhDsaPublicKey(
        KeyMetadata metadata,
        SlhDsa publicKey,
        X509Certificate2? certificate = null
    )
    {
        ArgumentNullException.ThrowIfNull(publicKey);

        var rawPublicKey = publicKey.ExportSlhDsaPublicKey();
        var certificateRawData = certificate?.Export(X509ContentType.Cert);
        return new PublicSlhDsaSecretKey(
            metadata,
            publicKey.Algorithm,
            rawPublicKey,
            certificateRawData is null ? null : (ReadOnlyMemory<byte>?)certificateRawData
        );
    }

    /// <inheritdoc />
    public SlhDsaSecretKey CreateSlhDsaPem(
        KeyMetadata metadata,
        ReadOnlySpan<char> chars,
        X509Certificate2? certificate = null
    )
    {
        using var key = SlhDsa.ImportFromPem(chars);
        return CreateSlhDsa(metadata, key, certificate);
    }

    /// <inheritdoc />
    public SlhDsaSecretKey CreateSlhDsaPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        X509Certificate2? certificate = null
    )
    {
        using var key = SlhDsa.ImportPkcs8PrivateKey(bytes);
        return CreateSlhDsa(metadata, key, certificate);
    }

    /// <inheritdoc />
    public SlhDsaSecretKey CreateSlhDsaEncryptedPem(
        KeyMetadata metadata,
        ReadOnlySpan<char> chars,
        ReadOnlySpan<char> password,
        X509Certificate2? certificate = null
    )
    {
        SlhDsa key;
        try
        {
            key = SlhDsa.ImportFromEncryptedPem(chars, password);
        }
        catch (ArgumentOutOfRangeException exception)
        {
            throw CreateMalformedEncryptedKeyException(exception);
        }
        catch (ArgumentException exception)
        {
            throw new ArgumentException(NotOneEncryptedPrivateKeyMessage, nameof(chars), exception);
        }

        using (key)
            return CreateSlhDsa(metadata, key, certificate);
    }

    /// <inheritdoc />
    public SlhDsaSecretKey CreateSlhDsaEncryptedPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        ReadOnlySpan<char> password,
        X509Certificate2? certificate = null
    )
    {
        using var key = ImportSlhDsaEncryptedPkcs8(bytes, password);
        return CreateSlhDsa(metadata, key, certificate);
    }

    /// <summary>
    /// Decrypts an encrypted <c>PKCS#8</c> private key as an <c>SLH-DSA</c> key, where the platform supports
    /// <c>SLH-DSA</c>.
    /// </summary>
    /// <param name="bytes">The encrypted private key using <c>PKCS#8</c> encoding.</param>
    /// <param name="password">The password that decrypts the private key.</param>
    /// <param name="failures">The failures of the families tried so far, which a failed decryption adds to.</param>
    /// <returns>The <c>SLH-DSA</c> key, or <see langword="null"/> when the platform does not support <c>SLH-DSA</c> or
    /// the private key doesn't decrypt as one.</returns>
    // See ADR-1600 decision 3.
    private static SlhDsa? TryImportSlhDsaEncryptedPkcs8(
        ReadOnlySpan<byte> bytes,
        ReadOnlySpan<char> password,
        List<CryptographicException> failures
    )
    {
        if (!SlhDsa.IsSupported)
            return null;

        try
        {
            return ImportSlhDsaEncryptedPkcs8(bytes, password);
        }
        catch (CryptographicException exception)
        {
            failures.Add(exception);
            return null;
        }
    }

    /// <inheritdoc />
    public SlhDsaSecretKey CreateSlhDsaSpki(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        X509Certificate2? certificate = null
    )
    {
        using var key = SlhDsa.ImportSubjectPublicKeyInfo(bytes);
        return CreateSlhDsaPublicKey(metadata, key, certificate);
    }

    /// <inheritdoc />
    // See ADR-1604.
    public SlhDsaSecretKey CreateSlhDsaRemote(
        KeyMetadata metadata,
        ReadOnlySpan<byte> subjectPublicKeyInfo,
        RemoteKeyBinding binding
    )
    {
        ArgumentNullException.ThrowIfNull(binding);
        if (
            binding.Algorithm
            is not RemoteSigningAlgorithm { IsExternalMu: false, DigestAlgorithm: null }
        )
            throw new ArgumentException(
                "The mapping row of an SLH-DSA key must sign the whole signing input.",
                nameof(binding)
            );
        RequireSecretType(binding, SecretKeyTypes.SlhDsa);

        if (
            !SlhDsaParameterSets.TryGetByName(binding.Algorithm.Curve, out var algorithm)
            || !SlhDsaOidsByName.TryGetValue(algorithm.Name, out var oid)
        )
            throw new ArgumentException(
                $"The mapping row's parameter set '{binding.Algorithm.Curve}' is not an SLH-DSA parameter set.",
                nameof(binding)
            );
        RequireKeySizeBits(binding, algorithm.PublicKeySizeInBytes * 8);

        var publicKey = ReadRemotePublicKey(
            subjectPublicKeyInfo,
            oid,
            algorithm.PublicKeySizeInBytes
        );
        var subjectPublicKeyInfoBytes = subjectPublicKeyInfo.ToArray();
        return new RemoteSlhDsaSecretKey(
            metadata,
            algorithm,
            publicKey,
            subjectPublicKeyInfoBytes,
            binding
        );
    }

    /// <summary>
    /// Exports the specified key as <c>PKCS#8</c> into a rented sensitive buffer, growing the buffer until the export
    /// succeeds, and returns the key protected in memory.
    /// </summary>
    /// <param name="key">The <see cref="SlhDsa"/> key to export.</param>
    /// <returns>The <c>PKCS#8</c> private key, protected in memory.</returns>
    private ReadOnlyMemory<byte> ExportProtectedPkcs8PrivateKey(SlhDsa key)
    {
        using var buffer = BufferFactory.CreateContiguousBufferWriter(isSensitive: true);
        BufferWriter.WriteWithGrowth(
            buffer,
            key,
            static (source, span, out written) =>
                source.TryExportPkcs8PrivateKey(span, out written),
            SecureMemoryPool<byte>.PageSize
        );
        return Protector.Protect(buffer.WrittenSpan);
    }

#pragma warning restore SYSLIB5006

    #endregion

    #region Composite ML-DSA

    // .NET 10's CompositeMLDsa type is [Experimental] (SYSLIB5006), but RFC 10073 fixes the algorithm and its
    // encodings.
    // See ADR-1605.
#pragma warning disable SYSLIB5006

    /// <inheritdoc />
    public CompositeMlDsaSecretKey CreateCompositeMlDsa(
        KeyMetadata metadata,
        CompositeMLDsa key,
        X509Certificate2? certificate = null
    )
    {
        ArgumentNullException.ThrowIfNull(key);

        var algorithm = key.Algorithm;
        CompositeMlDsaAlgorithms.ThrowIfNotSupported(algorithm);
        var keySizeBits = CompositeMlDsaAlgorithms.GetKeySizeBits(algorithm);

        var protectedPkcs8PrivateKey = ExportProtectedPkcs8PrivateKey(key);
        var publicKey = key.ExportCompositeMLDsaPublicKey();
        var certificateRawData = certificate?.Export(X509ContentType.Cert);
        return new DefaultCompositeMlDsaSecretKey(
            Protector,
            metadata,
            algorithm,
            keySizeBits,
            protectedPkcs8PrivateKey,
            publicKey,
            certificateRawData is null ? null : (ReadOnlyMemory<byte>?)certificateRawData
        );
    }

    /// <inheritdoc />
    public CompositeMlDsaSecretKey CreateCompositeMlDsaPublicKey(
        KeyMetadata metadata,
        CompositeMLDsa publicKey,
        X509Certificate2? certificate = null
    )
    {
        ArgumentNullException.ThrowIfNull(publicKey);

        var algorithm = publicKey.Algorithm;
        CompositeMlDsaAlgorithms.ThrowIfNotSupported(algorithm);
        var keySizeBits = CompositeMlDsaAlgorithms.GetKeySizeBits(algorithm);

        var rawPublicKey = publicKey.ExportCompositeMLDsaPublicKey();
        var certificateRawData = certificate?.Export(X509ContentType.Cert);
        return new PublicCompositeMlDsaSecretKey(
            metadata,
            algorithm,
            keySizeBits,
            rawPublicKey,
            certificateRawData is null ? null : (ReadOnlyMemory<byte>?)certificateRawData
        );
    }

    /// <inheritdoc />
    public CompositeMlDsaSecretKey CreateCompositeMlDsaPem(
        KeyMetadata metadata,
        ReadOnlySpan<char> chars,
        X509Certificate2? certificate = null
    )
    {
        var label = FindPrivateKeyPem(chars, out _, out var base64Data);
        if (label != Pkcs8PemLabel)
            throw new ArgumentException(
                $"The PEM holds no unencrypted PKCS#8 private key; its private key's label is '{label}'.",
                nameof(chars)
            );

        var base64 = chars[base64Data];
        using var lease = BinaryTextEncoding.RentDecoded(
            base64,
            BinaryTextFormat.Base64,
            isSensitive: true,
            out Span<byte> pkcs8
        );
        return CreateCompositeMlDsaPkcs8(metadata, pkcs8, certificate);
    }

    /// <inheritdoc />
    public CompositeMlDsaSecretKey CreateCompositeMlDsaPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        X509Certificate2? certificate = null
    )
    {
        CompositeMlDsaAlgorithms.ReadPkcs8(bytes);

        using var key = CompositeMLDsa.ImportPkcs8PrivateKey(bytes);
        return CreateCompositeMlDsa(metadata, key, certificate);
    }

    /// <inheritdoc />
    public CompositeMlDsaSecretKey CreateCompositeMlDsaEncryptedPem(
        KeyMetadata metadata,
        ReadOnlySpan<char> chars,
        ReadOnlySpan<char> password,
        X509Certificate2? certificate = null
    )
    {
        CompositeMLDsa key;
        try
        {
            key = CompositeMLDsa.ImportFromEncryptedPem(chars, password);
        }
        catch (ArgumentOutOfRangeException exception)
        {
            throw CreateMalformedEncryptedKeyException(exception);
        }
        catch (ArgumentException exception)
        {
            throw new ArgumentException(NotOneEncryptedPrivateKeyMessage, nameof(chars), exception);
        }

        using (key)
            return CreateCompositeMlDsa(metadata, key, certificate);
    }

    /// <inheritdoc />
    public CompositeMlDsaSecretKey CreateCompositeMlDsaEncryptedPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        ReadOnlySpan<char> password,
        X509Certificate2? certificate = null
    )
    {
        using var key = ImportCompositeMLDsaEncryptedPkcs8(bytes, password);
        return CreateCompositeMlDsa(metadata, key, certificate);
    }

    /// <summary>
    /// Decrypts an encrypted <c>PKCS#8</c> private key as a composite <c>ML-DSA</c> key, where the platform supports
    /// composite <c>ML-DSA</c>.
    /// </summary>
    /// <param name="bytes">The encrypted private key using <c>PKCS#8</c> encoding.</param>
    /// <param name="password">The password that decrypts the private key.</param>
    /// <param name="failures">The failures of the families tried so far, which a failed decryption adds to.</param>
    /// <returns>The composite <c>ML-DSA</c> key, or <see langword="null"/> when the platform does not support composite
    /// <c>ML-DSA</c> or the private key doesn't decrypt as one.</returns>
    // See ADR-1605 decision 6.
    private static CompositeMLDsa? TryImportCompositeMLDsaEncryptedPkcs8(
        ReadOnlySpan<byte> bytes,
        ReadOnlySpan<char> password,
        List<CryptographicException> failures
    )
    {
        if (!CompositeMLDsa.IsSupported)
            return null;

        try
        {
            return ImportCompositeMLDsaEncryptedPkcs8(bytes, password);
        }
        catch (CryptographicException exception)
        {
            failures.Add(exception);
            return null;
        }
    }

    /// <inheritdoc />
    public CompositeMlDsaSecretKey CreateCompositeMlDsaSpki(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        X509Certificate2? certificate = null
    )
    {
        CompositeMlDsaAlgorithms.ReadSubjectPublicKeyInfo(bytes);

        using var key = CompositeMLDsa.ImportSubjectPublicKeyInfo(bytes);
        return CreateCompositeMlDsaPublicKey(metadata, key, certificate);
    }

    /// <summary>
    /// Exports the specified key as <c>PKCS#8</c> into a rented sensitive buffer, growing the buffer until the export
    /// succeeds, and returns the key protected in memory.
    /// </summary>
    /// <param name="key">The <see cref="CompositeMLDsa"/> key to export.</param>
    /// <returns>The <c>PKCS#8</c> private key, protected in memory.</returns>
    private ReadOnlyMemory<byte> ExportProtectedPkcs8PrivateKey(CompositeMLDsa key)
    {
        using var buffer = BufferFactory.CreateContiguousBufferWriter(isSensitive: true);
        BufferWriter.WriteWithGrowth(
            buffer,
            key,
            static (source, span, out written) =>
                source.TryExportPkcs8PrivateKey(span, out written),
            SecureMemoryPool<byte>.PageSize
        );
        return Protector.Protect(buffer.WrittenSpan);
    }

#pragma warning restore SYSLIB5006

    #endregion
}
