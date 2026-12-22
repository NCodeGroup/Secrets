// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using JetBrains.Annotations;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.KeyMaterial;

/// <summary>
/// Provides factory methods to create <see cref="SecretKey"/> instances from cryptographic key material.
/// </summary>
/// <remarks>
/// This is a low-level convenience primitive for the <b>built-in</b> key families (symmetric, RSA, ECC and the
/// post-quantum AKP, ML-KEM, SLH-DSA and composite ML-DSA keys); its typed methods serve callers that already know
/// which family they want. It is deliberately a closed set and is <b>not</b> the extensibility seam — a custom key type
/// is added by registering an <see cref="ISecretKeyTypeDescriptor"/> that constructs its own <see cref="SecretKey"/>
/// subtype, without routing through this factory.
/// </remarks>
/// <seealso href="/guides/import-a-key/"/>
[PublicAPI]
public interface ISecretKeyFactory
{
    /// <summary>
    /// Gets an empty <see cref="SecretKey"/> instance.
    /// </summary>
    SecretKey Empty { get; }

    /// <summary>
    /// Factory method to create <see cref="SymmetricSecretKey"/> instances from symmetric cryptographic key material.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="bytes">The symmetric cryptographic key material.</param>
    /// <returns>The newly created secret key.</returns>
    SymmetricSecretKey CreateSymmetric(KeyMetadata metadata, ReadOnlySpan<byte> bytes);

    /// <summary>
    /// Factory method to create <see cref="SymmetricSecretKey"/> instances from symmetric cryptographic key material
    /// that is encoded as a UTF8 string (for example, a password).
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="password">The symmetric cryptographic key material that is encoded as a UTF8 string.</param>
    /// <returns>The newly created secret key.</returns>
    SymmetricSecretKey CreateSymmetric(KeyMetadata metadata, ReadOnlySpan<char> password);

    /// <summary>
    /// Factory method to create <see cref="AsymmetricSecretKey"/> instances from cryptographic key material in a
    /// <see cref="X509Certificate2"/>.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="certificate">The <see cref="X509Certificate2"/> containing the cryptographic key material.</param>
    /// <returns>The newly created secret key.</returns>
    AsymmetricSecretKey Create(KeyMetadata metadata, X509Certificate2 certificate);

    /// <summary>
    /// Factory method to create an <see cref="AsymmetricSecretKey"/> from a certificate collection, such as one loaded
    /// from a PKCS#12 file: the one certificate with a private key is the key's own certificate, and the others are the
    /// certificates of the authorities that issued it (<see cref="AsymmetricSecretKey.IssuerCertificatesRawData"/>).
    /// </summary>
    /// <remarks>
    /// The private key is exported as <c>PKCS#8</c>, and Windows exports only a key loaded with
    /// <see cref="X509KeyStorageFlags.Exportable"/>: load the collection with that flag, or call
    /// <see cref="CreatePkcs12"/>, which loads a <c>PKCS#12</c> file that way.
    /// </remarks>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="certificates">The key's certificate, with its private key, and its issuers' certificates.</param>
    /// <returns>The newly created <see cref="AsymmetricSecretKey"/> instance.</returns>
    /// <exception cref="ArgumentException">The collection does not hold exactly one certificate with a private
    /// key.</exception>
    /// <exception cref="CryptographicException">The private key can't be exported, such as one loaded on Windows
    /// without <see cref="X509KeyStorageFlags.Exportable"/>.</exception>
    // See ADR-1581 decision 2.
    AsymmetricSecretKey Create(KeyMetadata metadata, X509Certificate2Collection certificates);

    /// <summary>
    /// Factory method to create an <see cref="AsymmetricSecretKey"/> from the bytes of a <c>PKCS#12</c> (<c>.pfx</c>)
    /// file and its password, as <see cref="Create(KeyMetadata, X509Certificate2Collection)"/> creates it from the
    /// file's certificates: the one certificate with a private key is the key's own, and the others are its issuers'.
    /// The file is loaded with <see cref="X509CertificateLoader"/> and its default <c>PKCS#12</c> limits.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="bytes">The bytes of the <c>PKCS#12</c> file.</param>
    /// <param name="password">The password that decrypts the file.</param>
    /// <returns>The newly created <see cref="AsymmetricSecretKey"/> instance.</returns>
    /// <exception cref="CryptographicException">The password does not decrypt the file, or the file is malformed or
    /// exceeds the default <c>PKCS#12</c> limits.</exception>
    /// <exception cref="ArgumentException">The file does not hold exactly one certificate with a private
    /// key.</exception>
    /// <exception cref="NotSupportedException">The certificate's key is not an <c>RSA</c>, elliptic-curve or
    /// <c>ML-DSA</c> key.</exception>
    // See ADR-1596 and ADR-1620.
    AsymmetricSecretKey CreatePkcs12(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        ReadOnlySpan<char> password
    );

    /// <summary>
    /// Factory method to create a verify-only <see cref="RsaSecretKey"/> from the <b>public</b> half of an <c>RSA</c>
    /// key. The resulting key can verify signatures but not produce them, and holds no private material.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="publicKey">The <c>RSA</c> public key material.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    RsaSecretKey CreateRsaPublicKey(
        KeyMetadata metadata,
        RSA publicKey,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create a verify-only <see cref="RsaSecretKey"/> from the <b>public</b> half of an <c>RSA</c>
    /// key encoded as <c>SubjectPublicKeyInfo</c> (SPKI) DER. The resulting key can verify signatures but not produce
    /// them, and holds no private material.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="bytes">The <c>RSA</c> public key material encoded as <c>SubjectPublicKeyInfo</c> (SPKI)
    /// DER.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="CryptographicException">The bytes are not a valid <c>RSA</c> public key, or bytes follow the
    /// key.</exception>
    RsaSecretKey CreateRsaSpki(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create a verify-only <see cref="EccSecretKey"/> from the <b>public</b> half of an
    /// elliptic-curve key. The resulting key can verify <c>ECDSA</c> signatures but not produce them or derive shared
    /// secrets, and holds no private material.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="publicKey">The elliptic-curve public key material.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    EccSecretKey CreateEccPublicKey(
        KeyMetadata metadata,
        ECAlgorithm publicKey,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create a verify-only <see cref="EccSecretKey"/> from the <b>public</b> half of an
    /// elliptic-curve key encoded as <c>SubjectPublicKeyInfo</c> (SPKI) DER. The resulting key can verify <c>ECDSA</c>
    /// signatures but not produce them or derive shared secrets, and holds no private material.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="bytes">The elliptic-curve public key material encoded as <c>SubjectPublicKeyInfo</c> (SPKI)
    /// DER.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="CryptographicException">The bytes are not a valid elliptic-curve public key, the key's curve is
    /// not one the platform supports, or bytes follow the key.</exception>
    // See ADR-1609.
    EccSecretKey CreateEccSpki(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create <see cref="RsaSecretKey"/> instances from <c>RSA</c> cryptographic key material.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="key">The <c>RSA</c> cryptographic key material.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    RsaSecretKey CreateRsa(KeyMetadata metadata, RSA key, X509Certificate2? certificate = null);

    /// <summary>
    /// Factory method to create <see cref="RsaSecretKey"/> instances from cryptographic key material using <c>PEM</c>
    /// encoding.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="chars">The cryptographic key material using <c>PEM</c> encoding.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="ArgumentException">The <c>PEM</c> holds no <c>RSA PRIVATE KEY</c>, <c>PRIVATE KEY</c>,
    /// <c>RSA PUBLIC KEY</c> or <c>PUBLIC KEY</c> block, more than one such block, or an encrypted private key, which
    /// <see cref="CreateRsaEncryptedPem"/> imports.</exception>
    /// <exception cref="CryptographicException">The key is not a valid <c>RSA</c> key, such as a <c>PRIVATE KEY</c> of
    /// another family, or is a public key, which holds no private key.</exception>
    RsaSecretKey CreateRsaPem(
        KeyMetadata metadata,
        ReadOnlySpan<char> chars,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create <see cref="RsaSecretKey"/> instances from cryptographic key material using
    /// <c>PKCS#8</c> encoding.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="bytes">The cryptographic key material using <c>PKCS#8</c> encoding.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="CryptographicException">The bytes are not a valid <c>RSA</c> private key, or bytes follow the
    /// key.</exception>
    RsaSecretKey CreateRsaPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create an <see cref="RsaSecretKey"/> from an <c>RSA</c> private key in an encrypted
    /// <c>PKCS#8</c> <c>PEM</c> (<c>-----BEGIN ENCRYPTED PRIVATE KEY-----</c>) and its password.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="chars">The encrypted private key using <c>PEM</c> encoding.</param>
    /// <param name="password">The password that decrypts the private key.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="ArgumentException">The <c>PEM</c> holds no encrypted private key, or more than one.</exception>
    /// <exception cref="CryptographicException">The password does not decrypt the private key, or the key is not an
    /// <c>RSA</c> key.</exception>
    // See ADR-1596.
    RsaSecretKey CreateRsaEncryptedPem(
        KeyMetadata metadata,
        ReadOnlySpan<char> chars,
        ReadOnlySpan<char> password,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create an <see cref="RsaSecretKey"/> from an <c>RSA</c> private key in an encrypted
    /// <c>PKCS#8</c> DER (<c>EncryptedPrivateKeyInfo</c>) and its password.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="bytes">The encrypted private key using <c>PKCS#8</c> encoding.</param>
    /// <param name="password">The password that decrypts the private key.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="CryptographicException">The password does not decrypt the private key, the key is not an
    /// <c>RSA</c> key, or bytes follow the key.</exception>
    // See ADR-1596.
    RsaSecretKey CreateRsaEncryptedPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        ReadOnlySpan<char> password,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create <see cref="EccSecretKey"/> instances from <c>ECAlgorithm</c> cryptographic key
    /// material.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="key">The <c>ECAlgorithm</c> cryptographic key material.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    EccSecretKey CreateEcc(
        KeyMetadata metadata,
        ECAlgorithm key,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create <see cref="EccSecretKey"/> instances from cryptographic key material using <c>PEM</c>
    /// encoding.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="chars">The cryptographic key material using <c>PEM</c> encoding.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="ArgumentException">The <c>PEM</c> holds no <c>EC PRIVATE KEY</c>, <c>PRIVATE KEY</c> or
    /// <c>PUBLIC KEY</c> block, more than one such block, or an encrypted private key, which
    /// <see cref="CreateEccEncryptedPem"/> imports.</exception>
    /// <exception cref="CryptographicException">The key is not a valid elliptic-curve key, such as a
    /// <c>PRIVATE KEY</c> of another family, its curve is not one the platform supports, or it is a public key, which
    /// holds no private key.</exception>
    // See ADR-1609.
    EccSecretKey CreateEccPem(
        KeyMetadata metadata,
        ReadOnlySpan<char> chars,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create <see cref="EccSecretKey"/> instances from cryptographic key material using
    /// <c>PKCS#8</c> encoding.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="bytes">The cryptographic key material using <c>PKCS#8</c> encoding.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="CryptographicException">The bytes are not a valid elliptic-curve private key, the key's curve
    /// is not one the platform supports, or bytes follow the key.</exception>
    // See ADR-1609.
    EccSecretKey CreateEccPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create an <see cref="EccSecretKey"/> from an elliptic-curve private key in an encrypted
    /// <c>PKCS#8</c> <c>PEM</c> (<c>-----BEGIN ENCRYPTED PRIVATE KEY-----</c>) and its password.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="chars">The encrypted private key using <c>PEM</c> encoding.</param>
    /// <param name="password">The password that decrypts the private key.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="ArgumentException">The <c>PEM</c> holds no encrypted private key, or more than one.</exception>
    /// <exception cref="CryptographicException">The password does not decrypt the private key, the key is not an
    /// elliptic-curve key, or its curve is not one the platform supports.</exception>
    // See ADR-1596 and ADR-1609.
    EccSecretKey CreateEccEncryptedPem(
        KeyMetadata metadata,
        ReadOnlySpan<char> chars,
        ReadOnlySpan<char> password,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create an <see cref="EccSecretKey"/> from an elliptic-curve private key in an encrypted
    /// <c>PKCS#8</c> DER (<c>EncryptedPrivateKeyInfo</c>) and its password.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="bytes">The encrypted private key using <c>PKCS#8</c> encoding.</param>
    /// <param name="password">The password that decrypts the private key.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="CryptographicException">The password does not decrypt the private key, the key is not an
    /// elliptic-curve key, its curve is not one the platform supports, or bytes follow the key.</exception>
    // See ADR-1596 and ADR-1609.
    EccSecretKey CreateEccEncryptedPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        ReadOnlySpan<char> password,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create an <see cref="AkpSecretKey"/> that signs with post-quantum <c>ML-DSA</c> (FIPS 204 /
    /// RFC 9964) from an <see cref="MLDsa"/> key with its private key, such as one from
    /// <see cref="MLDsa.GenerateKey(MLDsaAlgorithm)"/>. The key's parameter set is the <see cref="MLDsa"/> key's, and
    /// its private key stays encrypted in memory.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="key">The <c>ML-DSA</c> key, with its private key.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="CryptographicException">The key holds no private key.</exception>
    // See ADR-1590.
    AkpSecretKey CreateAkp(KeyMetadata metadata, MLDsa key, X509Certificate2? certificate = null);

    /// <summary>
    /// Factory method to create a verify-only <see cref="AkpSecretKey"/> from the <b>public</b> half of an
    /// <c>ML-DSA</c> key. The resulting key can verify <c>ML-DSA</c> signatures but not produce them, and holds no
    /// private material.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="publicKey">The <c>ML-DSA</c> key whose public half the secret key holds.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    // See ADR-1590.
    AkpSecretKey CreateAkpPublicKey(
        KeyMetadata metadata,
        MLDsa publicKey,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create an <see cref="AkpSecretKey"/> from an <c>ML-DSA</c> private key using <c>PEM</c>
    /// encoding.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="chars">The <c>ML-DSA</c> private key using <c>PEM</c> encoding.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="PlatformNotSupportedException">The platform does not support <c>ML-DSA</c>.</exception>
    // See ADR-1590.
    AkpSecretKey CreateAkpPem(
        KeyMetadata metadata,
        ReadOnlySpan<char> chars,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create an <see cref="AkpSecretKey"/> from an <c>ML-DSA</c> private key using <c>PKCS#8</c>
    /// encoding (RFC 9881).
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="bytes">The <c>ML-DSA</c> private key using <c>PKCS#8</c> encoding.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="PlatformNotSupportedException">The platform does not support <c>ML-DSA</c>.</exception>
    // See ADR-1590.
    AkpSecretKey CreateAkpPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create an <see cref="AkpSecretKey"/> from an <c>ML-DSA</c> private key in an encrypted
    /// <c>PKCS#8</c> <c>PEM</c> (<c>-----BEGIN ENCRYPTED PRIVATE KEY-----</c>) and its password.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="chars">The encrypted private key using <c>PEM</c> encoding.</param>
    /// <param name="password">The password that decrypts the private key.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="ArgumentException">The <c>PEM</c> holds no encrypted private key, or more than one.</exception>
    /// <exception cref="CryptographicException">The password does not decrypt the private key, or the key is not an
    /// <c>ML-DSA</c> key.</exception>
    /// <exception cref="PlatformNotSupportedException">The platform does not support <c>ML-DSA</c>.</exception>
    // See ADR-1596.
    AkpSecretKey CreateAkpEncryptedPem(
        KeyMetadata metadata,
        ReadOnlySpan<char> chars,
        ReadOnlySpan<char> password,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create an <see cref="AkpSecretKey"/> from an <c>ML-DSA</c> private key in an encrypted
    /// <c>PKCS#8</c> DER (<c>EncryptedPrivateKeyInfo</c>) and its password.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="bytes">The encrypted private key using <c>PKCS#8</c> encoding.</param>
    /// <param name="password">The password that decrypts the private key.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="CryptographicException">The password does not decrypt the private key, or the key is not an
    /// <c>ML-DSA</c> key.</exception>
    /// <exception cref="PlatformNotSupportedException">The platform does not support <c>ML-DSA</c>.</exception>
    // See ADR-1596.
    AkpSecretKey CreateAkpEncryptedPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        ReadOnlySpan<char> password,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create a verify-only <see cref="AkpSecretKey"/> from the <b>public</b> half of an
    /// <c>ML-DSA</c> key encoded as <c>SubjectPublicKeyInfo</c> (SPKI) DER (RFC 9881). The resulting key can verify
    /// <c>ML-DSA</c> signatures but not produce them, and holds no private material.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="bytes">The <c>ML-DSA</c> public key material encoded as <c>SubjectPublicKeyInfo</c> (SPKI)
    /// DER.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="PlatformNotSupportedException">The platform does not support <c>ML-DSA</c>.</exception>
    // See ADR-1590.
    AkpSecretKey CreateAkpSpki(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create an <see cref="AsymmetricSecretKey"/> from an unencrypted <c>PKCS#8</c> private key of
    /// any family the model has a key type for, read from the key's algorithm identifier: an <see cref="RsaSecretKey"/>
    /// for <c>rsaEncryption</c>, an <see cref="EccSecretKey"/> for <c>id-ecPublicKey</c>, an
    /// <see cref="AkpSecretKey"/> for <c>id-ml-dsa-44</c>, <c>id-ml-dsa-65</c> and <c>id-ml-dsa-87</c>, an
    /// <see cref="MlKemSecretKey"/> for <c>id-alg-ml-kem-512</c>, <c>-768</c> and <c>-1024</c>, and an
    /// <see cref="SlhDsaSecretKey"/> for the twelve <c>id-slh-dsa</c> parameter sets, and a
    /// <see cref="CompositeMlDsaSecretKey"/> for the eighteen composite <c>ML-DSA</c> combinations of RFC 10073.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="bytes">The private key using <c>PKCS#8</c> encoding.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="CryptographicException">The bytes are not a valid <c>PKCS#8</c> private key, or the key is an
    /// elliptic-curve key whose curve the platform does not support.</exception>
    /// <exception cref="NotSupportedException">The key's algorithm is of a family the model has no key type
    /// for.</exception>
    /// <exception cref="PlatformNotSupportedException">The key is an <c>ML-DSA</c>, <c>ML-KEM</c>, <c>SLH-DSA</c> or
    /// composite <c>ML-DSA</c> key, and the platform does not support its algorithm or combination.</exception>
    // See ADR-1596 decision 3, ADR-1600 decision 2, ADR-1605 decision 6 and ADR-1609.
    AsymmetricSecretKey CreatePkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create an <see cref="AsymmetricSecretKey"/> from an unencrypted <c>PEM</c> private key of any
    /// family the model has a key type for, read from the key's <c>PEM</c> label: an <see cref="RsaSecretKey"/> for
    /// <c>RSA PRIVATE KEY</c>, an <see cref="EccSecretKey"/> for <c>EC PRIVATE KEY</c>, and the family that
    /// <see cref="CreatePkcs8"/> reads from the algorithm identifier for <c>PRIVATE KEY</c>. Blocks with other labels,
    /// such as a certificate, are skipped.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="chars">The private key using <c>PEM</c> encoding.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="ArgumentException">The <c>PEM</c> holds no private key, more than one, or an encrypted one,
    /// which <c>CreateEncryptedPem</c> imports.</exception>
    /// <exception cref="CryptographicException">The private key is not a valid key of its family, or is an
    /// elliptic-curve key whose curve the platform does not support.</exception>
    /// <exception cref="NotSupportedException">The key's algorithm is of a family the model has no key type
    /// for.</exception>
    /// <exception cref="PlatformNotSupportedException">The key is an <c>ML-DSA</c>, <c>ML-KEM</c>, <c>SLH-DSA</c> or
    /// composite <c>ML-DSA</c> key, and the platform does not support its algorithm or combination.</exception>
    // See ADR-1596 decision 3, ADR-1600 decision 2, ADR-1605 decision 6 and ADR-1609.
    AsymmetricSecretKey CreatePem(
        KeyMetadata metadata,
        ReadOnlySpan<char> chars,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create an <see cref="AsymmetricSecretKey"/> from an encrypted <c>PKCS#8</c> private key
    /// (<c>EncryptedPrivateKeyInfo</c>) of any family the model has a key type for, and its password. The key's
    /// algorithm identifier is inside its ciphertext, so the key is decrypted as an <c>RSA</c>, an elliptic-curve, an
    /// <c>ML-DSA</c>, an <c>ML-KEM</c>, an <c>SLH-DSA</c> and then a composite <c>ML-DSA</c> key, each post-quantum
    /// family only where the platform supports it, until one succeeds.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="bytes">The encrypted private key using <c>PKCS#8</c> encoding.</param>
    /// <param name="password">The password that decrypts the private key.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="CryptographicException">The password does not decrypt the private key, the key is of a family
    /// the model has no key type for or is an elliptic-curve key whose curve the platform does not support, or bytes
    /// follow the key.</exception>
    /// <exception cref="PlatformNotSupportedException">The key decrypts as a composite <c>ML-DSA</c> combination the
    /// platform does not support.</exception>
    // See ADR-1596 decision 4, ADR-1600 decision 3, ADR-1605 decision 6 and ADR-1609.
    AsymmetricSecretKey CreateEncryptedPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        ReadOnlySpan<char> password,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create an <see cref="AsymmetricSecretKey"/> from an encrypted <c>PKCS#8</c> <c>PEM</c>
    /// (<c>-----BEGIN ENCRYPTED PRIVATE KEY-----</c>) of any family the model has a key type for, and its password, as
    /// <see cref="CreateEncryptedPkcs8"/> creates it from the <c>PEM</c>'s DER. Blocks with other labels, such as a
    /// certificate, are skipped.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="chars">The encrypted private key using <c>PEM</c> encoding.</param>
    /// <param name="password">The password that decrypts the private key.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="ArgumentException">The <c>PEM</c> holds no private key, more than one, or one that is not
    /// encrypted, which <see cref="CreatePem"/> imports.</exception>
    /// <exception cref="CryptographicException">The password does not decrypt the private key, the key is of a family
    /// the model has no key type for or is an elliptic-curve key whose curve the platform does not support, or bytes
    /// follow the key.</exception>
    /// <exception cref="PlatformNotSupportedException">The key decrypts as a composite <c>ML-DSA</c> combination the
    /// platform does not support.</exception>
    // See ADR-1596 decision 4, ADR-1600 decision 3, ADR-1605 decision 6 and ADR-1609.
    AsymmetricSecretKey CreateEncryptedPem(
        KeyMetadata metadata,
        ReadOnlySpan<char> chars,
        ReadOnlySpan<char> password,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create an <see cref="RsaSecretKey"/> whose private half a key management service holds, from
    /// the key's stored <c>SubjectPublicKeyInfo</c> (SPKI) DER. The resulting key is an <see cref="IRemoteSecretKey"/>
    /// that verifies like any public <c>RSA</c> key and signs or decrypts through its <see cref="RemoteKeyBinding"/>.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="subjectPublicKeyInfo">The <c>RSA</c> public key material encoded as <c>SubjectPublicKeyInfo</c>
    /// (SPKI) DER.</param>
    /// <param name="binding">The binding of the key to its provider, reference and mapping row.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="ArgumentException">The binding's mapping row neither signs nor decrypts, is not for <c>RSA</c>
    /// keys, or its key size differs from the size of the public key.</exception>
    /// <exception cref="CryptographicException">The bytes are not a valid <c>RSA</c> public key.</exception>
    // See ADR-1575.
    RsaSecretKey CreateRsaRemote(
        KeyMetadata metadata,
        ReadOnlySpan<byte> subjectPublicKeyInfo,
        RemoteKeyBinding binding
    );

    /// <summary>
    /// Factory method to create an <see cref="EccSecretKey"/> whose private half a key management service holds, from
    /// the key's stored <c>SubjectPublicKeyInfo</c> (SPKI) DER. The resulting key is an <see cref="IRemoteSecretKey"/>
    /// that verifies <c>ECDSA</c> signatures like any public elliptic-curve key and signs or agrees keys through its
    /// <see cref="RemoteKeyBinding"/>.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="subjectPublicKeyInfo">The elliptic-curve public key material encoded as <c>SubjectPublicKeyInfo</c>
    /// (SPKI) DER.</param>
    /// <param name="binding">The binding of the key to its provider, reference and mapping row.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="ArgumentException">The binding's mapping row neither signs nor agrees keys, is not for
    /// elliptic-curve keys, or its key size or curve differs from the public key's.</exception>
    /// <exception cref="CryptographicException">The bytes are not a valid elliptic-curve public key, or the key's curve
    /// is not one the platform supports.</exception>
    // See ADR-1575 and ADR-1609.
    EccSecretKey CreateEccRemote(
        KeyMetadata metadata,
        ReadOnlySpan<byte> subjectPublicKeyInfo,
        RemoteKeyBinding binding
    );

    /// <summary>
    /// Factory method to create an <see cref="AkpSecretKey"/> whose private half a key management service holds, from
    /// the key's stored <c>SubjectPublicKeyInfo</c> (SPKI) DER. The resulting key is an <see cref="IRemoteSecretKey"/>
    /// that verifies like any public <c>ML-DSA</c> key, without the platform's <c>ML-DSA</c>, and signs through its
    /// <see cref="RemoteKeyBinding"/>, which has the service sign the message representative μ.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="subjectPublicKeyInfo">The <c>ML-DSA</c> public key material encoded as <c>SubjectPublicKeyInfo</c>
    /// (SPKI) DER.</param>
    /// <param name="binding">The binding of the key to its provider, reference and mapping row.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="ArgumentException">The binding's mapping row doesn't sign the message representative, is not
    /// for <c>AKP</c> keys or names no <c>ML-DSA</c> parameter set, or the key's algorithm identifier, length or size
    /// is not that parameter set's.</exception>
    /// <exception cref="CryptographicException">The bytes are not a <c>SubjectPublicKeyInfo</c>.</exception>
    // See ADR-1604.
    AkpSecretKey CreateAkpRemote(
        KeyMetadata metadata,
        ReadOnlySpan<byte> subjectPublicKeyInfo,
        RemoteKeyBinding binding
    );

    /// <summary>
    /// Factory method to create an <see cref="MlKemSecretKey"/> whose decapsulation key a key management service
    /// holds, from the key's stored <c>SubjectPublicKeyInfo</c> (SPKI) DER. The resulting key is an
    /// <see cref="IRemoteSecretKey"/> that encapsulates like any public <c>ML-KEM</c> key and decapsulates through its
    /// <see cref="RemoteKeyBinding"/>.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="subjectPublicKeyInfo">The <c>ML-KEM</c> public key material encoded as <c>SubjectPublicKeyInfo</c>
    /// (SPKI) DER.</param>
    /// <param name="binding">The binding of the key to its provider, reference and mapping row.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="ArgumentException">The binding's mapping row doesn't decapsulate, is not for <c>ML-KEM</c>
    /// keys or names no <c>ML-KEM</c> parameter set, or the key's algorithm identifier, length or size is not that
    /// parameter set's.</exception>
    /// <exception cref="CryptographicException">The bytes are not a <c>SubjectPublicKeyInfo</c>.</exception>
    // See ADR-1604.
    MlKemSecretKey CreateMlKemRemote(
        KeyMetadata metadata,
        ReadOnlySpan<byte> subjectPublicKeyInfo,
        RemoteKeyBinding binding
    );

    /// <summary>
    /// Factory method to create an <see cref="SlhDsaSecretKey"/> whose private half a key management service holds,
    /// from the key's stored <c>SubjectPublicKeyInfo</c> (SPKI) DER. The resulting key is an
    /// <see cref="IRemoteSecretKey"/> that verifies like any public <c>SLH-DSA</c> key and signs through its
    /// <see cref="RemoteKeyBinding"/>, which has the service sign the whole signing input. Reading the key needs no
    /// platform support for <c>SLH-DSA</c>.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="subjectPublicKeyInfo">The <c>SLH-DSA</c> public key material encoded as
    /// <c>SubjectPublicKeyInfo</c> (SPKI) DER.</param>
    /// <param name="binding">The binding of the key to its provider, reference and mapping row.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="ArgumentException">The binding's mapping row doesn't sign the whole signing input, is not for
    /// <c>SLH-DSA</c> keys or names no <c>SLH-DSA</c> parameter set, or the key's algorithm identifier, length or size
    /// is not that parameter set's.</exception>
    /// <exception cref="CryptographicException">The bytes are not a <c>SubjectPublicKeyInfo</c>.</exception>
    // See ADR-1604.
    SlhDsaSecretKey CreateSlhDsaRemote(
        KeyMetadata metadata,
        ReadOnlySpan<byte> subjectPublicKeyInfo,
        RemoteKeyBinding binding
    );

    /// <summary>
    /// Factory method to create an <see cref="MlKemSecretKey"/> that decapsulates with <c>ML-KEM</c> (FIPS 203) from an
    /// <see cref="MLKem"/> key with its decapsulation key, such as one from
    /// <see cref="MLKem.GenerateKey(MLKemAlgorithm)"/>. The key's parameter set is the <see cref="MLKem"/> key's, and
    /// its private key stays encrypted in memory.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="key">The <c>ML-KEM</c> key, with its decapsulation key.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="CryptographicException">The key holds no decapsulation key.</exception>
    // See ADR-1597.
    MlKemSecretKey CreateMlKem(
        KeyMetadata metadata,
        MLKem key,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create an encapsulate-only <see cref="MlKemSecretKey"/> from the <b>public</b> half of an
    /// <c>ML-KEM</c> key. The resulting key can encapsulate a shared secret but not decapsulate one, and holds no
    /// private material.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="publicKey">The <c>ML-KEM</c> key whose public half the secret key holds.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    // See ADR-1597.
    MlKemSecretKey CreateMlKemPublicKey(
        KeyMetadata metadata,
        MLKem publicKey,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create an <see cref="MlKemSecretKey"/> from an <c>ML-KEM</c> private key using <c>PEM</c>
    /// encoding.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="chars">The <c>ML-KEM</c> private key using <c>PEM</c> encoding.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="PlatformNotSupportedException">The platform does not support <c>ML-KEM</c>.</exception>
    // See ADR-1597.
    MlKemSecretKey CreateMlKemPem(
        KeyMetadata metadata,
        ReadOnlySpan<char> chars,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create an <see cref="MlKemSecretKey"/> from an <c>ML-KEM</c> private key using <c>PKCS#8</c>
    /// encoding (RFC 9935).
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="bytes">The <c>ML-KEM</c> private key using <c>PKCS#8</c> encoding.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="PlatformNotSupportedException">The platform does not support <c>ML-KEM</c>.</exception>
    // See ADR-1597.
    MlKemSecretKey CreateMlKemPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create an <see cref="MlKemSecretKey"/> from an <c>ML-KEM</c> private key in an encrypted
    /// <c>PKCS#8</c> <c>PEM</c> (<c>-----BEGIN ENCRYPTED PRIVATE KEY-----</c>) and its password.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="chars">The encrypted private key using <c>PEM</c> encoding.</param>
    /// <param name="password">The password that decrypts the private key.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="ArgumentException">The <c>PEM</c> holds no encrypted private key, or more than one.</exception>
    /// <exception cref="CryptographicException">The password does not decrypt the private key, or the key is not an
    /// <c>ML-KEM</c> key.</exception>
    /// <exception cref="PlatformNotSupportedException">The platform does not support <c>ML-KEM</c>.</exception>
    // See ADR-1600.
    MlKemSecretKey CreateMlKemEncryptedPem(
        KeyMetadata metadata,
        ReadOnlySpan<char> chars,
        ReadOnlySpan<char> password,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create an <see cref="MlKemSecretKey"/> from an <c>ML-KEM</c> private key in an encrypted
    /// <c>PKCS#8</c> DER (<c>EncryptedPrivateKeyInfo</c>) and its password.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="bytes">The encrypted private key using <c>PKCS#8</c> encoding.</param>
    /// <param name="password">The password that decrypts the private key.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="CryptographicException">The password does not decrypt the private key, or the key is not an
    /// <c>ML-KEM</c> key.</exception>
    /// <exception cref="PlatformNotSupportedException">The platform does not support <c>ML-KEM</c>.</exception>
    // See ADR-1600.
    MlKemSecretKey CreateMlKemEncryptedPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        ReadOnlySpan<char> password,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create an encapsulate-only <see cref="MlKemSecretKey"/> from the <b>public</b> half of an
    /// <c>ML-KEM</c> key encoded as <c>SubjectPublicKeyInfo</c> (SPKI) DER (RFC 9935). The resulting key can
    /// encapsulate a shared secret but not decapsulate one, and holds no private material.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="bytes">The <c>ML-KEM</c> public key material encoded as <c>SubjectPublicKeyInfo</c> (SPKI)
    /// DER.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="PlatformNotSupportedException">The platform does not support <c>ML-KEM</c>.</exception>
    // See ADR-1597.
    MlKemSecretKey CreateMlKemSpki(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        X509Certificate2? certificate = null
    );

    // .NET 10's SlhDsa type is [Experimental] (SYSLIB5006), but FIPS 205 fixes the algorithm and RFC 9909 its
    // encodings.
    // See ADR-1597.
#pragma warning disable SYSLIB5006

    /// <summary>
    /// Factory method to create an <see cref="SlhDsaSecretKey"/> that signs with <c>SLH-DSA</c> (FIPS 205)
    /// from an <see cref="SlhDsa"/> key with its private key, such as one from
    /// <see cref="SlhDsa.GenerateKey(SlhDsaAlgorithm)"/>. The key's parameter set is the <see cref="SlhDsa"/> key's,
    /// and its private key stays encrypted in memory.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="key">The <c>SLH-DSA</c> key, with its private key.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="CryptographicException">The key holds no private key.</exception>
    // See ADR-1597.
    SlhDsaSecretKey CreateSlhDsa(
        KeyMetadata metadata,
        SlhDsa key,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create a verify-only <see cref="SlhDsaSecretKey"/> from the <b>public</b> half of an
    /// <c>SLH-DSA</c> key. The resulting key can verify <c>SLH-DSA</c> signatures but not produce them, and holds no
    /// private material.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="publicKey">The <c>SLH-DSA</c> key whose public half the secret key holds.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    // See ADR-1597.
    SlhDsaSecretKey CreateSlhDsaPublicKey(
        KeyMetadata metadata,
        SlhDsa publicKey,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create an <see cref="SlhDsaSecretKey"/> from an <c>SLH-DSA</c> private key using <c>PEM</c>
    /// encoding.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="chars">The <c>SLH-DSA</c> private key using <c>PEM</c> encoding.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="PlatformNotSupportedException">The platform does not support <c>SLH-DSA</c>.</exception>
    // See ADR-1597.
    SlhDsaSecretKey CreateSlhDsaPem(
        KeyMetadata metadata,
        ReadOnlySpan<char> chars,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create an <see cref="SlhDsaSecretKey"/> from an <c>SLH-DSA</c> private key using <c>PKCS#8</c>
    /// encoding (RFC 9909).
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="bytes">The <c>SLH-DSA</c> private key using <c>PKCS#8</c> encoding.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="PlatformNotSupportedException">The platform does not support <c>SLH-DSA</c>.</exception>
    // See ADR-1597.
    SlhDsaSecretKey CreateSlhDsaPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create an <see cref="SlhDsaSecretKey"/> from an <c>SLH-DSA</c> private key in an encrypted
    /// <c>PKCS#8</c> <c>PEM</c> (<c>-----BEGIN ENCRYPTED PRIVATE KEY-----</c>) and its password.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="chars">The encrypted private key using <c>PEM</c> encoding.</param>
    /// <param name="password">The password that decrypts the private key.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="ArgumentException">The <c>PEM</c> holds no encrypted private key, or more than one.</exception>
    /// <exception cref="CryptographicException">The password does not decrypt the private key, or the key is not an
    /// <c>SLH-DSA</c> key.</exception>
    /// <exception cref="PlatformNotSupportedException">The platform does not support <c>SLH-DSA</c>.</exception>
    // See ADR-1600.
    SlhDsaSecretKey CreateSlhDsaEncryptedPem(
        KeyMetadata metadata,
        ReadOnlySpan<char> chars,
        ReadOnlySpan<char> password,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create an <see cref="SlhDsaSecretKey"/> from an <c>SLH-DSA</c> private key in an encrypted
    /// <c>PKCS#8</c> DER (<c>EncryptedPrivateKeyInfo</c>) and its password.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="bytes">The encrypted private key using <c>PKCS#8</c> encoding.</param>
    /// <param name="password">The password that decrypts the private key.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="CryptographicException">The password does not decrypt the private key, or the key is not an
    /// <c>SLH-DSA</c> key.</exception>
    /// <exception cref="PlatformNotSupportedException">The platform does not support <c>SLH-DSA</c>.</exception>
    // See ADR-1600.
    SlhDsaSecretKey CreateSlhDsaEncryptedPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        ReadOnlySpan<char> password,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create a verify-only <see cref="SlhDsaSecretKey"/> from the <b>public</b> half of an
    /// <c>SLH-DSA</c> key encoded as <c>SubjectPublicKeyInfo</c> (SPKI) DER (RFC 9909). The resulting key can verify
    /// <c>SLH-DSA</c> signatures but not produce them, and holds no private material.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="bytes">The <c>SLH-DSA</c> public key material encoded as <c>SubjectPublicKeyInfo</c> (SPKI)
    /// DER.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="PlatformNotSupportedException">The platform does not support <c>SLH-DSA</c>.</exception>
    // See ADR-1597.
    SlhDsaSecretKey CreateSlhDsaSpki(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        X509Certificate2? certificate = null
    );

#pragma warning restore SYSLIB5006

    // .NET 10's CompositeMLDsa type is [Experimental] (SYSLIB5006), but RFC 10073 fixes the algorithm and its
    // encodings.
    // See ADR-1605.
#pragma warning disable SYSLIB5006

    /// <summary>
    /// Factory method to create a <see cref="CompositeMlDsaSecretKey"/> that signs with composite <c>ML-DSA</c>
    /// (RFC 10073) from a <see cref="CompositeMLDsa"/> key with its private key, such as one from
    /// <see cref="CompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm)"/>. The key's combination is the
    /// <see cref="CompositeMLDsa"/> key's, and its private key stays encrypted in memory.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="key">The <c>CompositeMLDsa</c> key, with its private key.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="CryptographicException">The key holds no private key.</exception>
    /// <exception cref="PlatformNotSupportedException">The platform does not support the key's combination.</exception>
    // See ADR-1605.
    CompositeMlDsaSecretKey CreateCompositeMlDsa(
        KeyMetadata metadata,
        CompositeMLDsa key,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create a verify-only <see cref="CompositeMlDsaSecretKey"/> from the <b>public</b> half of a
    /// <c>CompositeMLDsa</c> key. The resulting key can verify composite <c>ML-DSA</c> signatures but not produce them,
    /// and holds no private material.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="publicKey">The <c>CompositeMLDsa</c> key whose public half the secret key holds.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="PlatformNotSupportedException">The platform does not support the key's combination.</exception>
    // See ADR-1605.
    CompositeMlDsaSecretKey CreateCompositeMlDsaPublicKey(
        KeyMetadata metadata,
        CompositeMLDsa publicKey,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create a <see cref="CompositeMlDsaSecretKey"/> from a composite <c>ML-DSA</c> private key
    /// using <c>PEM</c> encoding.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="chars">The composite <c>ML-DSA</c> private key using <c>PEM</c> encoding.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="ArgumentException">The <c>PEM</c> holds no unencrypted <c>PKCS#8</c> private key, or more than
    /// one private key.</exception>
    /// <exception cref="CryptographicException">The private key is not a valid <c>PKCS#8</c> private key, or not a
    /// composite <c>ML-DSA</c> key.</exception>
    /// <exception cref="PlatformNotSupportedException">The platform does not support the key's combination.</exception>
    // See ADR-1605.
    CompositeMlDsaSecretKey CreateCompositeMlDsaPem(
        KeyMetadata metadata,
        ReadOnlySpan<char> chars,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create a <see cref="CompositeMlDsaSecretKey"/> from a composite <c>ML-DSA</c> private key
    /// using <c>PKCS#8</c> encoding (RFC 10073).
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="bytes">The composite <c>ML-DSA</c> private key using <c>PKCS#8</c> encoding.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="CryptographicException">The bytes are not a valid <c>PKCS#8</c> private key, or the key is not
    /// a composite <c>ML-DSA</c> key.</exception>
    /// <exception cref="PlatformNotSupportedException">The platform does not support the key's combination.</exception>
    // See ADR-1605.
    CompositeMlDsaSecretKey CreateCompositeMlDsaPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create a <see cref="CompositeMlDsaSecretKey"/> from a composite <c>ML-DSA</c> private key in
    /// an encrypted <c>PKCS#8</c> <c>PEM</c> (an <c>ENCRYPTED PRIVATE KEY</c> block) and its password.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="chars">The encrypted private key using <c>PEM</c> encoding.</param>
    /// <param name="password">The password that decrypts the private key.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="ArgumentException">The <c>PEM</c> holds no encrypted private key, or more than one.</exception>
    /// <exception cref="CryptographicException">The password does not decrypt the private key, the key is not a
    /// composite <c>ML-DSA</c> key, or the platform can't read its combination, such as an <c>Ed25519</c>
    /// one.</exception>
    /// <exception cref="PlatformNotSupportedException">The key decrypts as a combination the platform does not
    /// support.</exception>
    // See ADR-1605.
    CompositeMlDsaSecretKey CreateCompositeMlDsaEncryptedPem(
        KeyMetadata metadata,
        ReadOnlySpan<char> chars,
        ReadOnlySpan<char> password,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create a <see cref="CompositeMlDsaSecretKey"/> from a composite <c>ML-DSA</c> private key in
    /// an encrypted <c>PKCS#8</c> DER (<c>EncryptedPrivateKeyInfo</c>) and its password.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="bytes">The encrypted private key using <c>PKCS#8</c> encoding.</param>
    /// <param name="password">The password that decrypts the private key.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="CryptographicException">The password does not decrypt the private key, the key is not a
    /// composite <c>ML-DSA</c> key, or the platform can't read its combination, such as an <c>Ed25519</c>
    /// one.</exception>
    /// <exception cref="PlatformNotSupportedException">The key decrypts as a combination the platform does not
    /// support.</exception>
    // See ADR-1605.
    CompositeMlDsaSecretKey CreateCompositeMlDsaEncryptedPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        ReadOnlySpan<char> password,
        X509Certificate2? certificate = null
    );

    /// <summary>
    /// Factory method to create a verify-only <see cref="CompositeMlDsaSecretKey"/> from the <b>public</b> half of a
    /// composite <c>ML-DSA</c> key encoded as <c>SubjectPublicKeyInfo</c> (SPKI) DER (RFC 10073). The resulting key can
    /// verify composite <c>ML-DSA</c> signatures but not produce them, and holds no private material.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the secret key.</param>
    /// <param name="bytes">The composite <c>ML-DSA</c> public key material encoded as <c>SubjectPublicKeyInfo</c> (SPKI)
    /// DER.</param>
    /// <param name="certificate">The optional <see cref="X509Certificate2"/> for the secret key.</param>
    /// <returns>The newly created secret key.</returns>
    /// <exception cref="CryptographicException">The bytes are not a valid <c>SubjectPublicKeyInfo</c>, or the key is
    /// not a composite <c>ML-DSA</c> key.</exception>
    /// <exception cref="PlatformNotSupportedException">The platform does not support the key's combination.</exception>
    // See ADR-1605.
    CompositeMlDsaSecretKey CreateCompositeMlDsaSpki(
        KeyMetadata metadata,
        ReadOnlySpan<byte> bytes,
        X509Certificate2? certificate = null
    );

#pragma warning restore SYSLIB5006
}
