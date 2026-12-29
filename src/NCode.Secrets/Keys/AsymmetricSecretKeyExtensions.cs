// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using JetBrains.Annotations;
using NCode.Buffers;

namespace NCode.Secrets.Keys;

/// <summary>
/// Provides extension methods that identify the public half of an <see cref="AsymmetricSecretKey"/> by its
/// <c>SubjectPublicKeyInfo</c> (SPKI) DER, which holds no private key material, and that bind the key's private half to
/// its certificate.
/// </summary>
/// <seealso href="/guides/compare-public-keys/"/>
// See ADR-1595 decision 4 and ADR-0112 decision 1.
[PublicAPI]
public static class AsymmetricSecretKeyExtensions
{
    /// <param name="secretKey">The <see cref="AsymmetricSecretKey"/> whose public half to identify.</param>
    extension(AsymmetricSecretKey secretKey)
    {
        /// <summary>
        /// Computes the hash of the key's <c>SubjectPublicKeyInfo</c> DER into <paramref name="destination"/>, such as
        /// the SHA-256 hash that an HTTP public key pin carries (RFC 7469 §2.4). Two keys with the same public half
        /// have the same hash, whether or not they hold the private half, and whether or not it is held remotely.
        /// </summary>
        /// <param name="hashAlgorithm">The hash algorithm, such as <see cref="HashAlgorithmName.SHA256"/>.</param>
        /// <param name="destination">The buffer to write the hash to.</param>
        /// <param name="bytesWritten">When this method returns <c>true</c>, the number of bytes written.</param>
        /// <returns>
        /// <c>true</c> when <paramref name="destination"/> is large enough for the hash; otherwise, <c>false</c>.
        /// </returns>
        /// <exception cref="ArgumentNullException">The key is <c>null</c>.</exception>
        /// <exception cref="ArgumentException">The hash algorithm's name is empty.</exception>
        /// <exception cref="CryptographicException">The hash algorithm is not supported.</exception>
        public bool TryComputeSubjectPublicKeyInfoHash(
            HashAlgorithmName hashAlgorithm,
            Span<byte> destination,
            out int bytesWritten
        )
        {
            ArgumentNullException.ThrowIfNull(secretKey);

            using var subjectPublicKeyInfo = RentSubjectPublicKeyInfo(secretKey);
            return CryptographicOperations.TryHashData(
                hashAlgorithm,
                subjectPublicKeyInfo.WrittenSpan,
                destination,
                out bytesWritten
            );
        }

        /// <summary>
        /// Determines whether the key and <paramref name="other"/> have the same public half: their
        /// <c>SubjectPublicKeyInfo</c> DER is the same, byte for byte.
        /// </summary>
        /// <param name="other">The key to compare with.</param>
        /// <returns><c>true</c> when both keys have the same public half; otherwise, <c>false</c>.</returns>
        /// <exception cref="ArgumentNullException">Either key is <c>null</c>.</exception>
        public bool HasSamePublicKey(AsymmetricSecretKey other)
        {
            ArgumentNullException.ThrowIfNull(secretKey);
            ArgumentNullException.ThrowIfNull(other);

            using var subjectPublicKeyInfo = RentSubjectPublicKeyInfo(secretKey);
            using var otherSubjectPublicKeyInfo = RentSubjectPublicKeyInfo(other);
            return subjectPublicKeyInfo.WrittenSpan.SequenceEqual(
                otherSubjectPublicKeyInfo.WrittenSpan
            );
        }

        /// <summary>
        /// Loads the key's certificate bound to the key's private half, such as the client certificate of a TLS
        /// connection that an <see cref="System.Net.Security.SslStream"/> or an <c>HttpClientHandler</c> presents. The
        /// private half is an ephemeral key in memory: no file holds it at any point. The caller owns, and disposes,
        /// the returned certificate.
        /// </summary>
        /// <remarks>
        /// On Windows, SChannel refuses an ephemeral key for TLS; a caller there loads the certificate into a key
        /// store of its choosing.
        /// </remarks>
        /// <returns>The certificate, with the key's private half.</returns>
        /// <exception cref="ArgumentNullException">The key is <c>null</c>.</exception>
        /// <exception cref="InvalidOperationException">The key holds no private half in this process, has no
        /// certificate, or its certificate holds another public key.</exception>
        /// <exception cref="NotSupportedException">The key's family has no certificate binding, as a composite ML-DSA
        /// key has none in .NET 10.</exception>
        /// <exception cref="PlatformNotSupportedException">The platform can't bind the key's family to a certificate,
        /// as Windows and macOS bind no ML-KEM or SLH-DSA key.</exception>
        // See ADR-1711.
        public X509Certificate2 ExportCertificateWithPrivateKey()
        {
            ArgumentNullException.ThrowIfNull(secretKey);

            if (!secretKey.HasPrivateKey)
                throw new InvalidOperationException(
                    "The key holds no private half in this process to bind to its certificate."
                );

            using var certificate = secretKey.ExportCertificate()
                ?? throw new InvalidOperationException(
                    "The key has no certificate to bind its private half to."
                );

            try
            {
                return CopyWithPrivateKey(certificate, secretKey);
            }
            catch (ArgumentException exception)
            {
                // CopyWithPrivateKey refuses a key whose public half isn't the certificate's.
                throw new InvalidOperationException(
                    "The key's certificate holds another public key.",
                    exception
                );
            }
        }
    }

    /// <summary>
    /// Exports the <c>SubjectPublicKeyInfo</c> DER of <paramref name="secretKey"/> into a rented buffer, which holds no
    /// secret and which the caller disposes.
    /// </summary>
    /// <param name="secretKey">The key whose public half to export.</param>
    /// <returns>The rented buffer that holds the <c>SubjectPublicKeyInfo</c> DER.</returns>
    // The hash and the comparison read the DER only during the call, so they rent it rather than take the array that
    // ExportSubjectPublicKeyInfo() allocates for a caller that keeps it (ADR-0112 decision 2).
    private static ContiguousBufferWriter<byte> RentSubjectPublicKeyInfo(
        AsymmetricSecretKey secretKey
    )
    {
        var buffer = BufferFactory.CreateContiguousBufferWriter(isSensitive: false);
        try
        {
            IBufferWriter<byte> writer = buffer;
            secretKey.ExportSubjectPublicKeyInfo(ref writer);
            return buffer;
        }
        catch
        {
            buffer.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Copies <paramref name="certificate"/> with the private half of <paramref name="secretKey"/>, in the .NET type of
    /// the key's family.
    /// </summary>
    /// <param name="certificate">The key's certificate.</param>
    /// <param name="secretKey">The key, which holds its private half.</param>
    /// <returns>The certificate, with the key's private half.</returns>
    /// <exception cref="ArgumentException">The certificate holds another public key.</exception>
    /// <exception cref="NotSupportedException">The key's family has no certificate binding.</exception>
    /// <exception cref="PlatformNotSupportedException">The platform can't bind the key's family.</exception>
    // .NET 10's post-quantum certificate members are [Experimental] (SYSLIB5006); ADR-1620, ADR-1597 and ADR-1605
    // explain why the key model names them. The suppression spans this method and ends after it.
#pragma warning disable SYSLIB5006
    private static X509Certificate2 CopyWithPrivateKey(
        X509Certificate2 certificate,
        AsymmetricSecretKey secretKey
    )
    {
        switch (secretKey)
        {
            case RsaSecretKey rsaSecretKey:
            {
                using var rsa = rsaSecretKey.ExportRSA();
                return certificate.CopyWithPrivateKey(rsa);
            }
            case EccSecretKey eccSecretKey:
            {
                // .NET reads a certificate whose key usage is key agreement alone only as an ECDH key: it has no
                // ECDSA public key, and CopyWithPrivateKey(ECDsa) refuses it (#265).
                using var ecdsaPublicKey = certificate.GetECDsaPublicKey();
                if (ecdsaPublicKey is null)
                {
                    using var ecDiffieHellman = eccSecretKey.ExportECDiffieHellman();
                    return certificate.CopyWithPrivateKey(ecDiffieHellman);
                }

                using var ecdsa = eccSecretKey.ExportECDsa();
                return certificate.CopyWithPrivateKey(ecdsa);
            }
            case AkpSecretKey akpSecretKey:
            {
                using var mlDsa = akpSecretKey.ExportMLDsa();
                return certificate.CopyWithPrivateKey(mlDsa);
            }
            case MlKemSecretKey mlKemSecretKey:
            {
                using var mlKem = mlKemSecretKey.ExportMLKem();
                return certificate.CopyWithPrivateKey(mlKem);
            }
            case SlhDsaSecretKey slhDsaSecretKey:
            {
                using var slhDsa = slhDsaSecretKey.ExportSlhDsa();
                return certificate.CopyWithPrivateKey(slhDsa);
            }
            // .NET 10's CopyWithPrivateKey(CompositeMLDsa) checks the key against the certificate and then throws
            // PlatformNotSupportedException on every platform, so a composite ML-DSA key has no binding yet.
            case CompositeMlDsaSecretKey:
            default:
                throw new NotSupportedException(
                    $"A key of the type '{secretKey.KeyType}' has no certificate binding."
                );
        }
    }
#pragma warning restore SYSLIB5006
}
