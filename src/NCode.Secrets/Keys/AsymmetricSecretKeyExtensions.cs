// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using JetBrains.Annotations;
using NCode.Buffers;

namespace NCode.Secrets.Keys;

/// <summary>
/// Provides extension methods that identify the public half of an <see cref="AsymmetricSecretKey"/> by its
/// <c>SubjectPublicKeyInfo</c> (SPKI) DER, which holds no private key material.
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

            using var subjectPublicKeyInfo = ExportSubjectPublicKeyInfo(secretKey);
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

            using var subjectPublicKeyInfo = ExportSubjectPublicKeyInfo(secretKey);
            using var otherSubjectPublicKeyInfo = ExportSubjectPublicKeyInfo(other);
            return subjectPublicKeyInfo.WrittenSpan.SequenceEqual(
                otherSubjectPublicKeyInfo.WrittenSpan
            );
        }
    }

    /// <summary>
    /// Exports the <c>SubjectPublicKeyInfo</c> DER of <paramref name="secretKey"/> into a rented buffer, which holds no
    /// secret and which the caller disposes.
    /// </summary>
    /// <param name="secretKey">The key whose public half to export.</param>
    /// <returns>The rented buffer that holds the <c>SubjectPublicKeyInfo</c> DER.</returns>
    private static ContiguousBufferWriter<byte> ExportSubjectPublicKeyInfo(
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
}
