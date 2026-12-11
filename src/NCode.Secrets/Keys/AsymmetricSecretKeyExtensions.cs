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
// See ADR-1595 decision 4.
[PublicAPI]
public static class AsymmetricSecretKeyExtensions
{
    /// <param name="secretKey">The <see cref="AsymmetricSecretKey"/> whose public half to identify.</param>
    extension(AsymmetricSecretKey secretKey)
    {
        /// <summary>
        /// Computes the hash of the key's <c>SubjectPublicKeyInfo</c> DER, such as the SHA-256 hash that an HTTP public
        /// key pin carries (RFC 7469 §2.4). Two keys with the same public half have the same hash, whether or not they
        /// hold the private half, and whether or not it is held remotely.
        /// </summary>
        /// <param name="hashAlgorithm">The hash algorithm, such as <see cref="HashAlgorithmName.SHA256"/>.</param>
        /// <returns>The hash of the key's <c>SubjectPublicKeyInfo</c> DER.</returns>
        /// <exception cref="ArgumentNullException">The key is <c>null</c>.</exception>
        /// <exception cref="ArgumentException">The hash algorithm's name is empty.</exception>
        /// <exception cref="CryptographicException">The hash algorithm is not supported.</exception>
        public byte[] ComputeSubjectPublicKeyInfoHash(HashAlgorithmName hashAlgorithm)
        {
            ArgumentNullException.ThrowIfNull(secretKey);

            using var buffer = BufferFactory.CreateContiguousBufferWriter(isSensitive: false);
            IBufferWriter<byte> writer = buffer;
            secretKey.ExportSubjectPublicKeyInfo(ref writer);
            return CryptographicOperations.HashData(hashAlgorithm, buffer.WrittenSpan);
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

            using var buffer = BufferFactory.CreateContiguousBufferWriter(isSensitive: false);
            IBufferWriter<byte> writer = buffer;
            secretKey.ExportSubjectPublicKeyInfo(ref writer);

            using var otherBuffer = BufferFactory.CreateContiguousBufferWriter(isSensitive: false);
            IBufferWriter<byte> otherWriter = otherBuffer;
            other.ExportSubjectPublicKeyInfo(ref otherWriter);

            return buffer.WrittenSpan.SequenceEqual(otherBuffer.WrittenSpan);
        }
    }
}
