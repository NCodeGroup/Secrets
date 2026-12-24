// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Buffers;

namespace NCode.Secrets.Keys;

/// <summary>
/// Provides extension methods that lease the bytes of a <see cref="SymmetricSecretKey"/>.
/// </summary>
/// <seealso href="/concepts/keys/"/>
// See ADR-1713 decision 2.
[PublicAPI]
public static class SymmetricSecretKeyExtensions
{
    /// <param name="secretKey">The <see cref="SymmetricSecretKey"/> whose bytes to lease.</param>
    extension(SymmetricSecretKey secretKey)
    {
        /// <summary>
        /// Exports the key's bytes into a sensitive lease and returns the lease. The bytes are valid until the lease is
        /// disposed, which zeroes them.
        /// </summary>
        /// <param name="key">The key's bytes, valid until the returned lease is disposed.</param>
        /// <returns>The lease that owns the key's bytes.</returns>
        /// <exception cref="ArgumentNullException">The key is <c>null</c>.</exception>
        public IDisposable RentPrivateKey(out ReadOnlySpan<byte> key)
        {
            ArgumentNullException.ThrowIfNull(secretKey);

            var lease = BufferFactory.Rent(
                secretKey.KeySizeBytes,
                isSensitive: true,
                out Span<byte> buffer
            );
            try
            {
                var writer = buffer.GetFixedBufferWriter();
                secretKey.ExportPrivateKey(ref writer);
                key = buffer[..writer.WrittenCount];
                return lease;
            }
            catch
            {
                lease.Dispose();
                throw;
            }
        }
    }
}
