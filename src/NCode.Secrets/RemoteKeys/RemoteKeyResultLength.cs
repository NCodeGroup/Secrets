// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Checks the length that a remote key provider reports for a result it wrote into a buffer of the key model, and
/// clears the whole buffer when it refuses the length, so a plaintext or shared secret the provider wrote never outlives
/// the refusal.
/// </summary>
internal static class RemoteKeyResultLength
{
    /// <summary>
    /// Returns the length that a provider reports for a result it wrote, or clears the buffer it wrote into and throws
    /// when the length doesn't fit that buffer.
    /// </summary>
    /// <param name="written">The number of bytes the provider reports it wrote.</param>
    /// <param name="buffer">The buffer the provider wrote into, which is cleared whole when the length doesn't fit
    /// it.</param>
    /// <param name="what">What the result is, such as <c>signature</c>, which the exception's message names.</param>
    /// <returns><paramref name="written"/>.</returns>
    /// <exception cref="CryptographicException">The length is negative or longer than the buffer.</exception>
    internal static int Check(int written, Span<byte> buffer, string what)
    {
        if (written >= 0 && written <= buffer.Length)
            return written;

        CryptographicOperations.ZeroMemory(buffer);
        throw new CryptographicException(
            $"The provider reported a {what} length that does not fit the buffer."
        );
    }
}
