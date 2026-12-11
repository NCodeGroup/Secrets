// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Checks the length that a remote key provider reports for a result it wrote into a buffer of the key model.
/// </summary>
internal static class RemoteKeyResultLength
{
    /// <summary>
    /// Returns the length that a provider reports for a result it wrote, or throws when the length doesn't fit the
    /// buffer it wrote into.
    /// </summary>
    /// <param name="written">The number of bytes the provider reports it wrote.</param>
    /// <param name="bufferLength">The length of the buffer the provider wrote into.</param>
    /// <param name="what">What the result is, such as <c>signature</c>, which the exception's message names.</param>
    /// <returns><paramref name="written"/>.</returns>
    /// <exception cref="CryptographicException">The length is negative or longer than the buffer.</exception>
    internal static int Check(int written, int bufferLength, string what)
    {
        if (written < 0 || written > bufferLength)
            throw new CryptographicException(
                $"The provider reported a {what} length that does not fit the buffer."
            );

        return written;
    }
}
