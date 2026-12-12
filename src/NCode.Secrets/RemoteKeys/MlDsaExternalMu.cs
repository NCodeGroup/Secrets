// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Computes the message representative μ of FIPS 204 section 6.2 that a key management service signs for a remote
/// ML-DSA key: μ = SHAKE256(SHAKE256(pk, 64) ‖ 0x00 ‖ 0x00 ‖ M, 64), for the raw public key pk, the empty context and
/// the message M. Its signature is the one pure ML-DSA makes over M.
/// </summary>
// See ADR-1604 decision 4.
internal static class MlDsaExternalMu
{
    /// <summary>
    /// The size in bytes of μ and of the public key's hash tr.
    /// </summary>
    public const int SizeInBytes = 64;

    /// <summary>
    /// The domain separator and context length of the empty context.
    /// </summary>
    private static ReadOnlySpan<byte> EmptyContextPrefix => [0x00, 0x00];

    /// <summary>
    /// Computes μ for the raw public key and the message, with the empty context, and writes it to
    /// <paramref name="mu"/>.
    /// </summary>
    /// <param name="publicKey">The raw public key of the ML-DSA key.</param>
    /// <param name="message">The message that the signature is over.</param>
    /// <param name="mu">
    /// Receives the first <see cref="SizeInBytes"/> bytes of μ, so it must be at least that long.
    /// </param>
    /// <exception cref="PlatformNotSupportedException">The platform has no SHAKE256.</exception>
    public static void Compute(
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> message,
        Span<byte> mu
    )
    {
        Span<byte> publicKeyHash = stackalloc byte[SizeInBytes];
        Shake256.HashData(publicKey, publicKeyHash);

        using var shake = new Shake256();
        shake.AppendData(publicKeyHash);
        shake.AppendData(EmptyContextPrefix);
        shake.AppendData(message);
        shake.GetHashAndReset(mu[..SizeInBytes]);
    }
}
