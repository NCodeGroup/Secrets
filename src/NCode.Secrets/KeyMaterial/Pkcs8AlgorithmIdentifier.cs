// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Asn1;
using System.Security.Cryptography;

namespace NCode.Secrets.KeyMaterial;

/// <summary>
/// Reads the algorithm of a <c>PKCS#8</c> private key, by which the key model tells a key's family or combination.
/// </summary>
// See ADR-1596 decision 3 and ADR-1605 decision 6.
internal static class Pkcs8AlgorithmIdentifier
{
    /// <summary>
    /// Reads the object identifier of a <c>PKCS#8</c> <c>PrivateKeyInfo</c>'s algorithm identifier (RFC 5208): a
    /// <c>SEQUENCE</c> of a version and an <c>AlgorithmIdentifier</c> <c>SEQUENCE</c> whose first element is the object
    /// identifier. The family's own import checks the rest of the key.
    /// </summary>
    /// <param name="pkcs8">The private key using <c>PKCS#8</c> encoding.</param>
    /// <returns>The algorithm's object identifier, in dotted-decimal form.</returns>
    /// <exception cref="CryptographicException">The fields read are not a valid encoding.</exception>
    public static string Read(ReadOnlySpan<byte> pkcs8)
    {
        try
        {
            AsnDecoder.ReadSequence(
                pkcs8,
                AsnEncodingRules.BER,
                out var contentOffset,
                out var contentLength,
                out _
            );
            var content = pkcs8.Slice(contentOffset, contentLength);
            AsnDecoder.ReadEncodedValue(
                content,
                AsnEncodingRules.BER,
                out _,
                out _,
                out var versionLength
            );
            var afterVersion = content[versionLength..];
            AsnDecoder.ReadSequence(
                afterVersion,
                AsnEncodingRules.BER,
                out var algorithmOffset,
                out var algorithmLength,
                out _
            );
            var algorithmIdentifier = afterVersion.Slice(algorithmOffset, algorithmLength);
            return AsnDecoder.ReadObjectIdentifier(
                algorithmIdentifier,
                AsnEncodingRules.BER,
                out _
            );
        }
        catch (AsnContentException exception)
        {
            throw new CryptographicException(
                "The PKCS#8 private key is not a valid encoding.",
                exception
            );
        }
    }
}
