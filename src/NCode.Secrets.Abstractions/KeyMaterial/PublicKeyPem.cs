// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using JetBrains.Annotations;
using NCode.Buffers;

namespace NCode.Secrets.KeyMaterial;

/// <summary>
/// Reads the <c>PUBLIC KEY</c> PEM block, the PEM form of a <c>SubjectPublicKeyInfo</c> (RFC 7468 §13), so every key
/// type descriptor, in this library or another package, reads a public key PEM the same way.
/// </summary>
/// <seealso href="/concepts/key-types/"/>
[PublicAPI]
public static class PublicKeyPem
{
    /// <summary>
    /// The label of a <c>SubjectPublicKeyInfo</c> PEM block, <c>PUBLIC KEY</c>.
    /// </summary>
    public const string Label = "PUBLIC KEY";

    /// <summary>
    /// Reads the DER-encoded <c>SubjectPublicKeyInfo</c> of the first PEM block in <paramref name="pem"/>, which must
    /// be a <c>PUBLIC KEY</c> block. It checks the PEM armor and the label only: the caller imports the
    /// <c>SubjectPublicKeyInfo</c> and refuses a key of another family.
    /// </summary>
    /// <param name="pem">The PEM text to read.</param>
    /// <returns>The DER-encoded <c>SubjectPublicKeyInfo</c> of the block.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="pem"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">The text holds no well-formed PEM block, or the label of its first block
    /// isn't <c>PUBLIC KEY</c>.</exception>
    public static byte[] ReadSubjectPublicKeyInfo(string pem)
    {
        ArgumentNullException.ThrowIfNull(pem);

        if (!PemEncoding.TryFind(pem, out var fields))
            throw new ArgumentException("The supplied PEM material is malformed.", nameof(pem));

        var label = pem.AsSpan(fields.Label);
        if (!label.SequenceEqual(Label))
            throw new ArgumentException(
                $"Only '{Label}' PEM material may be imported; got '{label}'.",
                nameof(pem)
            );

        var base64 = pem.AsSpan(fields.Base64Data);
        return BinaryTextEncoding.DecodeToArray(base64, BinaryTextFormat.Base64);
    }
}
