// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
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
        var base64 = FindSubjectPublicKeyInfo(pem);
        return BinaryTextEncoding.DecodeToArray(base64, BinaryTextFormat.Base64);
    }

    /// <summary>
    /// Reads the DER-encoded <c>SubjectPublicKeyInfo</c> of the first PEM block in <paramref name="pem"/>, which must
    /// be a <c>PUBLIC KEY</c> block, and writes it to <paramref name="destination"/>. It checks the PEM armor and the
    /// label only: the caller imports the <c>SubjectPublicKeyInfo</c> and refuses a key of another family.
    /// </summary>
    /// <typeparam name="TWriter">The type of the buffer writer that receives the DER bytes.</typeparam>
    /// <param name="pem">The PEM text to read.</param>
    /// <param name="destination">The buffer writer that receives the DER-encoded <c>SubjectPublicKeyInfo</c>; nothing
    /// is written to it when the text is refused.</param>
    /// <exception cref="ArgumentNullException"><paramref name="pem"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">The text holds no well-formed PEM block, or the label of its first block
    /// isn't <c>PUBLIC KEY</c>.</exception>
    public static void ReadSubjectPublicKeyInfo<TWriter>(string pem, ref TWriter destination)
        where TWriter : IBufferWriter<byte>, allows ref struct
    {
        var base64 = FindSubjectPublicKeyInfo(pem);
        BinaryTextEncoding.WriteDecoded(base64, BinaryTextFormat.Base64, ref destination);
    }

    /// <summary>
    /// Finds the base64 text of the first PEM block in <paramref name="pem"/>, which must be a <c>PUBLIC KEY</c>
    /// block. The PEM reader has validated the base64 text, so decoding it doesn't fail.
    /// </summary>
    /// <param name="pem">The PEM text to read.</param>
    /// <returns>The base64 text of the block.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="pem"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">The text holds no well-formed PEM block, or the label of its first block
    /// isn't <c>PUBLIC KEY</c>.</exception>
    private static ReadOnlySpan<char> FindSubjectPublicKeyInfo(string pem)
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

        return pem.AsSpan(fields.Base64Data);
    }
}
