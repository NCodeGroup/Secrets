// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using JetBrains.Annotations;

namespace NCode.Secrets.Keys;

// .NET 10's CompositeMLDsa and CompositeMLDsaAlgorithm types are [Experimental] (SYSLIB5006) as a whole, but RFC 10073
// fixes the algorithm and its PKCS#8 and SubjectPublicKeyInfo encodings (ADR-1605 decision 8). The type names them
// throughout, so the suppression spans the type and ends after it; remove it once .NET drops the attribute.
#pragma warning disable SYSLIB5006

/// <summary>
/// Represents a post-quantum composite <c>ML-DSA</c> (RFC 10073) signature key that pairs <c>ML-DSA</c> with
/// <c>RSA</c>, <c>ECDSA</c> or <c>EdDSA</c>. The key material is the raw public key (always present) and, for a
/// private key, the <see cref="CompositeMLDsa"/> private key reached through <see cref="ExportCompositeMLDsa"/>. Its
/// public material is produced as <c>SubjectPublicKeyInfo</c> DER (RFC 10073).
/// </summary>
/// <param name="metadata">The <see cref="KeyMetadata"/> for the key.</param>
/// <param name="algorithm">The composite combination (for example <c>MLDSA65-ECDSA-P256-SHA512</c>).</param>
/// <param name="keySizeBits">The size of the key's <c>ML-DSA</c> public key, in bits.</param>
/// <param name="publicKey">The raw composite public key bytes.</param>
/// <param name="certificateRawData">The optional DER-encoded certificate bytes, or <see langword="null"/>.</param>
/// <seealso href="/concepts/keys/"/>
[PublicAPI]
public abstract class CompositeMlDsaSecretKey(
    KeyMetadata metadata,
    CompositeMLDsaAlgorithm algorithm,
    int keySizeBits,
    ReadOnlyMemory<byte> publicKey,
    ReadOnlyMemory<byte>? certificateRawData
) : AsymmetricSecretKey(metadata, keySizeBits, certificateRawData)
{
    /// <summary>
    /// The <see cref="SecretKey.KeyType"/> value for a composite ML-DSA key.
    /// </summary>
    public const string TypeName = SecretKeyTypes.CompositeMlDsa;

    /// <inheritdoc />
    public override string KeyType => TypeName;

    /// <summary>
    /// Gets the composite combination this key uses.
    /// </summary>
    public CompositeMLDsaAlgorithm Algorithm { get; } = algorithm;

    /// <summary>
    /// Gets the name of the key's combination (for example <c>MLDSA65-ECDSA-P256-SHA512</c>).
    /// </summary>
    public string AlgorithmName => Algorithm.Name;

    /// <summary>
    /// Gets the raw composite ML-DSA public key as read-only memory.
    /// </summary>
    protected ReadOnlyMemory<byte> RawPublicKey { get; } = publicKey;

    /// <summary>
    /// Writes the raw composite ML-DSA public key bytes to the destination.
    /// </summary>
    /// <param name="destination">The writer that receives the raw public key.</param>
    /// <typeparam name="TWriter">The type of the writer.</typeparam>
    public void ExportPublicKey<TWriter>(ref TWriter destination)
        where TWriter : IBufferWriter<byte>, allows ref struct
    {
        var source = RawPublicKey.Span;
        var span = destination.GetSpan(source.Length);
        source.CopyTo(span);
        destination.Advance(source.Length);
    }

    /// <summary>
    /// Creates a <see cref="CompositeMLDsa"/> instance from this key's material. A private key yields a signing
    /// instance; a public-only key yields a verify-only instance. The caller owns the returned instance and must
    /// dispose it.
    /// </summary>
    /// <returns>The newly created <see cref="CompositeMLDsa"/> instance.</returns>
    public abstract CompositeMLDsa ExportCompositeMLDsa();

    /// <summary>
    /// Verifies that a composite ML-DSA signature is valid for the data and the context, as
    /// <see cref="CompositeMLDsa.VerifyData(ReadOnlySpan{byte}, ReadOnlySpan{byte}, ReadOnlySpan{byte})"/> does.
    /// </summary>
    /// <param name="data">The data that was signed.</param>
    /// <param name="signature">The signature to verify.</param>
    /// <param name="context">The context the data was signed with, empty when none was given.</param>
    /// <returns><see langword="true"/> when the signature is valid for the data and the context; otherwise,
    /// <see langword="false"/>.</returns>
    /// <remarks>
    /// This implementation imports the key's public half into a new <see cref="CompositeMLDsa"/> for each call and
    /// disposes it, so a key that holds its private half verifies without exporting it. A key that holds only its public
    /// half reuses the objects it verifies with, so a verification doesn't import the key again.
    /// </remarks>
    // See ADR-1702 decision 1.
    public virtual bool VerifyData(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> context = default
    )
    {
        using var key = CompositeMLDsa.ImportCompositeMLDsaPublicKey(Algorithm, RawPublicKey.Span);
        return key.VerifyData(data, signature, context);
    }

    /// <inheritdoc />
    public override void ExportSubjectPublicKeyInfo<TWriter>(ref TWriter destination)
    {
        using var key = CompositeMLDsa.ImportCompositeMLDsaPublicKey(Algorithm, RawPublicKey.Span);
        WriteSubjectPublicKeyInfo(
            key,
            static (source, span) =>
                source.TryExportSubjectPublicKeyInfo(span, out var bytesWritten)
                    ? bytesWritten
                    : null,
            ref destination
        );
    }
}
#pragma warning restore SYSLIB5006
