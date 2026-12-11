// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using JetBrains.Annotations;

namespace NCode.Secrets.Keys;

// ML-KEM's PKCS#8, SubjectPublicKeyInfo and PEM members are [Experimental] (SYSLIB5006) in .NET 10, but RFC 9935 fixes
// their encoding (ADR-1597). Each member that calls one suppresses SYSLIB5006 around itself; remove the suppressions
// once .NET drops the attribute.

/// <summary>
/// Represents a post-quantum <c>ML-KEM</c> (FIPS 203) key encapsulation key. The key material is the raw encapsulation
/// key (always present) and, for a private key, the <see cref="MLKem"/> decapsulation key reached through
/// <see cref="ExportMLKem"/>. Its public material is produced as <c>SubjectPublicKeyInfo</c> DER (RFC 9935).
/// </summary>
/// <param name="metadata">The <see cref="KeyMetadata"/> for the key.</param>
/// <param name="algorithm">The ML-KEM parameter set (<c>ML-KEM-512</c>, <c>ML-KEM-768</c>, or
/// <c>ML-KEM-1024</c>).</param>
/// <param name="publicKey">The raw ML-KEM encapsulation key bytes.</param>
/// <param name="certificateRawData">The optional DER-encoded certificate bytes, or <see langword="null"/>.</param>
[PublicAPI]
public abstract class MlKemSecretKey(
    KeyMetadata metadata,
    MLKemAlgorithm algorithm,
    ReadOnlyMemory<byte> publicKey,
    ReadOnlyMemory<byte>? certificateRawData
) : AsymmetricSecretKey(metadata, algorithm.EncapsulationKeySizeInBytes * 8, certificateRawData)
{
    /// <summary>
    /// The <see cref="SecretKey.KeyType"/> value for an ML-KEM key.
    /// </summary>
    public const string TypeName = SecretKeyTypes.MlKem;

    /// <inheritdoc />
    public override string KeyType => TypeName;

    /// <summary>
    /// Gets the ML-KEM parameter set this key uses.
    /// </summary>
    public MLKemAlgorithm Algorithm { get; } = algorithm;

    /// <summary>
    /// Gets the name of the key's parameter set (for example <c>ML-KEM-768</c>).
    /// </summary>
    public string AlgorithmName => Algorithm.Name;

    /// <summary>
    /// Gets the raw ML-KEM encapsulation key as read-only memory.
    /// </summary>
    protected ReadOnlyMemory<byte> RawPublicKey { get; } = publicKey;

    /// <summary>
    /// Writes the raw ML-KEM encapsulation key bytes to the destination.
    /// </summary>
    /// <param name="destination">The writer that receives the raw encapsulation key.</param>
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
    /// Creates an <see cref="MLKem"/> instance from this key's material. A private key yields an instance that
    /// decapsulates; a public-only key yields one that only encapsulates. The caller owns the returned instance and
    /// must dispose it.
    /// </summary>
    /// <returns>The newly created <see cref="MLKem"/> instance.</returns>
    public abstract MLKem ExportMLKem();

#pragma warning disable SYSLIB5006 // See the note above the type.
    /// <inheritdoc />
    public override void ExportSubjectPublicKeyInfo<TWriter>(ref TWriter destination)
    {
        using var key = MLKem.ImportEncapsulationKey(Algorithm, RawPublicKey.Span);
        var sizeHint = 512;
        while (true)
        {
            var span = destination.GetSpan(sizeHint);
            if (key.TryExportSubjectPublicKeyInfo(span, out var bytesWritten))
            {
                destination.Advance(bytesWritten);
                return;
            }

            sizeHint = checked(sizeHint * 2);
        }
    }
#pragma warning restore SYSLIB5006
}
