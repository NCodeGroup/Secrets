// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;

namespace NCode.Secrets.Keys;

// .NET 10's SlhDsa and SlhDsaAlgorithm types are [Experimental] (SYSLIB5006) as a whole, but FIPS 205 fixes the
// algorithm and RFC 9909 its PKCS#8 and SubjectPublicKeyInfo encodings (ADR-1597). The type names them throughout, so
// the suppression spans the type and ends after it; remove it once .NET drops the attribute.
#pragma warning disable SYSLIB5006

/// <summary>
/// Provides an <see cref="SlhDsaSecretKey"/> that holds only the <b>public</b> half of an SLH-DSA key. It can verify
/// signatures but not produce them. The public key is not secret, so it is stored unprotected.
/// </summary>
internal sealed class PublicSlhDsaSecretKey : SlhDsaSecretKey
{
    /// <summary>
    /// Initializes a new instance of the <see cref="PublicSlhDsaSecretKey"/> class.
    /// </summary>
    /// <param name="metadata">The <see cref="KeyMetadata"/> for the key.</param>
    /// <param name="algorithm">The SLH-DSA parameter set (for example <c>SLH-DSA-SHA2-128s</c>).</param>
    /// <param name="publicKey">The raw SLH-DSA public key bytes.</param>
    /// <param name="certificateRawData">The optional DER-encoded certificate bytes, or <see langword="null"/>.</param>
    public PublicSlhDsaSecretKey(
        KeyMetadata metadata,
        SlhDsaAlgorithm algorithm,
        ReadOnlyMemory<byte> publicKey,
        ReadOnlyMemory<byte>? certificateRawData
    )
        : base(metadata, algorithm, publicKey, certificateRawData)
    {
        Verifiers = new PublicKeyPool<SlhDsa>(ExportSlhDsa, Environment.ProcessorCount);
    }

    /// <summary>
    /// Gets the pool of the <see cref="SlhDsa"/> objects that <see cref="VerifyData"/> verifies with.
    /// </summary>
    // See ADR-1702 decision 2.
    internal PublicKeyPool<SlhDsa> Verifiers { get; }

    /// <inheritdoc />
    public override bool HasPrivateKey => false;

    /// <inheritdoc />
    public override SlhDsa ExportSlhDsa() =>
        SlhDsa.ImportSlhDsaPublicKey(Algorithm, RawPublicKey.Span);

    /// <inheritdoc />
    /// <remarks>
    /// The key verifies with an <see cref="SlhDsa"/> it keeps for later verifications, and imports a new one only when
    /// every one it keeps is in use.
    /// </remarks>
    public override bool VerifyData(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> context = default
    )
    {
        var verifier = Verifiers.Rent();
        try
        {
            return verifier.VerifyData(data, signature, context);
        }
        finally
        {
            Verifiers.Return(verifier);
        }
    }
}
#pragma warning restore SYSLIB5006
