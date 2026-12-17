// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;

namespace NCode.Secrets.Keys;

/// <summary>
/// Provides an <see cref="AkpSecretKey"/> that holds only the <b>public</b> half of an ML-DSA key. It can verify
/// signatures but not produce them; it holds a key that a host only verifies signatures with, such as a partner's
/// public key. The public key is not secret, so it is stored unprotected.
/// </summary>
internal sealed class PublicAkpSecretKey : AkpSecretKey
{
    /// <summary>
    /// Initializes a new instance of the <see cref="PublicAkpSecretKey"/> class.
    /// </summary>
    /// <param name="metadata">The metadata of the key.</param>
    /// <param name="algorithm">The ML-DSA parameter set of the key.</param>
    /// <param name="publicKey">The raw ML-DSA public key bytes.</param>
    /// <param name="certificateRawData">The optional DER-encoded certificate of the key, or <see langword="null"/>.</param>
    public PublicAkpSecretKey(
        KeyMetadata metadata,
        MLDsaAlgorithm algorithm,
        ReadOnlyMemory<byte> publicKey,
        ReadOnlyMemory<byte>? certificateRawData
    )
        : base(metadata, algorithm, publicKey, certificateRawData)
    {
        Verifiers = new PublicKeyPool<MLDsa>(ExportMLDsa, Environment.ProcessorCount);
    }

    /// <summary>
    /// Gets the pool of the <see cref="MLDsa"/> objects that <see cref="VerifyData"/> verifies with.
    /// </summary>
    // See ADR-1701 decision 2.
    internal PublicKeyPool<MLDsa> Verifiers { get; }

    /// <inheritdoc />
    public override bool HasPrivateKey => false;

    /// <inheritdoc />
    public override MLDsa ExportMLDsa() => MLDsa.ImportMLDsaPublicKey(Algorithm, RawPublicKey.Span);

    /// <inheritdoc />
    /// <remarks>
    /// The key verifies with an <see cref="MLDsa"/> it keeps for later verifications, and imports a new one only when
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
