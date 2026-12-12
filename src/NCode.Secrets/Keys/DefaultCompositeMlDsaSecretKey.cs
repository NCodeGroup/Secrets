// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.KeyMaterial;

namespace NCode.Secrets.Keys;

// .NET 10's CompositeMLDsa and CompositeMLDsaAlgorithm types are [Experimental] (SYSLIB5006) as a whole, but RFC 10073
// fixes the algorithm and its PKCS#8 and SubjectPublicKeyInfo encodings (ADR-1605 decision 8). The type names them
// throughout, so the suppression spans the type and ends after it; remove it once .NET drops the attribute.
#pragma warning disable SYSLIB5006

/// <summary>
/// A <see cref="CompositeMlDsaSecretKey"/> that holds the composite ML-DSA private key as <c>PKCS#8</c> DER, protected
/// in memory. Can both sign and verify.
/// </summary>
/// <param name="protector">Protects the private key in memory.</param>
/// <param name="metadata">The <see cref="KeyMetadata"/> for the key.</param>
/// <param name="algorithm">The composite combination (for example <c>MLDSA65-ECDSA-P256-SHA512</c>).</param>
/// <param name="keySizeBits">The size of the key's <c>ML-DSA</c> public key, in bits.</param>
/// <param name="protectedPkcs8PrivateKey">The <c>PKCS#8</c> DER private key, protected in memory.</param>
/// <param name="publicKey">The raw composite public key bytes.</param>
/// <param name="certificateRawData">The optional DER-encoded certificate bytes, or <see langword="null"/>.</param>
internal sealed class DefaultCompositeMlDsaSecretKey(
    ISecretKeyMaterialProtector protector,
    KeyMetadata metadata,
    CompositeMLDsaAlgorithm algorithm,
    int keySizeBits,
    ReadOnlyMemory<byte> protectedPkcs8PrivateKey,
    ReadOnlyMemory<byte> publicKey,
    ReadOnlyMemory<byte>? certificateRawData
) : CompositeMlDsaSecretKey(metadata, algorithm, keySizeBits, publicKey, certificateRawData)
{
    /// <summary>
    /// Gets the protector that wraps the private key in memory.
    /// </summary>
    private ISecretKeyMaterialProtector Protector { get; } = protector;

    /// <summary>
    /// Gets the <c>PKCS#8</c> DER private key, protected in memory.
    /// </summary>
    private ReadOnlyMemory<byte> ProtectedPkcs8PrivateKey { get; } = protectedPkcs8PrivateKey;

    /// <inheritdoc />
    public override bool HasPrivateKey => true;

    /// <inheritdoc />
    public override CompositeMLDsa ExportCompositeMLDsa()
    {
        using var lease = Protector.RentUnprotected(ProtectedPkcs8PrivateKey.Span, out var pkcs8);
        return CompositeMLDsa.ImportPkcs8PrivateKey(pkcs8);
    }
}
#pragma warning restore SYSLIB5006
