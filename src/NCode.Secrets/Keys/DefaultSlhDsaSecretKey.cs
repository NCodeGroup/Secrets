// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.KeyMaterial;

namespace NCode.Secrets.Keys;

// .NET 10's SlhDsa and SlhDsaAlgorithm types are [Experimental] (SYSLIB5006) as a whole, but FIPS 205 fixes the
// algorithm and RFC 9909 its PKCS#8 and SubjectPublicKeyInfo encodings (ADR-1597). The type names them throughout, so
// the suppression spans the type and ends after it; remove it once .NET drops the attribute.
#pragma warning disable SYSLIB5006

/// <summary>
/// An <see cref="SlhDsaSecretKey"/> that holds the SLH-DSA private key as <c>PKCS#8</c> DER, protected in memory. Can
/// both sign and verify.
/// </summary>
/// <param name="protector">Protects the private key in memory.</param>
/// <param name="metadata">The <see cref="KeyMetadata"/> for the key.</param>
/// <param name="algorithm">The SLH-DSA parameter set (for example <c>SLH-DSA-SHA2-128s</c>).</param>
/// <param name="protectedPkcs8PrivateKey">The <c>PKCS#8</c> DER private key, protected in memory.</param>
/// <param name="publicKey">The raw SLH-DSA public key bytes.</param>
/// <param name="certificateRawData">The optional DER-encoded certificate bytes, or <see langword="null"/>.</param>
internal sealed class DefaultSlhDsaSecretKey(
    ISecretKeyMaterialProtector protector,
    KeyMetadata metadata,
    SlhDsaAlgorithm algorithm,
    ReadOnlyMemory<byte> protectedPkcs8PrivateKey,
    ReadOnlyMemory<byte> publicKey,
    ReadOnlyMemory<byte>? certificateRawData
) : SlhDsaSecretKey(metadata, algorithm, publicKey, certificateRawData)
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
    public override SlhDsa ExportSlhDsa()
    {
        using var lease = Protector.RentUnprotected(ProtectedPkcs8PrivateKey.Span, out var pkcs8);
        return SlhDsa.ImportPkcs8PrivateKey(pkcs8);
    }
}
#pragma warning restore SYSLIB5006
