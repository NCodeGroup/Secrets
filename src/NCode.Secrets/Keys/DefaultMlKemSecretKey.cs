// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.KeyMaterial;

namespace NCode.Secrets.Keys;

// ML-KEM's PKCS#8, SubjectPublicKeyInfo and PEM members are [Experimental] (SYSLIB5006) in .NET 10, but RFC 9935 fixes
// their encoding (ADR-1597). Each member that calls one suppresses SYSLIB5006 around itself; remove the suppressions
// once .NET drops the attribute.

/// <summary>
/// An <see cref="MlKemSecretKey"/> that holds the ML-KEM private key as <c>PKCS#8</c> DER, protected in memory. Can
/// both decapsulate and encapsulate.
/// </summary>
/// <param name="protector">Protects the private key in memory.</param>
/// <param name="metadata">The <see cref="KeyMetadata"/> for the key.</param>
/// <param name="algorithm">The ML-KEM parameter set (<c>ML-KEM-512</c>, <c>ML-KEM-768</c>, or
/// <c>ML-KEM-1024</c>).</param>
/// <param name="protectedPkcs8PrivateKey">The <c>PKCS#8</c> DER private key, protected in memory.</param>
/// <param name="publicKey">The raw ML-KEM encapsulation key bytes.</param>
/// <param name="certificateRawData">The optional DER-encoded certificate bytes, or <see langword="null"/>.</param>
internal sealed class DefaultMlKemSecretKey(
    ISecretKeyMaterialProtector protector,
    KeyMetadata metadata,
    MLKemAlgorithm algorithm,
    ReadOnlyMemory<byte> protectedPkcs8PrivateKey,
    ReadOnlyMemory<byte> publicKey,
    ReadOnlyMemory<byte>? certificateRawData
) : MlKemSecretKey(metadata, algorithm, publicKey, certificateRawData)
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

#pragma warning disable SYSLIB5006 // See the note above the type.
    /// <inheritdoc />
    public override MLKem ExportMLKem()
    {
        using var lease = Protector.RentUnprotected(ProtectedPkcs8PrivateKey.Span, out var pkcs8);
        return MLKem.ImportPkcs8PrivateKey(pkcs8);
    }
#pragma warning restore SYSLIB5006
}
