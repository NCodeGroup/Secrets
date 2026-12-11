// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.KeyMaterial;

namespace NCode.Secrets.Keys;

// See the note on SlhDsaSecretKey: .NET 10's SlhDsa type is [Experimental] (SYSLIB5006).
// See ADR-1597.
#pragma warning disable SYSLIB5006

/// <summary>
/// An <see cref="SlhDsaSecretKey"/> that holds the SLH-DSA private key as <c>PKCS#8</c> DER, protected in memory. Can
/// both sign and verify.
/// </summary>
internal sealed class DefaultSlhDsaSecretKey(
    ISecretKeyMaterialProtector protector,
    KeyMetadata metadata,
    SlhDsaAlgorithm algorithm,
    ReadOnlyMemory<byte> protectedPkcs8PrivateKey,
    ReadOnlyMemory<byte> publicKey,
    ReadOnlyMemory<byte>? certificateRawData
) : SlhDsaSecretKey(metadata, algorithm, publicKey, certificateRawData)
{
    private ISecretKeyMaterialProtector Protector { get; } = protector;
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
