// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;

namespace NCode.Secrets.Keys;

// See the note on SlhDsaSecretKey: .NET 10's SlhDsa type is [Experimental] (SYSLIB5006). See ADR-1597.
#pragma warning disable SYSLIB5006

/// <summary>
/// Provides an <see cref="SlhDsaSecretKey"/> that holds only the <b>public</b> half of an SLH-DSA key. It can verify
/// signatures but not produce them. The public key is not secret, so it is stored unprotected.
/// </summary>
/// <param name="metadata">The <see cref="KeyMetadata"/> for the key.</param>
/// <param name="algorithm">The SLH-DSA parameter set (for example <c>SLH-DSA-SHA2-128s</c>).</param>
/// <param name="publicKey">The raw SLH-DSA public key bytes.</param>
/// <param name="certificateRawData">The optional DER-encoded certificate bytes, or <see langword="null"/>.</param>
internal sealed class PublicSlhDsaSecretKey(
    KeyMetadata metadata,
    SlhDsaAlgorithm algorithm,
    ReadOnlyMemory<byte> publicKey,
    ReadOnlyMemory<byte>? certificateRawData
) : SlhDsaSecretKey(metadata, algorithm, publicKey, certificateRawData)
{
    /// <inheritdoc />
    public override bool HasPrivateKey => false;

    /// <inheritdoc />
    public override SlhDsa ExportSlhDsa() =>
        SlhDsa.ImportSlhDsaPublicKey(Algorithm, RawPublicKey.Span);
}
