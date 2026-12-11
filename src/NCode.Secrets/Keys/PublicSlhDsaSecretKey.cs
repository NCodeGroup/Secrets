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
#pragma warning restore SYSLIB5006
