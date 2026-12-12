// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;

namespace NCode.Secrets.Keys;

// .NET 10's CompositeMLDsa and CompositeMLDsaAlgorithm types are [Experimental] (SYSLIB5006) as a whole, but RFC 10073
// fixes the algorithm and its PKCS#8 and SubjectPublicKeyInfo encodings (ADR-1605 decision 8). The type names them
// throughout, so the suppression spans the type and ends after it; remove it once .NET drops the attribute.
#pragma warning disable SYSLIB5006

/// <summary>
/// Provides a <see cref="CompositeMlDsaSecretKey"/> that holds only the <b>public</b> half of a composite ML-DSA key.
/// It can verify signatures but not produce them. The public key is not secret, so it is stored unprotected.
/// </summary>
/// <param name="metadata">The <see cref="KeyMetadata"/> for the key.</param>
/// <param name="algorithm">The composite combination (for example <c>MLDSA65-ECDSA-P256-SHA512</c>).</param>
/// <param name="keySizeBits">The size of the key's <c>ML-DSA</c> public key, in bits.</param>
/// <param name="publicKey">The raw composite public key bytes.</param>
/// <param name="certificateRawData">The optional DER-encoded certificate bytes, or <see langword="null"/>.</param>
internal sealed class PublicCompositeMlDsaSecretKey(
    KeyMetadata metadata,
    CompositeMLDsaAlgorithm algorithm,
    int keySizeBits,
    ReadOnlyMemory<byte> publicKey,
    ReadOnlyMemory<byte>? certificateRawData
) : CompositeMlDsaSecretKey(metadata, algorithm, keySizeBits, publicKey, certificateRawData)
{
    /// <inheritdoc />
    public override bool HasPrivateKey => false;

    /// <inheritdoc />
    public override CompositeMLDsa ExportCompositeMLDsa() =>
        CompositeMLDsa.ImportCompositeMLDsaPublicKey(Algorithm, RawPublicKey.Span);
}
#pragma warning restore SYSLIB5006
