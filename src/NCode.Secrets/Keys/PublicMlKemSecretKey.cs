// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;

namespace NCode.Secrets.Keys;

/// <summary>
/// Provides an <see cref="MlKemSecretKey"/> that holds only the <b>public</b> half of an ML-KEM key, its encapsulation
/// key. It can encapsulate a shared secret but not decapsulate one. The public key is not secret, so it is stored
/// unprotected.
/// </summary>
internal sealed class PublicMlKemSecretKey(
    KeyMetadata metadata,
    MLKemAlgorithm algorithm,
    ReadOnlyMemory<byte> publicKey,
    ReadOnlyMemory<byte>? certificateRawData
) : MlKemSecretKey(metadata, algorithm, publicKey, certificateRawData)
{
    /// <inheritdoc />
    public override bool HasPrivateKey => false;

    /// <inheritdoc />
    public override MLKem ExportMLKem() =>
        MLKem.ImportEncapsulationKey(Algorithm, RawPublicKey.Span);
}
