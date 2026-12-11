// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Secrets.KeyMaterial;

/// <summary>
/// Fills buffers with cryptographically strong random bytes: the seam over
/// <see cref="System.Security.Cryptography.RandomNumberGenerator"/> through which the key model generates key material
/// and nonces, so a test can control them.
/// </summary>
internal interface IRandomNumberGenerator
{
    /// <summary>
    /// Fills the buffer with cryptographically strong random bytes.
    /// </summary>
    /// <param name="data">The buffer to fill.</param>
    void Fill(Span<byte> data);
}
