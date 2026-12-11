// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;

namespace NCode.Secrets.KeyMaterial;

/// <summary>
/// Provides the default implementation of <see cref="IRandomNumberGenerator"/>, which forwards to
/// <see cref="RandomNumberGenerator"/>.
/// </summary>
internal sealed class DefaultRandomNumberGenerator : IRandomNumberGenerator
{
    /// <inheritdoc />
    public void Fill(Span<byte> data) => RandomNumberGenerator.Fill(data);
}
