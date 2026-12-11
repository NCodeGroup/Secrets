// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Secrets.KeyMaterial;

namespace NCode.Secrets.Tests.KeyMaterial;

/// <summary>
/// Fills every buffer with <see cref="Value"/>, so a test can tell the bytes that the code under test drew.
/// </summary>
internal sealed class FixedRandomNumberGenerator : IRandomNumberGenerator
{
    /// <summary>
    /// The byte that every buffer is filled with.
    /// </summary>
    public const byte Value = 0x2A;

    /// <inheritdoc />
    public void Fill(Span<byte> data) => data.Fill(Value);
}
