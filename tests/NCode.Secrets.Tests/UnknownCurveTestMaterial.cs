// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Secrets.Tests;

// Elliptic-curve key material whose curve identifier names no curve, which the factory's and the key type descriptors'
// tests share. See ADR-1609.
internal static class UnknownCurveTestMaterial
{
    // The DER of P-256's object identifier, 1.2.840.10045.3.1.7 (RFC 5480). Its first content byte, 0x2A, changed to
    // 0x2B makes 1.3.840.10045.3.1.7, which names no curve.
    private static byte[] P256CurveOid { get; } =
    [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];

    // A copy of a P-256 key's encoding whose curve identifier names no curve.
    public static byte[] WithAnUnknownCurve(byte[] encoded)
    {
        var index = encoded.AsSpan().IndexOf(P256CurveOid);
        Assert.True(index >= 0, "The encoding holds no P-256 curve identifier.");

        var changed = encoded.ToArray();
        changed[index + 2] = 0x2B;
        return changed;
    }
}
