// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Asn1;
using System.Security.Cryptography;
using FsCheck;
using FsCheck.Xunit;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.RemoteKeys;

// Property tests that fuzz the DER signature a key management service returns; a fixed Replay seed keeps each run
// the same. See ADR-1568 decision 11.
public class EcdsaSignatureConverterPropertyTests
{
    private static int ToFieldSizeBytes(byte choice) =>
        (choice % 3) switch
        {
            0 => 32,
            1 => 48,
            _ => 66,
        };

    private static byte[] Fit(byte[] value, int fieldSizeBytes) =>
        value.Length == 0 ? [0]
        : value.Length > fieldSizeBytes ? value[..fieldSizeBytes]
        : value;

    // An unsigned big-endian value without its redundant leading zero bytes, as DER encodes an INTEGER.
    private static byte[] Minimal(byte[] value)
    {
        var start = 0;
        while (start < value.Length - 1 && value[start] == 0)
            ++start;
        return value[start..];
    }

    private static byte[] BuildDer(byte[] r, byte[] s)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteIntegerUnsigned(Minimal(r));
            writer.WriteIntegerUnsigned(Minimal(s));
        }
        return writer.Encode();
    }

    #region ConvertDerToIeeeP1363 Tests

    [Property(Replay = "1594,1597")]
    public void ConvertDerToIeeeP1363_ForAnyIntegersThatFitTheField_WritesThemLeftPadded(
        byte[] r,
        byte[] s,
        byte fieldChoice
    )
    {
        var fieldSizeBytes = ToFieldSizeBytes(fieldChoice);
        var rValue = Fit(r, fieldSizeBytes);
        var sValue = Fit(s, fieldSizeBytes);
        var der = BuildDer(rValue, sValue);
        var expected = new byte[fieldSizeBytes * 2];
        rValue.CopyTo(expected, fieldSizeBytes - rValue.Length);
        sValue.CopyTo(expected, (fieldSizeBytes * 2) - sValue.Length);
        var destination = new byte[fieldSizeBytes * 2];

        var written = EcdsaSignatureConverter.ConvertDerToIeeeP1363(
            der,
            fieldSizeBytes,
            destination
        );

        Assert.Equal(expected.Length, written);
        Assert.Equal(expected, destination);
    }

    [Property(Replay = "1594,1597")]
    public void ConvertDerToIeeeP1363_WhenAnyBytesFollowTheSequence_Throws(
        byte[] r,
        byte[] s,
        NonEmptyArray<byte> trailing
    )
    {
        const int fieldSizeBytes = 32;
        byte[] der = [.. BuildDer(Fit(r, fieldSizeBytes), Fit(s, fieldSizeBytes)), .. trailing.Get];
        var destination = new byte[fieldSizeBytes * 2];

        var exception = Assert.Throws<CryptographicException>(() =>
            EcdsaSignatureConverter.ConvertDerToIeeeP1363(der, fieldSizeBytes, destination)
        );

        Assert.Equal("The signature is not a valid DER encoding.", exception.Message);
    }

    #endregion
}
