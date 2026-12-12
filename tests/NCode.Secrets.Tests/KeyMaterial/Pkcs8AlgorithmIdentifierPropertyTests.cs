// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Formats.Asn1;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using FsCheck.Xunit;
using NCode.Secrets.KeyMaterial;

namespace NCode.Secrets.Tests.KeyMaterial;

// Property tests that fuzz the PKCS#8 bytes whose algorithm identifier picks the key family; a fixed Replay seed keeps
// each run the same. See ADR-1596 decision 3.
public partial class Pkcs8AlgorithmIdentifierPropertyTests
{
    // The PKCS#8 private key of one P-256 key, made once for every property.
    private static byte[] EcPkcs8 { get; } = ExportEcPkcs8();

    private static byte[] ExportEcPkcs8()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return ecdsa.ExportPkcs8PrivateKey();
    }

    [GeneratedRegex(@"^[0-2](\.[0-9]+)+$")]
    private static partial Regex DottedObjectIdentifier();

    #region Read Tests

    [Property(Replay = PropertyTestSupport.Replay)]
    public void Read_ForAnyObjectIdentifier_ReturnsItsDottedText(
        byte firstArc,
        byte secondArc,
        uint[] laterArcs
    )
    {
        string[] arcs =
        [
            (firstArc % 3).ToString(CultureInfo.InvariantCulture),
            (secondArc % 40).ToString(CultureInfo.InvariantCulture),
            .. laterArcs.Select(arc => arc.ToString(CultureInfo.InvariantCulture)),
        ];
        var oid = string.Join('.', arcs);
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(0);
            using (writer.PushSequence())
                writer.WriteObjectIdentifier(oid);
            writer.WriteOctetString([]);
        }
        var pkcs8 = writer.Encode();

        var algorithm = Pkcs8AlgorithmIdentifier.Read(pkcs8);

        Assert.Equal(oid, algorithm);
    }

    [Property(Replay = PropertyTestSupport.Replay)]
    public void Read_ForAnyStrictPrefixOfAKey_Throws(int length)
    {
        var prefix = EcPkcs8[..(int)((uint)length % (uint)EcPkcs8.Length)];

        var exception = Assert.Throws<CryptographicException>(() =>
            Pkcs8AlgorithmIdentifier.Read(prefix)
        );

        Assert.Equal("The PKCS#8 private key is not a valid encoding.", exception.Message);
    }

    [Property(Replay = PropertyTestSupport.Replay)]
    public void Read_WhenOneByteOfAKeyIsChanged_ReturnsAnIdentifierOrThrows(
        int position,
        byte change
    )
    {
        var pkcs8 = PropertyTestSupport.ChangeOneByte(EcPkcs8, position, change);

        var exception = Record.Exception(() =>
        {
            var algorithm = Pkcs8AlgorithmIdentifier.Read(pkcs8);
            Assert.Matches(DottedObjectIdentifier(), algorithm);
        });

        Assert.True(exception is null or CryptographicException, exception?.ToString());
    }

    // Random content seldom forms a valid PKCS#8 structure, so this property mostly checks that Read fails only with a
    // CryptographicException; the other properties cover the success path.
    [Property(Replay = PropertyTestSupport.Replay)]
    public void Read_ForAnySequenceContent_ReturnsAnIdentifierOrThrows(byte[] content)
    {
        var body = content.Length > 127 ? content[..127] : content;
        byte[] bytes = [0x30, (byte)body.Length, .. body];

        var exception = Record.Exception(() =>
        {
            var algorithm = Pkcs8AlgorithmIdentifier.Read(bytes);
            Assert.Matches(DottedObjectIdentifier(), algorithm);
        });

        Assert.True(exception is null or CryptographicException, exception?.ToString());
    }

    #endregion
}
