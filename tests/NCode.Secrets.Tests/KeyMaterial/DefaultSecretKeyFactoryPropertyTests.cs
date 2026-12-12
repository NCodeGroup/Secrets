// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using FsCheck;
using FsCheck.Xunit;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Tests.KeyMaterial;

// Property tests that fuzz the key material the factory imports: each import returns a key or throws only the
// exceptions ISecretKeyFactory documents. A fixed Replay seed keeps each run the same. See ADR-1596.
public class DefaultSecretKeyFactoryPropertyTests : BaseTests
{
    // The encodings of one P-256 key and one RSA key, made once for every property.
    private static byte[] EcPkcs8 { get; } = ExportEc(ecdsa => ecdsa.ExportPkcs8PrivateKey());

    private static byte[] RsaPkcs8 { get; } = ExportRsa(rsa => rsa.ExportPkcs8PrivateKey());

    private static byte[] EcSpki { get; } = ExportEc(ecdsa => ecdsa.ExportSubjectPublicKeyInfo());

    private static byte[] RsaSpki { get; } = ExportRsa(rsa => rsa.ExportSubjectPublicKeyInfo());

    // Where the public key's BIT STRING starts in EcSpki: after the outer SEQUENCE's 2-byte header and the algorithm
    // identifier, whose content length is EcSpki[3]. A change before it can name a curve the platform lacks, which
    // CreateEccSpki refuses with a PlatformNotSupportedException its documentation does not list.
    // A changed public key can also lie off the curve, which Windows refuses with the same exception.
    private static int EcPublicKeyOffset { get; } = 4 + EcSpki[3];

    private DefaultSecretKeyFactory CreateSecretKeyFactory() =>
        new(SecretKeyMaterialProtector, new DefaultEccCurveCatalog([]));

    private static byte[] ExportEc(Func<ECDsa, byte[]> export)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return export(ecdsa);
    }

    private static byte[] ExportRsa(Func<RSA, byte[]> export)
    {
        using var rsa = RSA.Create(2048);
        return export(rsa);
    }

    #region CreatePkcs8 Tests

    [Property(Replay = PropertyTestSupport.Replay)]
    public void CreatePkcs8_WhenOneByteOfAnEcOrRsaKeyIsChanged_ReturnsAKeyOrThrowsADocumentedException(
        bool isRsa,
        int position,
        byte change
    )
    {
        var factory = CreateSecretKeyFactory();
        var pkcs8 = PropertyTestSupport.ChangeOneByte(isRsa ? RsaPkcs8 : EcPkcs8, position, change);

        var exception = Record.Exception(() => factory.CreatePkcs8(new KeyMetadata(), pkcs8));

        Assert.True(
            exception is null or CryptographicException or NotSupportedException,
            exception?.ToString()
        );
    }

    [Property(Replay = PropertyTestSupport.Replay)]
    public void CreatePkcs8_WhenAnyBytesFollowAnEcOrRsaKey_Throws(
        bool isRsa,
        NonEmptyArray<byte> trailing
    )
    {
        var factory = CreateSecretKeyFactory();
        byte[] pkcs8 = [.. isRsa ? RsaPkcs8 : EcPkcs8, .. trailing.Get];

        Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreatePkcs8(new KeyMetadata(), pkcs8)
        );
    }

    [Property(Replay = PropertyTestSupport.Replay)]
    public void CreatePkcs8_ForAnyStrictPrefixOfAnEcOrRsaKey_Throws(bool isRsa, int length)
    {
        var factory = CreateSecretKeyFactory();
        var pkcs8 = isRsa ? RsaPkcs8 : EcPkcs8;
        var prefix = pkcs8[..(int)((uint)length % (uint)pkcs8.Length)];

        Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreatePkcs8(new KeyMetadata(), prefix)
        );
    }

    #endregion

    #region CreatePem Tests

    [Property(Replay = PropertyTestSupport.Replay)]
    public void CreatePem_WhenOneByteOfAnEcOrRsaKeyIsChanged_ReturnsAKeyOrThrowsADocumentedException(
        bool isRsa,
        int position,
        byte change
    )
    {
        var factory = CreateSecretKeyFactory();
        var pkcs8 = PropertyTestSupport.ChangeOneByte(isRsa ? RsaPkcs8 : EcPkcs8, position, change);
        var pem = PemEncoding.WriteString("PRIVATE KEY", pkcs8);

        var exception = Record.Exception(() => factory.CreatePem(new KeyMetadata(), pem));

        Assert.True(
            exception is null or CryptographicException or NotSupportedException,
            exception?.ToString()
        );
    }

    // Random text is seldom a PEM that holds a key, so this property mostly checks that CreatePem fails only with a
    // documented exception; the other properties cover the success path.
    [Property(Replay = PropertyTestSupport.Replay)]
    public void CreatePem_ForAnyText_ReturnsAKeyOrThrowsADocumentedException(string? text)
    {
        var factory = CreateSecretKeyFactory();

        var exception = Record.Exception(() => factory.CreatePem(new KeyMetadata(), text ?? ""));

        Assert.True(
            exception
                is null
                    or ArgumentException
                    or CryptographicException
                    or NotSupportedException,
            exception?.ToString()
        );
    }

    #endregion

    #region CreateEccSpki Tests

    [Property(Replay = PropertyTestSupport.Replay)]
    public void CreateEccSpki_WhenOneByteOfThePublicKeyIsChanged_ReturnsAKeyOrThrowsCryptographicOrPlatformNotSupportedException(
        int position,
        byte change
    )
    {
        var factory = CreateSecretKeyFactory();
        var span = EcSpki.Length - EcPublicKeyOffset;
        var index = EcPublicKeyOffset + (int)((uint)position % (uint)span);
        var spki = PropertyTestSupport.ChangeOneByte(EcSpki, index, change);

        var exception = Record.Exception(() => factory.CreateEccSpki(new KeyMetadata(), spki));

        // PlatformNotSupportedException is the undocumented outcome of the follow-up that documents or translates it.
        Assert.True(
            exception is null or CryptographicException or PlatformNotSupportedException,
            exception?.ToString()
        );
    }

    [Property(Replay = PropertyTestSupport.Replay)]
    public void CreateEccSpki_WhenAnyBytesFollowTheKey_Throws(NonEmptyArray<byte> trailing)
    {
        var factory = CreateSecretKeyFactory();
        byte[] spki = [.. EcSpki, .. trailing.Get];

        Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreateEccSpki(new KeyMetadata(), spki)
        );
    }

    #endregion

    #region CreateRsaSpki Tests

    [Property(Replay = PropertyTestSupport.Replay)]
    public void CreateRsaSpki_WhenOneByteIsChanged_ReturnsAKeyOrThrowsCryptographicException(
        int position,
        byte change
    )
    {
        var factory = CreateSecretKeyFactory();
        var spki = PropertyTestSupport.ChangeOneByte(RsaSpki, position, change);

        var exception = Record.Exception(() => factory.CreateRsaSpki(new KeyMetadata(), spki));

        Assert.True(exception is null or CryptographicException, exception?.ToString());
    }

    [Property(Replay = PropertyTestSupport.Replay)]
    public void CreateRsaSpki_WhenAnyBytesFollowTheKey_Throws(NonEmptyArray<byte> trailing)
    {
        var factory = CreateSecretKeyFactory();
        byte[] spki = [.. RsaSpki, .. trailing.Get];

        Assert.ThrowsAny<CryptographicException>(() =>
            factory.CreateRsaSpki(new KeyMetadata(), spki)
        );
    }

    #endregion
}
