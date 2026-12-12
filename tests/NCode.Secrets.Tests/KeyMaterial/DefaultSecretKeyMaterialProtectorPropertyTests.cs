// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using FsCheck;
using FsCheck.Xunit;
using NCode.Secrets.KeyMaterial;

namespace NCode.Secrets.Tests.KeyMaterial;

// Property tests that fuzz the protected key material the protector reads back; a fixed Replay seed keeps each run
// the same. See ADR-1540.
public class DefaultSecretKeyMaterialProtectorPropertyTests
{
    private static DefaultSecretKeyMaterialProtector CreateProtector() =>
        new(new DefaultRandomNumberGenerator());

    private static byte[] Protect(DefaultSecretKeyMaterialProtector protector, byte[] plaintext)
    {
        var protectedData = new byte[protector.GetProtectedLength(plaintext.Length)];
        protector.Protect(plaintext, protectedData);
        return protectedData;
    }

    private static byte[] Unprotect(
        DefaultSecretKeyMaterialProtector protector,
        byte[] protectedData
    )
    {
        var plaintext = new byte[protectedData.Length];
        var written = protector.Unprotect(protectedData, plaintext);
        return plaintext[..written];
    }

    #region Unprotect Tests

    [Property(Replay = PropertyTestSupport.Replay)]
    public void Unprotect_ForAnyPlaintext_RoundTrips(byte[] plaintext)
    {
        using var protector = CreateProtector();
        var protectedData = Protect(protector, plaintext);

        var roundTripped = Unprotect(protector, protectedData);

        Assert.Equal(plaintext, roundTripped);
    }

    [Property(Replay = PropertyTestSupport.Replay)]
    public void Unprotect_WhenAnyBitIsFlipped_Throws(byte[] plaintext, int position, byte bit)
    {
        using var protector = CreateProtector();
        var protectedData = Protect(protector, plaintext);
        var index = (int)((uint)position % (uint)protectedData.Length);
        protectedData[index] ^= (byte)(1 << (bit % 8));

        Assert.ThrowsAny<CryptographicException>(() => Unprotect(protector, protectedData));
    }

    [Property(Replay = PropertyTestSupport.Replay)]
    public void Unprotect_WhenAnyBytesAreCutFromTheEnd_Throws(byte[] plaintext, int cut)
    {
        using var protector = CreateProtector();
        var protectedData = Protect(protector, plaintext);
        var length = (int)((uint)cut % (uint)protectedData.Length);

        Assert.ThrowsAny<CryptographicException>(() =>
            Unprotect(protector, protectedData[..length])
        );
    }

    [Property(Replay = PropertyTestSupport.Replay)]
    public void Unprotect_WhenAnyBytesFollowTheTag_Throws(
        byte[] plaintext,
        NonEmptyArray<byte> trailing
    )
    {
        using var protector = CreateProtector();
        byte[] protectedData = [.. Protect(protector, plaintext), .. trailing.Get];

        Assert.ThrowsAny<CryptographicException>(() => Unprotect(protector, protectedData));
    }

    #endregion
}
