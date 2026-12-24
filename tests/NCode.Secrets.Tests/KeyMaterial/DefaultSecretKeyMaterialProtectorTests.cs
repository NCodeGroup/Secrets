// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography;
using NCode.Buffers;
using NCode.Secrets.KeyMaterial;

namespace NCode.Secrets.Tests.KeyMaterial;

// See ADR-1540.
public class DefaultSecretKeyMaterialProtectorTests
{
    private const int PlaintextLength = 48;
    private const int OverheadBytes = 28;

    private static byte[] CreatePlaintext() => RandomNumberGenerator.GetBytes(PlaintextLength);

    private static DefaultSecretKeyMaterialProtector CreateProtector() =>
        new(new DefaultRandomNumberGenerator());

    private static byte[] Protect(DefaultSecretKeyMaterialProtector protector, byte[] plaintext)
    {
        var protectedData = new byte[protector.GetProtectedLength(plaintext.Length)];
        var bytesWritten = protector.Protect(plaintext, protectedData);
        Assert.Equal(protectedData.Length, bytesWritten);
        return protectedData;
    }

    private static byte[] Unprotect(
        DefaultSecretKeyMaterialProtector protector,
        byte[] protectedData
    )
    {
        var plaintext = new byte[protector.GetPlaintextLength(protectedData.Length)];
        var bytesWritten = protector.Unprotect(protectedData, plaintext);
        Assert.Equal(plaintext.Length, bytesWritten);
        return plaintext;
    }

    #region Constructor Tests

    [Fact]
    public void Constructor_Always_TakesTheKeyFromTheRandomNumberGenerator()
    {
        using var protector = new DefaultSecretKeyMaterialProtector(
            new FixedRandomNumberGenerator()
        );

        var key = protector.Key.Reveal().ToArray();

        Assert.Equal(32, key.Length);
        Assert.All(key, value => Assert.Equal(FixedRandomNumberGenerator.Value, value));
    }

    [Fact]
    public void Constructor_WhenTheRandomNumberGeneratorThrows_Throws()
    {
        var generator = new ThrowingRandomNumberGenerator();

        var exception = Assert.Throws<CryptographicException>(() =>
            new DefaultSecretKeyMaterialProtector(generator)
        );

        Assert.Equal(ThrowingRandomNumberGenerator.Message, exception.Message);
    }

    #endregion

    #region Protect Tests

    [Fact]
    public void Protect_Always_TakesTheNonceFromTheRandomNumberGenerator()
    {
        using var protector = new DefaultSecretKeyMaterialProtector(
            new FixedRandomNumberGenerator()
        );
        var plaintext = CreatePlaintext();

        var protectedData = Protect(protector, plaintext);
        var nonce = protectedData[..12];

        Assert.All(nonce, value => Assert.Equal(FixedRandomNumberGenerator.Value, value));
    }

    [Fact]
    public void Protect_Always_IsTheNonceTheCiphertextAndTheTag()
    {
        using var protector = CreateProtector();
        var plaintext = CreatePlaintext();

        var protectedData = Protect(protector, plaintext);
        var plaintextIndex = protectedData.AsSpan().IndexOf(plaintext);

        Assert.Equal(plaintext.Length + OverheadBytes, protectedData.Length);
        Assert.Equal(-1, plaintextIndex);
    }

    [Fact]
    public void Protect_WhenCalledTwice_DrawsAFreshNonce()
    {
        using var protector = CreateProtector();
        var plaintext = CreatePlaintext();

        var first = Protect(protector, plaintext);
        var second = Protect(protector, plaintext);
        var firstNonce = first.AsSpan(0, 12).ToArray();
        var secondNonce = second.AsSpan(0, 12).ToArray();

        Assert.NotEqual(firstNonce, secondNonce);
        Assert.NotEqual(first, second);
    }

    [Fact]
    public void Protect_WhenTheDestinationIsShort_Throws()
    {
        using var protector = CreateProtector();
        var plaintext = CreatePlaintext();
        var destination = new byte[plaintext.Length + OverheadBytes - 1];

        var exception = Assert.Throws<ArgumentException>(() =>
            protector.Protect(plaintext, destination)
        );

        Assert.Equal("destination", exception.ParamName);
    }

    [Fact]
    public void Protect_WhenDisposed_Throws()
    {
        var protector = CreateProtector();
        var plaintext = CreatePlaintext();
        var destination = new byte[plaintext.Length + OverheadBytes];
        protector.Dispose();

        Assert.Throws<ObjectDisposedException>(() => protector.Protect(plaintext, destination));
    }

    [Fact]
    public void Protect_WhenThePlaintextIsEmpty_RoundTrips()
    {
        using var protector = CreateProtector();
        byte[] plaintext = [];

        var protectedData = Protect(protector, plaintext);
        var actual = Unprotect(protector, protectedData);

        Assert.Equal(OverheadBytes, protectedData.Length);
        Assert.Empty(actual);
    }

    #endregion

    #region GetProtectedLength Tests

    [Fact]
    public void GetProtectedLength_WhenNegative_Throws()
    {
        using var protector = CreateProtector();

        var exception = Assert.Throws<ArgumentOutOfRangeException>(() =>
            protector.GetProtectedLength(-1)
        );

        Assert.Equal("plaintextLength", exception.ParamName);
    }

    #endregion

    #region GetPlaintextLength Tests

    [Fact]
    public void GetPlaintextLength_WhenShorterThanTheNonceAndTag_ThrowsCryptographicException()
    {
        using var protector = CreateProtector();

        Assert.Throws<CryptographicException>(() =>
            protector.GetPlaintextLength(OverheadBytes - 1)
        );
    }

    [Fact]
    public void GetPlaintextLength_WhenNegative_Throws()
    {
        using var protector = CreateProtector();

        var exception = Assert.Throws<ArgumentOutOfRangeException>(() =>
            protector.GetPlaintextLength(-1)
        );

        Assert.Equal("protectedLength", exception.ParamName);
    }

    #endregion

    #region Unprotect Tests

    [Fact]
    public void Unprotect_WhenProtectedByTheSameInstance_RoundTrips()
    {
        using var protector = CreateProtector();
        var plaintext = CreatePlaintext();
        var protectedData = Protect(protector, plaintext);

        var actual = Unprotect(protector, protectedData);

        Assert.Equal(plaintext, actual);
    }

    [Fact]
    public void Unprotect_WhenProtectedByAnotherInstance_Throws()
    {
        using var protector = CreateProtector();
        using var other = CreateProtector();
        var plaintext = CreatePlaintext();
        var protectedData = Protect(other, plaintext);
        var destination = new byte[plaintext.Length];

        Assert.ThrowsAny<CryptographicException>(() =>
            protector.Unprotect(protectedData, destination)
        );
    }

    [Fact]
    public void Unprotect_WhenTheProtectedDataIsTampered_Throws()
    {
        using var protector = CreateProtector();
        var plaintext = CreatePlaintext();
        var protectedData = Protect(protector, plaintext);
        protectedData[20] ^= 0x01;
        var destination = new byte[plaintext.Length];

        Assert.ThrowsAny<CryptographicException>(() =>
            protector.Unprotect(protectedData, destination)
        );
    }

    [Fact]
    public void Unprotect_WhenTheProtectedDataIsShorterThanTheNonceAndTag_Throws()
    {
        using var protector = CreateProtector();
        var protectedData = new byte[OverheadBytes - 1];
        var destination = new byte[PlaintextLength];

        Assert.ThrowsAny<CryptographicException>(() =>
            protector.Unprotect(protectedData, destination)
        );
    }

    [Fact]
    public void Unprotect_WhenDisposed_Throws()
    {
        var protector = CreateProtector();
        var plaintext = CreatePlaintext();
        var protectedData = Protect(protector, plaintext);
        var destination = new byte[plaintext.Length];
        protector.Dispose();

        Assert.Throws<ObjectDisposedException>(() =>
            protector.Unprotect(protectedData, destination)
        );
    }

    #endregion

    #region Key Property Tests

    [Fact]
    public void Key_Always_IsHeldInASecretTheDebuggerShowsRedacted()
    {
        using var protector = CreateProtector();

        var key = protector.Key;
        var text = key.ToString();
        var display = typeof(Secret<byte>).GetCustomAttribute<DebuggerDisplayAttribute>();

        Assert.Equal("[REDACTED]", text);
        Assert.Equal("[REDACTED]", display?.Value);
    }

    #endregion

    #region ToString Tests

    [Fact]
    public void ToString_Always_PrintsOnlyTheTypeName()
    {
        using var protector = CreateProtector();

        var text = protector.ToString();

        Assert.Equal(typeof(DefaultSecretKeyMaterialProtector).ToString(), text);
    }

    #endregion

    #region Scaffolding

    // Throws from every fill, so a test can show the constructor lets the failure through.
    private sealed class ThrowingRandomNumberGenerator : IRandomNumberGenerator
    {
        public const string Message = "The random number generator failed.";

        public void Fill(Span<byte> data) => throw new CryptographicException(Message);
    }

    #endregion
}
