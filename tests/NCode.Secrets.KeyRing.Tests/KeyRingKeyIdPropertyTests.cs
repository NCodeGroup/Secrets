// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using FsCheck;
using FsCheck.Xunit;
using NCode.Secrets.RemoteKeys;
using Xunit;

namespace NCode.Secrets.KeyRing.Tests;

// Property tests that fuzz the identifier of a key ring key, whose key name becomes a CNG key name or one URI
// component, so no path or control character may reach the key store; a fixed Replay seed keeps each run the same.
// See ADR-1710 decision 3 and ADR-1724 decision 3.
public class KeyRingKeyIdPropertyTests
{
    private const int MaxKeyNameLength = 256;

    private static char[] ForbiddenCharacters { get; } =
    ['/', '\\', '\0', '\n', '\u007f', '\u0085'];

    // A key name the provider accepts: each character it refuses becomes 'k', the name is cut to the longest a key may
    // have, and "." or ".." becomes "k".
    private static string ToValidKeyName(string name)
    {
        var characters = name.Select(x => char.IsControl(x) || x is '/' or '\\' ? 'k' : x)
            .ToArray();
        var keyName = new string(characters[..Math.Min(characters.Length, MaxKeyNameLength)]);
        return keyName is "." or ".." ? "k" : keyName;
    }

    #region TryParse Tests

    [Property(Replay = PropertyTestSupport.Replay)]
    public void TryParse_ForAnyText_AcceptsOnlyAConfiguredStoreAndASafeKeyName(string? keyId)
    {
        var parsed = KeyRingKeyId.TryParse(keyId, out var storeName, out var keyName);

        if (parsed)
        {
            Assert.Equal(keyId, $"{storeName}/{keyName}");
            Assert.True(RemoteKeyReference.IsValidProviderName(storeName));
            Assert.InRange(keyName.Length, 1, MaxKeyNameLength);
            Assert.NotEqual(".", keyName);
            Assert.NotEqual("..", keyName);
            Assert.DoesNotContain(keyName, x => char.IsControl(x) || x is '/' or '\\');
        }
        else
        {
            Assert.Equal(string.Empty, storeName);
            Assert.Equal(string.Empty, keyName);
        }
    }

    [Property(Replay = PropertyTestSupport.Replay)]
    public void TryParse_ForAValidKeyName_SplitsAtTheFirstSeparator(NonEmptyString name)
    {
        var expectedKeyName = ToValidKeyName(name.Get);

        var parsed = KeyRingKeyId.TryParse(
            $"tpm/{expectedKeyName}",
            out var storeName,
            out var keyName
        );

        Assert.True(parsed);
        Assert.Equal("tpm", storeName);
        Assert.Equal(expectedKeyName, keyName);
    }

    [Property(Replay = PropertyTestSupport.Replay)]
    public void TryParse_WhenTheKeyNameHoldsAPathOrControlCharacter_ReturnsFalse(
        NonEmptyString name,
        NonNegativeInt position,
        byte characterChoice
    )
    {
        var validKeyName = ToValidKeyName(name.Get);
        var index = position.Get % (validKeyName.Length + 1);
        var forbidden = ForbiddenCharacters[characterChoice % ForbiddenCharacters.Length];
        var keyName = $"{validKeyName[..index]}{forbidden}{validKeyName[index..]}";

        var parsed = KeyRingKeyId.TryParse(
            $"tpm/{keyName}",
            out var storeName,
            out var parsedKeyName
        );

        Assert.False(parsed);
        Assert.Equal(string.Empty, storeName);
        Assert.Equal(string.Empty, parsedKeyName);
    }

    #endregion
}
