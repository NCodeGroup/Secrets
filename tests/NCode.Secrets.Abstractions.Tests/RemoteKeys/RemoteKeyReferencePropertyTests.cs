// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using FsCheck;
using FsCheck.Xunit;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.RemoteKeys;

// Property tests that fuzz the text form of a remote key reference, which configuration and stored keys carry and
// whose provider name picks the provider that receives the key's identifier; a fixed Replay seed keeps each run the
// same. See ADR-1575 and ADR-1724 decision 3.
public class RemoteKeyReferencePropertyTests
{
    private static string[] ProviderNames { get; } =
    ["aws-kms", "azure-key-vault", "google-cloud-kms", "key-ring", "a", "a1-b2-c3"];

    private static string ToProviderName(byte choice) =>
        ProviderNames[choice % ProviderNames.Length];

    // A character a provider name can't hold: anything but a lowercase ASCII letter, a digit, a hyphen or the ':' that
    // ends the provider name; a character the rule allows becomes 'A', which it doesn't.
    private static char ToInvalidCharacter(char character) =>
        character is (>= 'a' and <= 'z') or (>= '0' and <= '9') or '-' or ':' ? 'A' : character;

    #region TryParse Tests

    [Property(Replay = PropertyTestSupport.Replay)]
    public void TryParse_ForAnyText_AcceptsOnlyAReferenceThatWritesTheTextBack(string? value)
    {
        var parsed = RemoteKeyReference.TryParse(value, out var reference);

        if (parsed)
        {
            Assert.Equal(value, reference.ToString());
            Assert.True(RemoteKeyReference.IsValidProviderName(reference.Provider));
            Assert.NotEmpty(reference.KeyId);
        }
        else
        {
            Assert.Equal(default, reference);
        }
    }

    [Property(Replay = PropertyTestSupport.Replay)]
    public void TryParse_ForAValidProviderAndAnyKeyId_SplitsAtTheFirstColon(
        byte providerChoice,
        NonEmptyString keyId
    )
    {
        var provider = ToProviderName(providerChoice);
        var value = $"{provider}:{keyId.Get}";

        var parsed = RemoteKeyReference.TryParse(value, out var reference);

        Assert.True(parsed);
        Assert.Equal(provider, reference.Provider);
        Assert.Equal(keyId.Get, reference.KeyId);
        Assert.Equal(value, reference.ToString());
    }

    [Property(Replay = PropertyTestSupport.Replay)]
    public void TryParse_WhenTheProviderHoldsACharacterOutsideTheRule_ReturnsFalse(
        byte providerChoice,
        char character,
        NonNegativeInt position
    )
    {
        var provider = ToProviderName(providerChoice);
        var index = position.Get % (provider.Length + 1);
        var invalidProvider =
            $"{provider[..index]}{ToInvalidCharacter(character)}{provider[index..]}";

        var parsed = RemoteKeyReference.TryParse($"{invalidProvider}:key", out var reference);

        Assert.False(parsed);
        Assert.Equal(default, reference);
    }

    #endregion
}
