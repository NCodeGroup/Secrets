// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Collections;

// See ADR-1595 decisions 2 and 3.
public class SecretKeyCollectionExtensionsTests : BaseTests
{
    private static DateTimeOffset Now { get; } = new(2027, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static byte[] KeyBytes { get; } =
    [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

    private SymmetricSecretKey CreateKey(KeyMetadata metadata) =>
        new DefaultSecretKeyFactory(
            SecretKeyMaterialProtector,
            new DefaultEccCurveCatalog([])
        ).CreateSymmetric(metadata, KeyBytes);

    [Fact]
    public void Match_KeepsTheMatchingKeysInOrder()
    {
        var first = CreateKey(new KeyMetadata { KeyId = "a", Use = SecretKeyUses.Signature });
        var other = CreateKey(new KeyMetadata { KeyId = "b", Use = SecretKeyUses.Encryption });
        var second = CreateKey(new KeyMetadata { KeyId = "c" });

        var matches = new[] { first, other, second }.Match(
            new SecretKeyCriteria { Use = SecretKeyUses.Signature }
        );

        Assert.Equal([first, second], matches);
    }

    [Fact]
    public void GetActive_LeavesOutKeysOutsideTheirActiveWindow()
    {
        var active = CreateKey(new KeyMetadata { KeyId = "active" });
        var pending = CreateKey(new KeyMetadata { ActivatesWhen = Now.AddDays(1) });
        var retired = CreateKey(new KeyMetadata { RetiresWhen = Now });
        var expired = CreateKey(new KeyMetadata { ExpiresWhen = Now.AddDays(-1) });

        var matches = new[] { active, pending, retired, expired }.GetActive(default, Now);

        Assert.Equal([active], matches);
    }

    [Fact]
    public void GetValid_KeepsRetiredKeysAndLeavesOutExpiredKeys()
    {
        var pending = CreateKey(new KeyMetadata { ActivatesWhen = Now.AddDays(1) });
        var retired = CreateKey(new KeyMetadata { RetiresWhen = Now });
        var expired = CreateKey(new KeyMetadata { ExpiresWhen = Now });

        var matches = new[] { pending, retired, expired }.GetValid(default, Now);

        Assert.Equal([pending, retired], matches);
    }

    [Fact]
    public void TryGetCurrent_ChoosesTheActiveKeyThatActivatedLast()
    {
        var older = CreateKey(new KeyMetadata { ActivatesWhen = Now.AddDays(-30) });
        var newer = CreateKey(new KeyMetadata { ActivatesWhen = Now.AddDays(-1) });
        var pending = CreateKey(new KeyMetadata { ActivatesWhen = Now.AddDays(1) });

        var found = new[] { older, newer, pending }.TryGetCurrent(default, Now, out var current);

        Assert.True(found);
        Assert.Same(newer, current);
    }

    [Fact]
    public void TryGetCurrent_KeyWithoutActivation_ActivatedFirst()
    {
        var always = CreateKey(new KeyMetadata());
        var activated = CreateKey(new KeyMetadata { ActivatesWhen = Now.AddDays(-1) });

        var found = new[] { always, activated }.TryGetCurrent(default, Now, out var current);

        Assert.True(found);
        Assert.Same(activated, current);
    }

    [Fact]
    public void TryGetCurrent_SameActivation_ChoosesTheFirstInOrder()
    {
        var first = CreateKey(new KeyMetadata { KeyId = "first" });
        var second = CreateKey(new KeyMetadata { KeyId = "second" });

        var found = new[] { first, second }.TryGetCurrent(default, Now, out var current);

        Assert.True(found);
        Assert.Same(first, current);
    }

    [Fact]
    public void TryGetCurrent_NoActiveMatch_ReturnsFalse()
    {
        var retired = CreateKey(new KeyMetadata { RetiresWhen = Now });

        var found = new[] { retired }.TryGetCurrent(default, Now, out var current);

        Assert.False(found);
        Assert.Null(current);
    }

    [Fact]
    public void Match_NullSequence_Throws()
    {
        IEnumerable<SecretKey> keys = null!;

        Assert.Throws<ArgumentNullException>(() => keys.Match(default));
    }
}
