// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Secrets.Collections;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Tests.Collections;

// See ADR-1595 decisions 2 and 3.
public class SecretKeyCollectionExtensionsTests : BaseTests
{
    private static DateTimeOffset Now { get; } = new(2027, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static DateTimeOffset Tomorrow { get; } = Now.AddDays(1);

    private static DateTimeOffset Yesterday { get; } = Now.AddDays(-1);

    private static DateTimeOffset LastMonth { get; } = Now.AddDays(-30);

    private static byte[] KeyBytes { get; } =
    [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

    #region Match Tests

    [Fact]
    public void Match_WhenSomeKeysMatch_KeepsThemInOrder()
    {
        var first = CreateKey(new KeyMetadata { KeyId = "a", Use = SecretKeyUses.Signature });
        var other = CreateKey(new KeyMetadata { KeyId = "b", Use = SecretKeyUses.Encryption });
        var second = CreateKey(new KeyMetadata { KeyId = "c" });
        SecretKey[] keys = [first, other, second];

        var matches = keys.Match(new SecretKeyCriteria { Use = SecretKeyUses.Signature });

        Assert.Equal([first, second], matches);
    }

    [Fact]
    public void Match_WhenNoKeyMatches_ReturnsAnEmptyList()
    {
        var key = CreateKey(new KeyMetadata { KeyId = "a" });
        SecretKey[] keys = [key];

        var matches = keys.Match(new SecretKeyCriteria { KeyId = "b" });

        Assert.Empty(matches);
    }

    [Fact]
    public void Match_WhenSequenceIsNull_Throws()
    {
        IEnumerable<SecretKey> keys = null!;

        var exception = Assert.Throws<ArgumentNullException>(() => keys.Match(default));

        Assert.Equal("secretKeys", exception.ParamName);
    }

    #endregion

    #region GetActive Tests

    [Fact]
    public void GetActive_WhenKeysAreOutsideTheirActiveWindow_LeavesThemOut()
    {
        var active = CreateKey(new KeyMetadata { KeyId = "active" });
        var pending = CreateKey(new KeyMetadata { ActivatesWhen = Tomorrow });
        var retired = CreateKey(new KeyMetadata { RetiresWhen = Now });
        var expired = CreateKey(new KeyMetadata { ExpiresWhen = Yesterday });
        SecretKey[] keys = [active, pending, retired, expired];

        var matches = keys.GetActive(default, Now);

        Assert.Equal([active], matches);
    }

    [Fact]
    public void GetActive_WhenSequenceIsNull_Throws()
    {
        IEnumerable<SecretKey> keys = null!;

        var exception = Assert.Throws<ArgumentNullException>(() => keys.GetActive(default, Now));

        Assert.Equal("secretKeys", exception.ParamName);
    }

    #endregion

    #region GetValid Tests

    [Fact]
    public void GetValid_WhenKeysAreRetiredOrExpired_KeepsRetiredAndLeavesOutExpired()
    {
        var pending = CreateKey(new KeyMetadata { ActivatesWhen = Tomorrow });
        var retired = CreateKey(new KeyMetadata { RetiresWhen = Now });
        var expired = CreateKey(new KeyMetadata { ExpiresWhen = Now });
        SecretKey[] keys = [pending, retired, expired];

        var matches = keys.GetValid(default, Now);

        Assert.Equal([pending, retired], matches);
    }

    [Fact]
    public void GetValid_WhenSequenceIsNull_Throws()
    {
        IEnumerable<SecretKey> keys = null!;

        var exception = Assert.Throws<ArgumentNullException>(() => keys.GetValid(default, Now));

        Assert.Equal("secretKeys", exception.ParamName);
    }

    #endregion

    #region TryGetCurrent Tests

    [Fact]
    public void TryGetCurrent_WhenSeveralKeysAreActive_ChoosesTheOneThatActivatedLast()
    {
        var older = CreateKey(new KeyMetadata { ActivatesWhen = LastMonth });
        var newer = CreateKey(new KeyMetadata { ActivatesWhen = Yesterday });
        var pending = CreateKey(new KeyMetadata { ActivatesWhen = Tomorrow });
        SecretKey[] keys = [older, newer, pending];

        var found = keys.TryGetCurrent(default, Now, out var current);

        Assert.True(found);
        Assert.Same(newer, current);
    }

    [Fact]
    public void TryGetCurrent_WhenAKeyHasNoActivation_CountsItAsActivatedFirst()
    {
        var always = CreateKey(new KeyMetadata());
        var activated = CreateKey(new KeyMetadata { ActivatesWhen = Yesterday });
        SecretKey[] keys = [always, activated];

        var found = keys.TryGetCurrent(default, Now, out var current);

        Assert.True(found);
        Assert.Same(activated, current);
    }

    [Fact]
    public void TryGetCurrent_WhenKeysActivatedAtTheSameInstant_ChoosesTheFirstInOrder()
    {
        var first = CreateKey(new KeyMetadata { KeyId = "first" });
        var second = CreateKey(new KeyMetadata { KeyId = "second" });
        SecretKey[] keys = [first, second];

        var found = keys.TryGetCurrent(default, Now, out var current);

        Assert.True(found);
        Assert.Same(first, current);
    }

    [Fact]
    public void TryGetCurrent_WhenTheLatestKeyDoesNotMatch_ChoosesTheLatestMatch()
    {
        var matching = CreateKey(new KeyMetadata { KeyId = "a", ActivatesWhen = LastMonth });
        var other = CreateKey(new KeyMetadata { KeyId = "b", ActivatesWhen = Yesterday });
        SecretKey[] keys = [matching, other];

        var found = keys.TryGetCurrent(new SecretKeyCriteria { KeyId = "a" }, Now, out var current);

        Assert.True(found);
        Assert.Same(matching, current);
    }

    [Fact]
    public void TryGetCurrent_WhenNoKeyIsActive_ReturnsFalse()
    {
        var retired = CreateKey(new KeyMetadata { RetiresWhen = Now });
        SecretKey[] keys = [retired];

        var found = keys.TryGetCurrent(default, Now, out var current);

        Assert.False(found);
        Assert.Null(current);
    }

    [Fact]
    public void TryGetCurrent_WhenSequenceIsNull_Throws()
    {
        IEnumerable<SecretKey> keys = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            keys.TryGetCurrent(default, Now, out _)
        );

        Assert.Equal("secretKeys", exception.ParamName);
    }

    #endregion

    #region Scaffolding

    private SymmetricSecretKey CreateKey(KeyMetadata metadata)
    {
        var factory = new DefaultSecretKeyFactory(
            SecretKeyMaterialProtector,
            new DefaultEccCurveCatalog([])
        );
        return factory.CreateSymmetric(metadata, KeyBytes);
    }

    #endregion
}
