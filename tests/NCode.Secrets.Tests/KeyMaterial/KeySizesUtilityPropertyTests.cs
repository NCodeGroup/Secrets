// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using FsCheck;
using FsCheck.Xunit;
using NCode.Secrets.KeyMaterial;

namespace NCode.Secrets.Tests.KeyMaterial;

// Property tests that compare the key size check with a model that lists every legal size; a fixed Replay seed keeps
// each run the same. See ADR-1603 decision 2.
public class KeySizesUtilityPropertyTests
{
    // The model: every size from MinSize up to MaxSize in steps of SkipSize, or MinSize alone when SkipSize is 0.
    private static bool IsListed(KeySizes legalSize, int size)
    {
        if (legalSize.SkipSize == 0)
            return size == legalSize.MinSize;

        for (var legal = legalSize.MinSize; legal <= legalSize.MaxSize; legal += legalSize.SkipSize)
        {
            if (legal == size)
                return true;
        }
        return false;
    }

    #region IsLegalSize Tests

    [Property(Replay = PropertyTestSupport.Replay)]
    public void IsLegalSize_ForAnyRangeAndSize_AgreesWithTheListedSizes(
        ushort minSize,
        ushort span,
        byte skipSize,
        short size
    )
    {
        var legalSize = new KeySizes(minSize, minSize + span, skipSize);

        var isLegal = KeySizesUtility.IsLegalSize(legalSize, size);

        Assert.Equal(IsListed(legalSize, size), isLegal);
    }

    [Property(Replay = PropertyTestSupport.Replay)]
    public void IsLegalSize_ForAnyRanges_IsLegalWhenAnyRangeListsTheSize(
        NonEmptyArray<byte> skipSizes,
        short size
    )
    {
        KeySizes[] legalSizes =
        [
            .. skipSizes.Get.Select((skipSize, index) => new KeySizes(index * 64, 4096, skipSize)),
        ];

        var isLegal = KeySizesUtility.IsLegalSize(legalSizes, size);

        Assert.Equal(legalSizes.Any(legalSize => IsListed(legalSize, size)), isLegal);
    }

    #endregion
}
