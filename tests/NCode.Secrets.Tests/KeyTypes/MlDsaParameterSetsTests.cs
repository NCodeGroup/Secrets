// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Tests.KeyTypes;

public sealed class MlDsaParameterSetsTests
{
    #region All Tests

    [Fact]
    public void All_Always_ListsTheThreeParameterSetsInOrder()
    {
        var names = MlDsaParameterSets.All.Select(algorithm => algorithm.Name).ToArray();

        Assert.Equal(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"], names);
    }

    #endregion

    #region TryGetByName Tests

    [Theory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-DSA-87")]
    public void TryGetByName_WhenTheNameIsKnown_ReturnsTheParameterSet(string name)
    {
        var found = MlDsaParameterSets.TryGetByName(name, out var algorithm);

        Assert.True(found);
        Assert.Equal(name, algorithm?.Name);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("ml-dsa-65")]
    [InlineData("ML-DSA-99")]
    public void TryGetByName_WhenTheNameIsUnknown_ReturnsFalse(string? name)
    {
        var found = MlDsaParameterSets.TryGetByName(name, out var algorithm);

        Assert.False(found);
        Assert.Null(algorithm);
    }

    #endregion

    #region TryGetByKeySizeBits Tests

    [Fact]
    public void TryGetByKeySizeBits_WhenTheSizeIsKnown_ReturnsTheParameterSet()
    {
        var keySizeBits = MLDsaAlgorithm.MLDsa65.PublicKeySizeInBytes * 8;

        var found = MlDsaParameterSets.TryGetByKeySizeBits(keySizeBits, out var algorithm);

        Assert.True(found);
        Assert.Equal(MLDsaAlgorithm.MLDsa65, algorithm);
    }

    [Fact]
    public void TryGetByKeySizeBits_WhenTheSizeIsUnknown_ReturnsFalse()
    {
        var found = MlDsaParameterSets.TryGetByKeySizeBits(2048, out var algorithm);

        Assert.False(found);
        Assert.Null(algorithm);
    }

    #endregion
}
