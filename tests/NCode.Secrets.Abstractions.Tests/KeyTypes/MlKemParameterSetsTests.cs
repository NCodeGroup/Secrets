// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Tests.KeyTypes;

public sealed class MlKemParameterSetsTests
{
    #region All Tests

    [Fact]
    public void All_Always_ListsTheThreeParameterSetsInOrder()
    {
        var names = MlKemParameterSets.All.Select(algorithm => algorithm.Name).ToArray();

        Assert.Equal(["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"], names);
    }

    #endregion

    #region TryGetByName Tests

    [Theory]
    [InlineData("ML-KEM-512")]
    [InlineData("ML-KEM-768")]
    [InlineData("ML-KEM-1024")]
    public void TryGetByName_WhenTheNameIsKnown_ReturnsTheParameterSet(string name)
    {
        var found = MlKemParameterSets.TryGetByName(name, out var algorithm);

        Assert.True(found);
        Assert.Equal(name, algorithm?.Name);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("ml-kem-768")]
    [InlineData("ML-KEM-99")]
    public void TryGetByName_WhenTheNameIsUnknown_ReturnsFalse(string? name)
    {
        var found = MlKemParameterSets.TryGetByName(name, out var algorithm);

        Assert.False(found);
        Assert.Null(algorithm);
    }

    #endregion

    #region TryGetByKeySizeBits Tests

    [Fact]
    public void TryGetByKeySizeBits_WhenTheSizeIsKnown_ReturnsTheParameterSet()
    {
        var keySizeBits = MLKemAlgorithm.MLKem768.EncapsulationKeySizeInBytes * 8;

        var found = MlKemParameterSets.TryGetByKeySizeBits(keySizeBits, out var algorithm);

        Assert.True(found);
        Assert.Equal(MLKemAlgorithm.MLKem768, algorithm);
    }

    [Fact]
    public void TryGetByKeySizeBits_WhenTheSizeIsUnknown_ReturnsFalse()
    {
        var found = MlKemParameterSets.TryGetByKeySizeBits(2048, out var algorithm);

        Assert.False(found);
        Assert.Null(algorithm);
    }

    #endregion
}
