// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Tests.KeyTypes;

// .NET 10's SlhDsaAlgorithm type is [Experimental] (SYSLIB5006).
// See ADR-1605 decision 8: the suppression spans the test class, which names [Experimental] members, and ends after it.
#pragma warning disable SYSLIB5006

public sealed class SlhDsaParameterSetsTests
{
    #region All Tests

    [Fact]
    public void All_Always_ListsTheTwelveParameterSetsInOrder()
    {
        var names = SlhDsaParameterSets.All.Select(algorithm => algorithm.Name).ToArray();

        Assert.Equal(
            [
                "SLH-DSA-SHA2-128s",
                "SLH-DSA-SHAKE-128s",
                "SLH-DSA-SHA2-128f",
                "SLH-DSA-SHAKE-128f",
                "SLH-DSA-SHA2-192s",
                "SLH-DSA-SHAKE-192s",
                "SLH-DSA-SHA2-192f",
                "SLH-DSA-SHAKE-192f",
                "SLH-DSA-SHA2-256s",
                "SLH-DSA-SHAKE-256s",
                "SLH-DSA-SHA2-256f",
                "SLH-DSA-SHAKE-256f",
            ],
            names
        );
    }

    #endregion

    #region TryGetByName Tests

    [Theory]
    [InlineData("SLH-DSA-SHA2-128s")]
    [InlineData("SLH-DSA-SHAKE-256f")]
    public void TryGetByName_WhenTheNameIsKnown_ReturnsTheParameterSet(string name)
    {
        var found = SlhDsaParameterSets.TryGetByName(name, out var algorithm);

        Assert.True(found);
        Assert.Equal(name, algorithm?.Name);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("slh-dsa-sha2-128s")]
    [InlineData("SLH-DSA-SHA2-512s")]
    public void TryGetByName_WhenTheNameIsUnknown_ReturnsFalse(string? name)
    {
        var found = SlhDsaParameterSets.TryGetByName(name, out var algorithm);

        Assert.False(found);
        Assert.Null(algorithm);
    }

    #endregion
}

#pragma warning restore SYSLIB5006
