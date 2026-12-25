// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Secrets.Collections;

namespace NCode.Secrets.Tests.Collections;

// See ADR-1721 decision 2.
public class KeySelectionTypeForwardTests
{
    [Fact]
    public void SecretKeyCriteriaExtensions_Always_LivesInTheContractsPackageAndNCodeSecretsForwardsIt()
    {
        var type = typeof(SecretKeyCriteriaExtensions);

        var forwardedTypes = typeof(DefaultSecretKeyCollection).Assembly.GetForwardedTypes();

        Assert.Equal("NCode.Secrets.Abstractions", type.Assembly.GetName().Name);
        Assert.Contains(type, forwardedTypes);
    }

    [Fact]
    public void SecretKeyCollectionExtensions_Always_LivesInTheContractsPackageAndNCodeSecretsForwardsIt()
    {
        var type = typeof(SecretKeyCollectionExtensions);

        var forwardedTypes = typeof(DefaultSecretKeyCollection).Assembly.GetForwardedTypes();

        Assert.Equal("NCode.Secrets.Abstractions", type.Assembly.GetName().Name);
        Assert.Contains(type, forwardedTypes);
    }
}
