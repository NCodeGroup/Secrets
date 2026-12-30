// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Amazon.Runtime;
using NCode.Secrets.AwsKms.Facades;
using NCode.Secrets.RemoteKeys;
using Xunit;

namespace NCode.Secrets.AwsKms.Tests.Facades;

public class AssumedRoleKmsClientTests
{
    private const string RoleArn = "arn:aws:iam::444455556666:role/tenant-root";

    #region CreateCredentials Tests

    [Fact]
    public void CreateCredentials_Access_AssumesTheRoleWithTheBindingAsTheExternalIdAndTheSessionName()
    {
        var source = new BasicAWSCredentials("AKIDEXAMPLE", "secret");
        var access = new RemoteKeyAccess
        {
            Identity = RoleArn,
            Binding = "tenant-1",
            SessionName = "session-1",
        };

        using var credentials = AssumedRoleKmsClient.CreateCredentials(source, access);

        Assert.Same(source, credentials.SourceCredentials);
        Assert.Equal(RoleArn, credentials.RoleArn);
        Assert.Equal("tenant-1", credentials.Options.ExternalId);
        Assert.Equal("session-1", credentials.RoleSessionName);
    }

    [Fact]
    public void CreateCredentials_NullAccess_Throws()
    {
        var source = new BasicAWSCredentials("AKIDEXAMPLE", "secret");

        var exception = Assert.Throws<ArgumentNullException>(() =>
            AssumedRoleKmsClient.CreateCredentials(source, null!)
        );
        Assert.Equal("access", exception.ParamName);
    }

    #endregion
}
