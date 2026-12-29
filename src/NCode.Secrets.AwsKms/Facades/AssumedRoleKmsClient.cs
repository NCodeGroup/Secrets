// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using Amazon.KeyManagementService;
using Amazon.Runtime;
using Amazon.Runtime.Credentials;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.AwsKms.Facades;

/// <summary>
/// Owns an <c>AmazonKeyManagementServiceClient</c> that calls AWS Key Management Service with the credentials of an
/// assumed IAM role, together with those credentials, so that both are disposed together.
/// </summary>
/// <remarks>
/// The credentials of the role come from STS AssumeRole with the binding as the external ID and the session name as the
/// role session's name, are cached and refreshed by the SDK, and the credentials that call AssumeRole come from the
/// default chain of the SDK.
/// </remarks>
/// <param name="client">The client that calls the KMS endpoint with the credentials of the role.</param>
/// <param name="credentials">The credentials of the role that <paramref name="client"/> uses.</param>
// See ADR-1745 decision 4.
[ExcludeFromCodeCoverage(
    Justification = "Creates AWS SDK clients and credentials; a passthrough to AWSSDK.Core."
)]
internal sealed class AssumedRoleKmsClient(
    AmazonKeyManagementServiceClient client,
    AssumeRoleAWSCredentials credentials
) : IDisposable
{
    /// <summary>
    /// Gets the client that calls the KMS endpoint with the credentials of the role.
    /// </summary>
    public AmazonKeyManagementServiceClient Client { get; } = client;

    /// <summary>
    /// Gets the credentials of the role that <see cref="Client"/> uses.
    /// </summary>
    private AssumeRoleAWSCredentials Credentials { get; } = credentials;

    /// <summary>
    /// Creates a client that assumes the IAM role of an access.
    /// </summary>
    /// <param name="region">The system name of the AWS region, such as <c>us-west-2</c>.</param>
    /// <param name="access">
    /// The IAM role to assume, as its ARN in <see cref="RemoteKeyAccess.Identity"/>, the external ID to assume it with,
    /// in <see cref="RemoteKeyAccess.Binding"/>, and the role session's name, in
    /// <see cref="RemoteKeyAccess.SessionName"/>.
    /// </param>
    /// <returns>The client with the credentials of the role.</returns>
    public static AssumedRoleKmsClient Create(string region, RemoteKeyAccess access)
    {
        ArgumentNullException.ThrowIfNull(access);

        var config = AwsKmsClientConfiguration.Create(region);

        var credentialsResolver = DefaultAWSCredentialsIdentityResolver.GetCredentials(config);
        var assumeRoleOptions = new AssumeRoleAWSCredentialsOptions { ExternalId = access.Binding };
        var credentials = new AssumeRoleAWSCredentials(
            credentialsResolver,
            access.Identity,
            access.SessionName,
            assumeRoleOptions
        );

        var client = new AmazonKeyManagementServiceClient(credentials, config);
        return new AssumedRoleKmsClient(client, credentials);
    }

    /// <inheritdoc />
    public void Dispose()
    {
        Client.Dispose();
        (Credentials as IDisposable)?.Dispose();
    }
}
