// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Amazon.KeyManagementService;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.AwsKms.Facades;

/// <summary>
/// Runs calls with the AWS Key Management Service client for a region. The AWS KMS provider makes every call to the
/// service through it, and a test can replace it so that nothing calls AWS.
/// </summary>
// See ADR-1569 decision 2.
internal interface IAwsKmsClientFactory
{
    /// <summary>
    /// Runs an operation with the client for the specified region, with the credentials of the deployment. The same
    /// client serves every call with the same region.
    /// </summary>
    /// <typeparam name="TResult">The type of the result of the operation.</typeparam>
    /// <param name="region">The system name of the AWS region, such as <c>us-west-2</c>.</param>
    /// <param name="operation">
    /// The operation to run with the <c>IAmazonKeyManagementService</c> that calls the KMS endpoint of the region.
    /// </param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The result of the operation.</returns>
    ValueTask<TResult> ExecuteAsync<TResult>(
        string region,
        Func<IAmazonKeyManagementService, CancellationToken, ValueTask<TResult>> operation,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Runs an operation with the client for the specified region and access, with the credentials of the IAM role
    /// that the access names. The same client serves every call with the same region and access.
    /// </summary>
    /// <typeparam name="TResult">The type of the result of the operation.</typeparam>
    /// <param name="region">The system name of the AWS region, such as <c>us-west-2</c>.</param>
    /// <param name="access">
    /// The IAM role to assume, as its ARN in <see cref="RemoteKeyAccess.Identity"/>, the external ID to assume it with,
    /// in <see cref="RemoteKeyAccess.Binding"/>, and the role session's name, in
    /// <see cref="RemoteKeyAccess.SessionName"/>.
    /// </param>
    /// <param name="operation">
    /// The operation to run with the <c>IAmazonKeyManagementService</c> that calls the KMS endpoint of the region.
    /// </param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The result of the operation.</returns>
    // See ADR-1745 decision 4.
    ValueTask<TResult> ExecuteAsync<TResult>(
        string region,
        RemoteKeyAccess access,
        Func<IAmazonKeyManagementService, CancellationToken, ValueTask<TResult>> operation,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Runs an operation with a client for the specified region that never retries a failed call, with the credentials
    /// of the deployment. The same client serves every call with the same region.
    /// </summary>
    /// <typeparam name="TResult">The type of the result of the operation.</typeparam>
    /// <param name="region">The system name of the AWS region, such as <c>us-west-2</c>.</param>
    /// <param name="operation">
    /// The operation to run with the <c>IAmazonKeyManagementService</c> that calls the KMS endpoint of the region.
    /// </param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The result of the operation.</returns>
    ValueTask<TResult> ExecuteWithoutRetryAsync<TResult>(
        string region,
        Func<IAmazonKeyManagementService, CancellationToken, ValueTask<TResult>> operation,
        CancellationToken cancellationToken
    );
}
