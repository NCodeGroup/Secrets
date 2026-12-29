// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Google.Cloud.Kms.V1;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.GoogleCloudKms.Facades;

/// <summary>
/// Runs calls with the Google Cloud Key Management Service client, so the code that holds, signs with, decrypts with
/// and decapsulates with keys can be tested without calling Google Cloud.
/// </summary>
// See ADR-1569 and ADR-1745 decision 4.
internal interface IGoogleCloudKmsClientFactory
{
    /// <summary>
    /// Runs an operation with the client of the deployment, which uses the deployment's own credentials. The same
    /// client serves every call.
    /// </summary>
    /// <typeparam name="TResult">The type of the result of the operation.</typeparam>
    /// <param name="operation">
    /// The operation to run with the <c>KeyManagementServiceClient</c> that calls the Cloud KMS endpoint.
    /// </param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The result of the operation.</returns>
    ValueTask<TResult> ExecuteAsync<TResult>(
        Func<KeyManagementServiceClient, CancellationToken, ValueTask<TResult>> operation,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Runs an operation with the client of an access, whose credential impersonates the service account that the
    /// access names, with the deployment's Application Default Credentials as the source. The same client serves every
    /// call for the service account until it goes unused for a day.
    /// </summary>
    /// <typeparam name="TResult">The type of the result of the operation.</typeparam>
    /// <param name="access">The access whose identity is the e-mail address of the service account.</param>
    /// <param name="operation">
    /// The operation to run with the <c>KeyManagementServiceClient</c> that calls the Cloud KMS endpoint.
    /// </param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The result of the operation.</returns>
    ValueTask<TResult> ExecuteAsync<TResult>(
        RemoteKeyAccess access,
        Func<KeyManagementServiceClient, CancellationToken, ValueTask<TResult>> operation,
        CancellationToken cancellationToken
    );
}
