// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Concurrent;
using Amazon.KeyManagementService;
using JetBrains.Annotations;

namespace NCode.Secrets.AwsKms.Facades;

/// <summary>
/// Provides the default implementation of <see cref="IAwsKmsClientFactory"/>: one
/// <c>AmazonKeyManagementServiceClient</c> for each region, created on first use and shared by every caller.
/// </summary>
/// <remarks>
/// <para>
/// A client resolves its credentials through the default chain of the AWS SDK (a web identity token, a shared profile,
/// container credentials or instance credentials) on its first request, so creating a client never fails for lack of
/// credentials; the first call that uses one does.
/// </para>
/// <para>
/// Entries for a region are created with <see cref="LazyThreadSafetyMode.PublicationOnly"/>, so a failure to create a
/// client is not cached. Callers that race to create the same entry can each build a client, and only the client that
/// is stored is kept: the others are never stored, so <see cref="Dispose"/> cannot dispose them.
/// </para>
/// </remarks>
/// <seealso href="/guides/use-aws-kms/"/>
// See ADR-1569 decision 2.
[PublicAPI]
public sealed class DefaultAwsKmsClientFactory : IAwsKmsClientFactory, IDisposable
{
    /// <summary>
    /// Gets the clients that retry a failed call as the SDK does, by region, created on first use.
    /// </summary>
    private ConcurrentDictionary<
        string,
        Lazy<AmazonKeyManagementServiceClient>
    > RegionClients { get; } = new(StringComparer.Ordinal);

    /// <summary>
    /// Gets the clients that never retry a failed call, by region, created on first use.
    /// </summary>
    private ConcurrentDictionary<
        string,
        Lazy<AmazonKeyManagementServiceClient>
    > NoRetryRegionClients { get; } = new(StringComparer.Ordinal);

    /// <inheritdoc />
    public ValueTask<TResult> ExecuteAsync<TResult>(
        string region,
        Func<IAmazonKeyManagementService, CancellationToken, ValueTask<TResult>> operation,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(operation);

        var regionClient = GetRegionClient(region);
        return operation(regionClient, cancellationToken);
    }

    /// <inheritdoc />
    public ValueTask<TResult> ExecuteWithoutRetryAsync<TResult>(
        string region,
        Func<IAmazonKeyManagementService, CancellationToken, ValueTask<TResult>> operation,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(operation);

        var noRetryRegionClient = GetNoRetryRegionClient(region);
        return operation(noRetryRegionClient, cancellationToken);
    }

    /// <summary>
    /// Gets the shared client of a region, creating it on first use.
    /// </summary>
    /// <param name="region">The name of the region, such as <c>us-east-1</c>.</param>
    /// <returns>The client of the region, which keeps the retry of the SDK.</returns>
    private AmazonKeyManagementServiceClient GetRegionClient(string region) =>
        RegionClients
            .GetOrAdd(region, static name => new Lazy<AmazonKeyManagementServiceClient>(
                () =>
                {
                    var config = AwsKmsClientConfiguration.Create(name);
                    return new AmazonKeyManagementServiceClient(config);
                },
                LazyThreadSafetyMode.PublicationOnly
            ))
            .Value;

    /// <summary>
    /// Gets the shared client of a region that never retries a failed call, creating it on first use.
    /// </summary>
    /// <param name="region">The name of the region, such as <c>us-east-1</c>.</param>
    /// <returns>The client of the region, which does not retry.</returns>
    private AmazonKeyManagementServiceClient GetNoRetryRegionClient(string region) =>
        NoRetryRegionClients
            .GetOrAdd(region, static name => new Lazy<AmazonKeyManagementServiceClient>(
                () =>
                {
                    var config = AwsKmsClientConfiguration.CreateWithoutRetry(name);
                    return new AmazonKeyManagementServiceClient(config);
                },
                LazyThreadSafetyMode.PublicationOnly
            ))
            .Value;

    /// <summary>
    /// Disposes every client that has been created.
    /// </summary>
    public void Dispose()
    {
        foreach (var lazy in RegionClients.Values.Concat(NoRetryRegionClients.Values))
        {
            if (lazy.IsValueCreated)
            {
                lazy.Value.Dispose();
            }
        }
    }
}
