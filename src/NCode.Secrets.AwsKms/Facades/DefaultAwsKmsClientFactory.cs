// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using Amazon.KeyManagementService;
using NCode.Secrets.RemoteKeys;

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
/// <para>
/// A call with an access uses one <see cref="AssumedRoleKmsClient"/> for each region and access, held by a
/// <see cref="KeyAccessClientCache{TClient}"/>, which keeps a client once a call through it succeeds and drops it after
/// a day unused.
/// </para>
/// </remarks>
/// <param name="timeProvider">The provider of the time that measures how long a client of an access is unused.</param>
// See ADR-1569 decision 2.
// See ADR-1745 decision 4.
internal class DefaultAwsKmsClientFactory(TimeProvider timeProvider)
    : IAwsKmsClientFactory,
        IDisposable
{
    /// <summary>
    /// Gets the time after which a client of an access that is not used is disposed.
    /// </summary>
    private static TimeSpan AssumedRoleIdleTimeout { get; } = TimeSpan.FromDays(1);

    /// <summary>
    /// Gets the clients of the IAM roles that accesses name, by region and access.
    /// </summary>
    private KeyAccessClientCache<AssumedRoleKmsClient> AssumedRoleClients { get; } =
        new(timeProvider, AssumedRoleIdleTimeout);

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
    public ValueTask<TResult> ExecuteAsync<TResult>(
        string region,
        RemoteKeyAccess access,
        Func<IAmazonKeyManagementService, CancellationToken, ValueTask<TResult>> operation,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(access);
        ArgumentNullException.ThrowIfNull(operation);

        var key = GetAssumedRoleKey(region, access);
        return AssumedRoleClients.UseAsync(
            key,
            _ =>
            {
                var assumedRole = CreateAssumedRoleClient(region, access);
                return ValueTask.FromResult(assumedRole);
            },
            (assumedRole, token) => operation(assumedRole.Client, token),
            cancellationToken
        );
    }

    /// <summary>
    /// Gets the key of the client of an access in a region, which puts each field's length before the field, so two
    /// accesses whose fields join to the same text never share a client.
    /// </summary>
    /// <param name="region">The system name of the AWS region, such as <c>us-west-2</c>.</param>
    /// <param name="access">The access that names the IAM role, the external ID and the role session's name.</param>
    /// <returns>The key of the client.</returns>
    private static string GetAssumedRoleKey(string region, RemoteKeyAccess access)
    {
        var identity = access.Identity;
        var binding = access.Binding ?? string.Empty;
        var sessionName = access.SessionName;
        return string.Create(
            CultureInfo.InvariantCulture,
            $"{region.Length}:{region}{identity.Length}:{identity}{binding.Length}:{binding}{sessionName.Length}:{sessionName}"
        );
    }

    /// <summary>
    /// Creates the client of the IAM role that an access names, for a region.
    /// </summary>
    /// <param name="region">The system name of the AWS region, such as <c>us-west-2</c>.</param>
    /// <param name="access">The access that names the IAM role, the external ID and the role session's name.</param>
    /// <returns>The client with the credentials of the role.</returns>
    [ExcludeFromCodeCoverage(
        Justification = "Creates AWS SDK clients and credentials; a passthrough to AWSSDK.Core."
    )]
    internal virtual AssumedRoleKmsClient CreateAssumedRoleClient(
        string region,
        RemoteKeyAccess access
    ) => AssumedRoleKmsClient.Create(region, access);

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
    /// Disposes every client that has been created, the clients of accesses with their credentials.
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

        AssumedRoleClients.Dispose();
    }
}
