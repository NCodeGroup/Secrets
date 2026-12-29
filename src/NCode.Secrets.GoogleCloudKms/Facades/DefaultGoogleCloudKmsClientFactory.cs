// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using Google.Apis.Auth.OAuth2;
using Google.Cloud.Kms.V1;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.GoogleCloudKms.Facades;

/// <summary>
/// Provides the default implementation of <see cref="IGoogleCloudKmsClientFactory"/>: one
/// <c>KeyManagementServiceClient</c> for the deployment, created on first use and shared by every caller, and one for
/// each service account that an access names.
/// </summary>
/// <remarks>
/// <para>
/// The client resolves Application Default Credentials (the file named by the <c>GOOGLE_APPLICATION_CREDENTIALS</c>
/// environment variable, such as an <c>external_account</c> configuration, or the GKE metadata server) when it is
/// created, so the first call fails when no credentials are found. A failure is not cached, so the next call tries
/// again.
/// </para>
/// <para>
/// A service account that an access names gets its own client, whose credential impersonates the service account with
/// the Application Default Credentials as the source, so the service account must grant the source the Service Account
/// Token Creator role. The SDK refreshes the impersonated tokens. The client of a service account is held by a
/// <see cref="KeyAccessClientCache{TClient}"/>, which keeps it once a call through it succeeds and drops it after a day
/// unused.
/// </para>
/// </remarks>
// See ADR-1569 and ADR-1745 decision 4.
internal sealed class DefaultGoogleCloudKmsClientFactory : IGoogleCloudKmsClientFactory, IDisposable
{
    /// <summary>
    /// Gets how long the client of a service account stays cached while unused.
    /// </summary>
    private static TimeSpan ImpersonatedIdleTimeout { get; } = TimeSpan.FromDays(1);

    /// <summary>
    /// The deployment's client once a call has created it, or <see langword="null"/> before then; it is read and set
    /// with the <see cref="Volatile"/> and <see cref="Interlocked"/> operations so that callers share one client.
    /// </summary>
    private KeyManagementServiceClient? _client;

    /// <summary>
    /// Initializes a new instance of the <see cref="DefaultGoogleCloudKmsClientFactory"/> class, whose clients resolve
    /// Application Default Credentials.
    /// </summary>
    /// <param name="timeProvider">The provider of the time that measures how long the client of a service account is
    /// unused.</param>
    public DefaultGoogleCloudKmsClientFactory(TimeProvider timeProvider)
        : this(timeProvider, CreateClientAsync, CreateImpersonatedClientAsync) { }

    /// <summary>
    /// Initializes a new instance of the <see cref="DefaultGoogleCloudKmsClientFactory"/> class that creates its
    /// clients with the specified functions. Exists so tests can supply the clients.
    /// </summary>
    /// <param name="timeProvider">The provider of the time that measures how long the client of a service account is
    /// unused.</param>
    /// <param name="createClient">Creates the deployment's client the first time a call needs it.</param>
    /// <param name="createImpersonatedClient">Creates the client of the service account that an access names.</param>
    internal DefaultGoogleCloudKmsClientFactory(
        TimeProvider timeProvider,
        Func<CancellationToken, ValueTask<KeyManagementServiceClient>> createClient,
        Func<
            RemoteKeyAccess,
            CancellationToken,
            ValueTask<KeyManagementServiceClient>
        > createImpersonatedClient
    )
    {
        ArgumentNullException.ThrowIfNull(timeProvider);

        CreateClient = createClient;
        CreateImpersonatedClient = createImpersonatedClient;
        ImpersonatedClients = new KeyAccessClientCache<KeyManagementServiceClient>(
            timeProvider,
            ImpersonatedIdleTimeout
        );
    }

    /// <summary>
    /// Gets the function that creates the client the first time a call needs it.
    /// </summary>
    private Func<CancellationToken, ValueTask<KeyManagementServiceClient>> CreateClient { get; }

    /// <summary>
    /// Gets the function that creates the client of the service account that an access names.
    /// </summary>
    private Func<
        RemoteKeyAccess,
        CancellationToken,
        ValueTask<KeyManagementServiceClient>
    > CreateImpersonatedClient { get; }

    /// <summary>
    /// Gets the cached clients of the service accounts that accesses name, by e-mail address.
    /// </summary>
    private KeyAccessClientCache<KeyManagementServiceClient> ImpersonatedClients { get; }

    /// <inheritdoc />
    public async ValueTask<TResult> ExecuteAsync<TResult>(
        Func<KeyManagementServiceClient, CancellationToken, ValueTask<TResult>> operation,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(operation);

        var client = await GetDeploymentClientAsync(cancellationToken).ConfigureAwait(false);
        return await operation(client, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public ValueTask<TResult> ExecuteAsync<TResult>(
        RemoteKeyAccess access,
        Func<KeyManagementServiceClient, CancellationToken, ValueTask<TResult>> operation,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(access);
        ArgumentNullException.ThrowIfNull(operation);

        return ImpersonatedClients.UseAsync(
            access.Identity,
            token => CreateImpersonatedClient(access, token),
            operation,
            cancellationToken
        );
    }

    /// <summary>
    /// Releases the cached clients of the service accounts.
    /// </summary>
    public void Dispose() => ImpersonatedClients.Dispose();

    /// <summary>
    /// Gets the deployment's client, creating it on the first call; a call that finds the client already created
    /// returns it without creating another.
    /// </summary>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The client that every caller of the factory shares.</returns>
    private async ValueTask<KeyManagementServiceClient> GetDeploymentClientAsync(
        CancellationToken cancellationToken
    )
    {
        if (Volatile.Read(ref _client) is { } client)
        {
            return client;
        }

        // Two first calls can race; the loser's client is discarded, which is safe because the SDK shares its
        // channels.
        var created = await CreateClient(cancellationToken).ConfigureAwait(false);
        return Interlocked.CompareExchange(ref _client, created, null) ?? created;
    }

    /// <summary>
    /// Creates the client, which resolves Application Default Credentials.
    /// </summary>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The client.</returns>
    [ExcludeFromCodeCoverage(
        Justification = "Creates the Google Cloud SDK client; a passthrough to Google.Cloud.Kms.V1."
    )]
    private static ValueTask<KeyManagementServiceClient> CreateClientAsync(
        CancellationToken cancellationToken
    )
    {
        var createTask = KeyManagementServiceClient.CreateAsync(cancellationToken);
        return new ValueTask<KeyManagementServiceClient>(createTask);
    }

    /// <summary>
    /// Creates the client that impersonates the service account an access names, with the Application Default
    /// Credentials as the source.
    /// </summary>
    /// <param name="access">The access whose identity is the e-mail address of the service account.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The client with the impersonated credential.</returns>
    [ExcludeFromCodeCoverage(
        Justification = "Creates the Google Cloud SDK client and its impersonated credential; a passthrough to Google.Cloud.Kms.V1."
    )]
    private static async ValueTask<KeyManagementServiceClient> CreateImpersonatedClientAsync(
        RemoteKeyAccess access,
        CancellationToken cancellationToken
    )
    {
        var source = await GoogleCredential
            .GetApplicationDefaultAsync(cancellationToken)
            .ConfigureAwait(false);
        var initializer = new ImpersonatedCredential.Initializer(access.Identity)
        {
            Scopes = KeyManagementServiceClient.DefaultScopes,
        };
        var credential = source.Impersonate(initializer);
        var builder = new KeyManagementServiceClientBuilder { GoogleCredential = credential };

        return await builder.BuildAsync(cancellationToken).ConfigureAwait(false);
    }
}
