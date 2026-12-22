// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using Google.Cloud.Kms.V1;
using JetBrains.Annotations;

namespace NCode.Secrets.GoogleCloudKms.Facades;

/// <summary>
/// Provides the default implementation of <see cref="IGoogleCloudKmsClientFactory"/>: one
/// <c>KeyManagementServiceClient</c> for the deployment, created on first use and shared by every caller.
/// </summary>
/// <remarks>
/// The client resolves Application Default Credentials (the file named by the <c>GOOGLE_APPLICATION_CREDENTIALS</c>
/// environment variable, such as an <c>external_account</c> configuration, or the GKE metadata server) when it is
/// created, so the first call fails when no credentials are found. A failure is not cached, so the next call tries
/// again.
/// </remarks>
/// <seealso href="/guides/use-google-cloud-kms/"/>
// See ADR-1569.
[PublicAPI]
public sealed class DefaultGoogleCloudKmsClientFactory : IGoogleCloudKmsClientFactory
{
    /// <summary>
    /// The deployment's client once a call has created it, or <see langword="null"/> before then; it is read and set
    /// with the <see cref="Volatile"/> and <see cref="Interlocked"/> operations so that callers share one client.
    /// </summary>
    private KeyManagementServiceClient? _client;

    /// <summary>
    /// Initializes a new instance of the <see cref="DefaultGoogleCloudKmsClientFactory"/> class, whose client resolves
    /// Application Default Credentials.
    /// </summary>
    public DefaultGoogleCloudKmsClientFactory()
        : this(CreateClientAsync) { }

    /// <summary>
    /// Initializes a new instance of the <see cref="DefaultGoogleCloudKmsClientFactory"/> class that creates its client
    /// with the specified function. Exists so tests can supply the client.
    /// </summary>
    /// <param name="createClient">Creates the client the first time a call needs it.</param>
    internal DefaultGoogleCloudKmsClientFactory(
        Func<CancellationToken, ValueTask<KeyManagementServiceClient>> createClient
    ) => CreateClient = createClient;

    /// <summary>
    /// Gets the function that creates the client the first time a call needs it.
    /// </summary>
    private Func<CancellationToken, ValueTask<KeyManagementServiceClient>> CreateClient { get; }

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
}
