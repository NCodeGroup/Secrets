// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Hosting;

namespace NCode.Secrets.Configuration;

/// <summary>
/// Loads the configured secret keys as the host starts, before any hosted service's <c>StartAsync</c>, so that a
/// refused entry fails the start.
/// </summary>
// See ADR-1598 decision 5.
internal sealed class ConfiguredSecretKeysStartup(ConfiguredSecretKeyDataSource dataSource)
    : IHostedLifecycleService
{
    /// <summary>
    /// Gets the data source that loads the configured secret keys.
    /// </summary>
    private ConfiguredSecretKeyDataSource DataSource { get; } = dataSource;

    /// <inheritdoc />
    public Task StartingAsync(CancellationToken cancellationToken) =>
        DataSource.LoadAsync(cancellationToken).AsTask();

    /// <inheritdoc />
    public Task StartAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    /// <inheritdoc />
    public Task StartedAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    /// <inheritdoc />
    public Task StoppingAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    /// <inheritdoc />
    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    /// <inheritdoc />
    public Task StoppedAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
