// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using NCode.LiveCollections;
using NCode.Registration;
using NCode.Secrets.Keys;
using NCode.Secrets.Logging;

namespace NCode.Secrets.Configuration;

/// <summary>
/// Provides the keys that the configured entries load into as a live data source: it loads them when the host starts,
/// reloads them on each configuration change, and signals its change token whenever it publishes a new list. A refused
/// reload keeps the keys loaded before and logs an error.
/// </summary>
/// <param name="section">The configuration section that holds the key entries.</param>
/// <param name="loader">The loader that turns the entries into keys.</param>
/// <param name="logger">The logger that records a refused reload.</param>
// See ADR-1598 decisions 1 and 5.
internal sealed class ConfiguredSecretKeyDataSource(
    IConfigurationSection section,
    ConfiguredSecretKeyLoader loader,
    ILogger<ConfiguredSecretKeyDataSource> logger
) : IDisposableCollectionDataSource<SecretKey>
{
    /// <summary>
    /// Gets the configuration section that holds the key entries.
    /// </summary>
    private IConfigurationSection Section { get; } = section;

    /// <summary>
    /// Gets the loader that turns the entries into keys.
    /// </summary>
    private ConfiguredSecretKeyLoader Loader { get; } = loader;

    /// <summary>
    /// Gets the logger that records a refused reload.
    /// </summary>
    private ILogger<ConfiguredSecretKeyDataSource> Logger { get; } = logger;

    /// <summary>
    /// Gets the validator of the shape of the entries.
    /// </summary>
    private ConfiguredSecretKeysOptionsValidator Validator { get; } = new();

    /// <summary>
    /// Gets the lock that guards the state of this data source.
    /// </summary>
    private Lock SyncObj { get; } = new();

    /// <summary>
    /// Gets the semaphore that allows one load at a time.
    /// </summary>
    private SemaphoreSlim LoadLock { get; } = new(1, 1);

    /// <summary>
    /// Gets or sets the source of the change token, which a published list cancels.
    /// </summary>
    private CancellationTokenSource ChangeTokenSource { get; set; } = new();

    /// <summary>
    /// Gets or sets the keys loaded last, or <see langword="null"/> before the first load.
    /// </summary>
    private IReadOnlyList<SecretKey>? Keys { get; set; }

    /// <summary>
    /// Gets or sets the registration of the callback on the configuration reload token.
    /// </summary>
    private IDisposable? ReloadRegistration { get; set; }

    /// <summary>
    /// Gets or sets a value that indicates whether this data source is disposed.
    /// </summary>
    private bool IsDisposed { get; set; }

    /// <summary>
    /// Gets the task of the latest reload, which a test awaits.
    /// </summary>
    internal Task LastReload { get; private set; } = Task.CompletedTask;

    /// <summary>
    /// Binds the key entries strictly onto the options.
    /// </summary>
    /// <param name="section">The configuration section that holds the key entries.</param>
    /// <param name="options">The options to bind onto.</param>
    public static void Bind(IConfigurationSection section, ConfiguredSecretKeysOptions options) =>
        section.BindStrictly(options.Keys);

    /// <inheritdoc />
    public IEnumerable<SecretKey> Collection
    {
        get
        {
            lock (SyncObj)
            {
                ObjectDisposedException.ThrowIf(IsDisposed, this);

                return Keys
                    ?? throw new InvalidOperationException(
                        "The configured secret keys are not loaded: the host loads them as it starts."
                    );
            }
        }
    }

    /// <inheritdoc />
    public IChangeToken GetChangeToken()
    {
        lock (SyncObj)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);

            return new CancellationChangeToken(ChangeTokenSource.Token);
        }
    }

    /// <summary>
    /// Loads the keys, and starts to reload them on each configuration change.
    /// </summary>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <exception cref="OptionsValidationException">An entry is malformed.</exception>
    /// <exception cref="InvalidOperationException">An entry is refused.</exception>
    public async ValueTask LoadAsync(CancellationToken cancellationToken)
    {
        lock (SyncObj)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);

            ReloadRegistration ??= ChangeToken.OnChange(Section.GetReloadToken, HandleReload);
        }

        await LoadKeysAsync(cancellationToken);
    }

    /// <summary>
    /// Starts a reload when the configuration changes.
    /// </summary>
    private void HandleReload()
    {
        bool isDisposed;
        lock (SyncObj)
        {
            isDisposed = IsDisposed;
        }

        if (isDisposed)
            return;

        var reload = ReloadAsync(CancellationToken.None);
        LastReload = reload.AsTask();
    }

    /// <summary>
    /// Reloads the keys, and logs a refusal instead of throwing it, so the keys loaded before stay in use.
    /// </summary>
    private async ValueTask ReloadAsync(CancellationToken cancellationToken)
    {
        try
        {
            await LoadKeysAsync(cancellationToken);
        }
        catch (Exception exception)
        {
            Logger.ReloadRefused(exception, exception.Message);
        }
    }

    /// <summary>
    /// Binds, validates and loads the entries, one load at a time, and publishes the keys.
    /// </summary>
    private async ValueTask LoadKeysAsync(CancellationToken cancellationToken)
    {
        await LoadLock.WaitAsync(cancellationToken);
        try
        {
            var options = new ConfiguredSecretKeysOptions();
            Bind(Section, options);

            var result = Validator.Validate(Options.DefaultName, options);
            if (result.Failed)
            {
                throw new OptionsValidationException(
                    Options.DefaultName,
                    typeof(ConfiguredSecretKeysOptions),
                    result.Failures
                );
            }

            var keys = await Loader.LoadAsync(options.Keys, cancellationToken);
            Publish(keys);
        }
        finally
        {
            LoadLock.Release();
        }
    }

    /// <summary>
    /// Publishes a new list of keys, and signals the change token of the list it replaces.
    /// </summary>
    private void Publish(IReadOnlyList<SecretKey> keys)
    {
        CancellationTokenSource oldSource;
        lock (SyncObj)
        {
            if (IsDisposed)
                return;

            Keys = keys;
            oldSource = ChangeTokenSource;
            ChangeTokenSource = new CancellationTokenSource();
        }

        oldSource.Cancel();
        oldSource.Dispose();
    }

    /// <inheritdoc />
    public void Dispose()
    {
        CancellationTokenSource source;
        IDisposable? registration;
        lock (SyncObj)
        {
            if (IsDisposed)
                return;

            IsDisposed = true;
            Keys = null;
            source = ChangeTokenSource;
            registration = ReloadRegistration;
            ReloadRegistration = null;
        }

        registration?.Dispose();
        source.Cancel();
        source.Dispose();
    }

    /// <inheritdoc />
    public ValueTask DisposeAsync()
    {
        Dispose();
        return ValueTask.CompletedTask;
    }
}
