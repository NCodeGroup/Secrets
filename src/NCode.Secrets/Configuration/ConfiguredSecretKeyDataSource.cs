// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using NCode.LiveCollections;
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
/// <param name="validators">The validators of the entries that the container holds, which the host's start runs
/// too.</param>
/// <param name="logger">The logger that records a refused reload.</param>
// See ADR-1598 decisions 1, 3 and 5.
internal sealed class ConfiguredSecretKeyDataSource(
    IConfigurationSection section,
    ConfiguredSecretKeyLoader loader,
    IEnumerable<IValidateOptions<ConfiguredSecretKeysOptions>> validators,
    ILogger<ConfiguredSecretKeyDataSource> logger
) : IDisposableCollectionDataSource<SecretKey>
{
    /// <summary>
    /// Binds the key entries strictly onto the options.
    /// </summary>
    /// <param name="section">The configuration section that holds the key entries.</param>
    /// <param name="options">The options to bind onto.</param>
    /// <exception cref="InvalidOperationException">The section holds a key that maps to no property, or a value that
    /// can't be converted to its property's type; the message names the section.</exception>
    public static void Bind(IConfigurationSection section, ConfiguredSecretKeysOptions options)
    {
        // The configuration binding source generator intercepts this call, so the binding needs no reflection
        // (ADR-1654 decision 2). The same bind and rethrow is copied in AwsKmsRemoteKeyProviderOptionsBinder.Bind,
        // AzureKeyVaultRemoteKeyProviderOptionsBinder.Bind, GoogleCloudKmsRemoteKeyProviderOptionsBinder.Bind and
        // KeyRingRemoteKeyProviderOptionsBinder.Bind: the generator binds only in the project that calls the binder,
        // so the copies can't share one helper (ADR-1654 option (c)).
        try
        {
            section.Bind(options.Keys, binderOptions =>
                binderOptions.ErrorOnUnknownConfiguration = true
            );
        }
        catch (InvalidOperationException exception)
        {
            throw new InvalidOperationException(
                $"The configuration section '{section.Path}' does not match {nameof(ConfiguredSecretKeysOptions)}: {exception.Message}",
                exception
            );
        }
    }

    /// <summary>
    /// Gets the configuration section that holds the key entries.
    /// </summary>
    private IConfigurationSection Section { get; } = section;

    /// <summary>
    /// Gets the loader that turns the entries into keys.
    /// </summary>
    private ConfiguredSecretKeyLoader Loader { get; } = loader;

    /// <summary>
    /// Gets the validators of the entries, which every load runs.
    /// </summary>
    private ImmutableArray<IValidateOptions<ConfiguredSecretKeysOptions>> Validators { get; } =
    [.. validators];

    /// <summary>
    /// Gets the logger that records a refused reload.
    /// </summary>
    private ILogger<ConfiguredSecretKeyDataSource> Logger { get; } = logger;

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
    /// Gets the task of the latest reload. It exists for tests, which await it to see a reload's outcome; nothing in
    /// this package reads it.
    /// </summary>
    internal Task LastReload { get; private set; } = Task.CompletedTask;

    /// <inheritdoc />
    public IEnumerable<SecretKey> Collection
    {
        get
        {
            using var _ = SyncObj.EnterScope();

            ObjectDisposedException.ThrowIf(IsDisposed, this);

            return Keys
                ?? throw new InvalidOperationException(
                    "The configured secret keys are not loaded: the host loads them as it starts."
                );
        }
    }

    /// <inheritdoc />
    public IChangeToken GetChangeToken()
    {
        using var _ = SyncObj.EnterScope();

        ObjectDisposedException.ThrowIf(IsDisposed, this);

        return new CancellationChangeToken(ChangeTokenSource.Token);
    }

    /// <summary>
    /// Loads the keys, and starts to reload them on each configuration change.
    /// </summary>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <exception cref="OptionsValidationException">An entry is malformed.</exception>
    /// <exception cref="InvalidOperationException">An entry is refused.</exception>
    public async ValueTask LoadAsync(CancellationToken cancellationToken)
    {
        // A block, since the lock's scope can't live across the await below.
        using (SyncObj.EnterScope())
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);

            ReloadRegistration ??= ChangeToken.OnChange(Section.GetReloadToken, HandleReload);
        }

        await LoadKeysAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Starts a reload when the configuration changes.
    /// </summary>
    private void HandleReload()
    {
        // A block, so the reload, which reads files and signals the change token, runs outside the lock.
        using (SyncObj.EnterScope())
        {
            if (IsDisposed)
                return;
        }

        var reload = ReloadAsync(CancellationToken.None);
        LastReload = reload.AsTask();
    }

    /// <summary>
    /// Reloads the keys, and logs a refusal instead of throwing it, so the keys loaded before stay in use.
    /// </summary>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>A task that completes when the keys are reloaded or the refusal is logged.</returns>
    private async ValueTask ReloadAsync(CancellationToken cancellationToken)
    {
        try
        {
            await LoadKeysAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            Logger.ReloadRefused(exception, exception.Message);
        }
    }

    /// <summary>
    /// Binds, validates and loads the entries, one load at a time, and publishes the keys.
    /// </summary>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>A task that completes when the keys are published.</returns>
    /// <exception cref="OptionsValidationException">A validator refuses the entries.</exception>
    /// <exception cref="InvalidOperationException">An entry is refused.</exception>
    private async ValueTask LoadKeysAsync(CancellationToken cancellationToken)
    {
        await LoadLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var options = new ConfiguredSecretKeysOptions();
            Bind(Section, options);
            Validate(options);

            var keys = await Loader
                .LoadAsync(options.Keys, cancellationToken)
                .ConfigureAwait(false);
            Publish(keys);
        }
        finally
        {
            LoadLock.Release();
        }
    }

    /// <summary>
    /// Runs every validator of the entries, as the host's start runs them, and throws their failures together.
    /// </summary>
    /// <param name="options">The entries bound from the section.</param>
    /// <exception cref="OptionsValidationException">A validator refuses the entries.</exception>
    private void Validate(ConfiguredSecretKeysOptions options)
    {
        List<string>? failures = null;
        foreach (var validator in Validators)
        {
            var result = validator.Validate(Options.DefaultName, options);
            if (result.Failed)
                (failures ??= []).AddRange(result.Failures);
        }

        if (failures is not null)
        {
            throw new OptionsValidationException(
                Options.DefaultName,
                typeof(ConfiguredSecretKeysOptions),
                failures
            );
        }
    }

    /// <summary>
    /// Publishes a new list of keys, and signals the change token of the list it replaces.
    /// </summary>
    /// <param name="keys">The keys to publish.</param>
    private void Publish(IReadOnlyList<SecretKey> keys)
    {
        CancellationTokenSource oldSource;

        // A block, so the change callbacks run outside the lock.
        using (SyncObj.EnterScope())
        {
            if (IsDisposed)
                return;

            Keys = keys;
            oldSource = ChangeTokenSource;
            ChangeTokenSource = new CancellationTokenSource();
        }

        // Cancel, not CancelAsync: the change callbacks run here, so the default provider has rebuilt its collection
        // before the load returns, and the load lock keeps the next load from publishing before they finish.
        oldSource.Cancel();
        oldSource.Dispose();
    }

    /// <inheritdoc />
    public void Dispose()
    {
        CancellationTokenSource source;
        IDisposable? registration;

        // A block, so the reload callback's registration is disposed and the change callbacks run outside the lock.
        using (SyncObj.EnterScope())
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

        // Cancel, not CancelAsync: Dispose is synchronous, so the change callbacks have seen the disposal before it
        // returns.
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
