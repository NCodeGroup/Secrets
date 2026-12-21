// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Options;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.KeyRing.Options;

/// <summary>
/// Validates the key ring remote key provider options when the host starts, so a section without a key store, a store
/// that is misnamed or has no provider, a key URI template that is malformed or holds a PIN, a setting of the other
/// platform, or a platform that has no key store the provider reaches, stops the host instead of failing the first
/// time a key is used. It reads no key and calls no key store.
/// </summary>
/// <param name="platform">The platform whose key stores the options are validated for.</param>
// See ADR-1710 decisions 8 and 9.
// See project-template ADR-0106 (configuration is validated at startup).
internal sealed class KeyRingRemoteKeyProviderOptionsValidator(KeyRingPlatform platform)
    : IValidateOptions<KeyRingRemoteKeyProviderOptions>
{
    /// <summary>
    /// The placeholder in a key URI template that the key's name replaces.
    /// </summary>
    private const string KeyPlaceholder = "{key}";

    /// <summary>
    /// The URI attribute that carries a PIN in the clear, which configuration never holds.
    /// </summary>
    private const string PinValueAttribute = "pin-value";

    /// <summary>
    /// The configuration path of the section that names the key stores.
    /// </summary>
    private const string StoresPath =
        KeyRingRemoteKeyProviderOptions.DefaultSectionName + ":Stores";

    /// <summary>
    /// Gets the platform that the process runs on.
    /// </summary>
    private static KeyRingPlatform CurrentPlatform =>
        OperatingSystem.IsWindows() ? KeyRingPlatform.Windows
        : OperatingSystem.IsLinux() ? KeyRingPlatform.Linux
        : KeyRingPlatform.Other;

    /// <summary>
    /// Initializes a new instance of the <see cref="KeyRingRemoteKeyProviderOptionsValidator"/> class that validates
    /// the options for the platform that the process runs on.
    /// </summary>
    public KeyRingRemoteKeyProviderOptionsValidator()
        : this(CurrentPlatform) { }

    private KeyRingPlatform Platform { get; } = platform;

    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, KeyRingRemoteKeyProviderOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        // A configure callback can set the map to null, which binding never does.
        if (options.Stores is not { Count: > 0 })
        {
            return ValidateOptionsResult.Fail($"{StoresPath} must name at least one key store.");
        }

        List<string> failures = [];
        foreach (var (storeName, store) in options.Stores)
        {
            ValidateStore(storeName, store, failures);
        }

        return failures.Count == 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }

    private void ValidateStore(string storeName, KeyRingStoreOptions? store, List<string> failures)
    {
        var path = $"{StoresPath}:{storeName}";

        if (!RemoteKeyReference.IsValidProviderName(storeName))
        {
            failures.Add(
                $"{path} must be named with lowercase letters and digits in groups separated by single hyphens, such as hsm."
            );
        }

        // A configure callback can set a store to null, which binding never does.
        if (store is null)
        {
            failures.Add($"{path} must not be null.");
            return;
        }

        if (string.IsNullOrEmpty(store.Provider))
        {
            failures.Add(
                $"{path}:{nameof(KeyRingStoreOptions.Provider)} must name the key storage provider or OpenSSL provider."
            );
        }

        if (store.MaxConcurrency < 1)
        {
            failures.Add(
                $"{path}:{nameof(KeyRingStoreOptions.MaxConcurrency)} must be at least 1. It is {store.MaxConcurrency}."
            );
        }

        switch (Platform)
        {
            case KeyRingPlatform.Windows:
                ValidateWindowsStore(path, store, failures);
                break;

            case KeyRingPlatform.Linux:
                ValidateLinuxStore(path, store, failures);
                break;

            default:
                failures.Add(
                    $"{path} is on a platform that has no key store the provider reaches: only Windows and Linux have one."
                );
                break;
        }
    }

    private static void ValidateWindowsStore(
        string path,
        KeyRingStoreOptions store,
        List<string> failures
    )
    {
        if (!string.IsNullOrEmpty(store.KeyUriTemplate))
        {
            failures.Add(
                $"{path}:{nameof(KeyRingStoreOptions.KeyUriTemplate)} is for an OpenSSL provider and is refused on Windows."
            );
        }

        if (!string.IsNullOrEmpty(store.PublicKeyUriTemplate))
        {
            failures.Add(
                $"{path}:{nameof(KeyRingStoreOptions.PublicKeyUriTemplate)} is for an OpenSSL provider and is refused on Windows."
            );
        }
    }

    private static void ValidateLinuxStore(
        string path,
        KeyRingStoreOptions store,
        List<string> failures
    )
    {
        if (store.MachineKey)
        {
            failures.Add(
                $"{path}:{nameof(KeyRingStoreOptions.MachineKey)} is for a Windows key storage provider and is refused on Linux."
            );
        }

        var keyUriPath = $"{path}:{nameof(KeyRingStoreOptions.KeyUriTemplate)}";
        if (string.IsNullOrEmpty(store.KeyUriTemplate))
        {
            failures.Add(
                $"{keyUriPath} must be the provider's key URI with one {KeyPlaceholder}, such as handle:{KeyPlaceholder}."
            );
        }
        else
        {
            ValidateTemplate(keyUriPath, store.KeyUriTemplate, failures);
        }

        var publicKeyUriPath = $"{path}:{nameof(KeyRingStoreOptions.PublicKeyUriTemplate)}";
        if (!string.IsNullOrEmpty(store.PublicKeyUriTemplate))
        {
            ValidateTemplate(publicKeyUriPath, store.PublicKeyUriTemplate, failures);
        }
    }

    private static void ValidateTemplate(string settingPath, string template, List<string> failures)
    {
        // The placeholder can't overlap itself, so one occurrence is where the search from each end meets.
        var first = template.IndexOf(KeyPlaceholder, StringComparison.Ordinal);
        var last = template.LastIndexOf(KeyPlaceholder, StringComparison.Ordinal);
        if (first < 0 || first != last)
        {
            failures.Add($"{settingPath} must hold {KeyPlaceholder} exactly once.");
        }

        if (template.Contains(PinValueAttribute, StringComparison.OrdinalIgnoreCase))
        {
            failures.Add(
                $"{settingPath} must not hold {PinValueAttribute}: a PIN comes from pin-source or the module's own login, never from configuration."
            );
        }
    }
}
