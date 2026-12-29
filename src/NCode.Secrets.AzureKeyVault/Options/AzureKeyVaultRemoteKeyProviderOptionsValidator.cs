// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;

namespace NCode.Secrets.AzureKeyVault.Options;

/// <summary>
/// Validates the Azure Key Vault remote key provider options when the host starts, so a malformed vault URI, or a tag
/// prefix that is malformed or missing beside a vault URI, stops the host instead of failing the first time a key is
/// created. A provider without a vault URI registers, and creates and lists no keys. A list of allowed host suffixes
/// with a blank entry, an entry without a leading dot or an entry listed twice stops the host too.
/// </summary>
// See ADR-1568 decision 6.
// See ADR-1574 decision 2.
// See project-template ADR-0106 (configuration is validated at startup).
internal sealed partial class AzureKeyVaultRemoteKeyProviderOptionsValidator
    : IValidateOptions<AzureKeyVaultRemoteKeyProviderOptions>
{
    /// <summary>
    /// The longest tag prefix, in characters, that the provider accepts.
    /// </summary>
    private const int MaximumTagPrefixLength = 32;

    /// <summary>
    /// The largest number of versions that one key may hold before the provider creates a key under a fresh name.
    /// </summary>
    private const int MaximumMaxKeyVersions = 1000;

    /// <summary>
    /// Gets the regular expression that a vault URI must match: an HTTPS address with a dotted host name and an
    /// optional trailing slash.
    /// </summary>
    /// <returns>The generated <see cref="Regex"/> for the URI of a Key Vault or Managed HSM.</returns>
    // '\z' rather than '$', which also matches before a trailing newline; the pattern accepts ASCII letters and digits
    // only.
    [GeneratedRegex(@"^https://[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+/?\z")]
    private static partial Regex VaultUriPattern();

    /// <summary>
    /// Gets the regular expression that a tag prefix must match: lowercase letters and digits in groups separated by
    /// single hyphens, beginning with a letter.
    /// </summary>
    /// <returns>The generated <see cref="Regex"/> for a tag prefix.</returns>
    [GeneratedRegex(@"^[a-z][a-z0-9]*(-[a-z0-9]+)*\z")]
    private static partial Regex TagPrefixPattern();

    /// <inheritdoc />
    public ValidateOptionsResult Validate(
        string? name,
        AzureKeyVaultRemoteKeyProviderOptions options
    )
    {
        ArgumentNullException.ThrowIfNull(options);

        List<string>? failures = null;

        if (!string.IsNullOrEmpty(options.VaultUri) && !VaultUriPattern().IsMatch(options.VaultUri))
        {
            failures ??= [];
            failures.Add(
                "SecretProtection:RemoteKeyProviders:AzureKeyVault:VaultUri must be the HTTPS URI of a Key Vault or Managed HSM, such as https://contoso.vault.azure.net."
            );
        }

        if (
            !string.IsNullOrEmpty(options.TagPrefix)
            && (
                options.TagPrefix.Length > MaximumTagPrefixLength
                || !TagPrefixPattern().IsMatch(options.TagPrefix)
            )
        )
        {
            failures ??= [];
            failures.Add(
                $"SecretProtection:RemoteKeyProviders:AzureKeyVault:TagPrefix must be 1 to {MaximumTagPrefixLength} lowercase letters and digits in groups separated by single hyphens, beginning with a letter, such as my-app. It is '{options.TagPrefix}'."
            );
        }

        if (!string.IsNullOrEmpty(options.VaultUri) && string.IsNullOrEmpty(options.TagPrefix))
        {
            failures ??= [];
            failures.Add(
                "SecretProtection:RemoteKeyProviders:AzureKeyVault:TagPrefix must be set when VaultUri is set, to name the application whose keys the provider creates and lists."
            );
        }

        // See ADR-1733.
        if (options.MaxKeyVersions is < 1 or > MaximumMaxKeyVersions)
        {
            failures ??= [];
            failures.Add(
                $"SecretProtection:RemoteKeyProviders:AzureKeyVault:MaxKeyVersions must be from 1 to {MaximumMaxKeyVersions}. It is {options.MaxKeyVersions}."
            );
        }

        // See ADR-1746 decision 3.
        ValidateAllowedHostSuffixes(options.AllowedHostSuffixes, ref failures);

        return failures is null
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }

    /// <summary>
    /// Adds a failure for a missing list of allowed host suffixes, and for each entry that is blank, has no leading
    /// dot or is listed twice, compared without regard to case.
    /// </summary>
    /// <param name="suffixes">The configured host suffixes.</param>
    /// <param name="failures">The failures found so far, created on the first failure.</param>
    private static void ValidateAllowedHostSuffixes(
        List<string>? suffixes,
        ref List<string>? failures
    )
    {
        const string key = "SecretProtection:RemoteKeyProviders:AzureKeyVault:AllowedHostSuffixes";

        if (suffixes is null)
        {
            failures ??= [];
            failures.Add($"{key} must not be null.");
            return;
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var suffix in suffixes)
        {
            string? failure = null;
            if (string.IsNullOrWhiteSpace(suffix))
            {
                failure = $"{key} must not contain a blank entry.";
            }
            else if (!suffix.StartsWith('.'))
            {
                failure =
                    $"{key} entry '{suffix}' must start with a dot, such as .vault.azure.net.";
            }
            else if (!seen.Add(suffix))
            {
                failure = $"{key} entry '{suffix}' is listed more than once.";
            }

            if (failure is not null)
            {
                failures ??= [];
                failures.Add(failure);
            }
        }
    }
}
