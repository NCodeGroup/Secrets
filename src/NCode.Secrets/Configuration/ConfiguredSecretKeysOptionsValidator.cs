// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Options;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Configuration;

/// <summary>
/// Validates the shape of the configured key entries: every entry sets a key id that no other entry shares, exactly one
/// source of its material, a password only beside a file, and a complete remote key. A message names the entry and the
/// setting, and never quotes a value that may be key material or a password.
/// </summary>
// See ADR-1598 decision 3.
// See project-template ADR-0106 (configuration is validated at startup).
internal sealed class ConfiguredSecretKeysOptionsValidator
    : IValidateOptions<ConfiguredSecretKeysOptions>
{
    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, ConfiguredSecretKeysOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        // A post-configure callback may set the list or an entry to null, which binding never does.
        if (options.Keys is null)
        {
            return ValidateOptionsResult.Fail(
                $"{ConfiguredSecretKeysOptions.DefaultSectionName} must be set."
            );
        }

        List<string>? failures = null;
        var keyIds = new HashSet<string>(options.Keys.Count, StringComparer.Ordinal);

        for (var index = 0; index < options.Keys.Count; index++)
        {
            var path = $"{ConfiguredSecretKeysOptions.DefaultSectionName}:{index}";
            var entry = options.Keys[index];
            if (entry is null)
            {
                (failures ??= []).Add($"{path} must be set.");
                continue;
            }

            ValidateEntry(entry, path, keyIds, ref failures);
        }

        return failures is null
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }

    /// <summary>
    /// Adds a failure for each rule that one entry breaks, and records the entry's key id as taken.
    /// </summary>
    /// <param name="entry">The entry to validate.</param>
    /// <param name="path">The entry's configuration path, which each failure names.</param>
    /// <param name="keyIds">The key ids of the entries before this one.</param>
    /// <param name="failures">The failures found so far, created on the first failure.</param>
    private static void ValidateEntry(
        ConfiguredSecretKeyOptions entry,
        string path,
        HashSet<string> keyIds,
        ref List<string>? failures
    )
    {
        if (string.IsNullOrEmpty(entry.KeyId))
        {
            (failures ??= []).Add($"{path}:KeyId must be set.");
        }
        else if (!keyIds.Add(entry.KeyId))
        {
            (failures ??= []).Add(
                $"{path}:KeyId must differ from the key id of every other entry."
            );
        }

        var hasPemFile = !string.IsNullOrEmpty(entry.PemFile);
        var hasPkcs12File = !string.IsNullOrEmpty(entry.Pkcs12File);
        var hasSymmetricKey = !string.IsNullOrEmpty(entry.SymmetricKey);
        var hasRemoteKey = entry.RemoteKey is not null;

        var sourceCount =
            (hasPemFile ? 1 : 0)
            + (hasPkcs12File ? 1 : 0)
            + (hasSymmetricKey ? 1 : 0)
            + (hasRemoteKey ? 1 : 0);

        if (sourceCount != 1)
        {
            (failures ??= []).Add(
                $"{path} must set exactly one of PemFile, Pkcs12File, SymmetricKey and RemoteKey."
            );
        }

        if (entry.Password is not null && !hasPemFile && !hasPkcs12File)
        {
            (failures ??= []).Add(
                $"{path}:Password must be set only beside PemFile or Pkcs12File."
            );
        }

        if (entry.RemoteKey is not null)
        {
            ValidateRemoteKey(entry, entry.RemoteKey, path, ref failures);
        }
    }

    /// <summary>
    /// Adds a failure for each part of a remote key entry that is missing or not valid.
    /// </summary>
    /// <param name="entry">The entry that holds the remote key.</param>
    /// <param name="remoteKey">The entry's remote key.</param>
    /// <param name="path">The entry's configuration path, which each failure names.</param>
    /// <param name="failures">The failures found so far, created on the first failure.</param>
    private static void ValidateRemoteKey(
        ConfiguredSecretKeyOptions entry,
        ConfiguredRemoteKeyOptions remoteKey,
        string path,
        ref List<string>? failures
    )
    {
        if (!RemoteKeyReference.TryParse(remoteKey.Reference, out _))
        {
            (failures ??= []).Add(
                $"{path}:RemoteKey:Reference must be a provider's name and a key identifier separated by a colon, such as aws-kms:<key id>."
            );
        }

        if (string.IsNullOrEmpty(remoteKey.KeyType))
        {
            (failures ??= []).Add($"{path}:RemoteKey:KeyType must be set.");
        }

        if (remoteKey.KeySizeBits <= 0)
        {
            (failures ??= []).Add($"{path}:RemoteKey:KeySizeBits must be greater than 0.");
        }

        if (string.IsNullOrEmpty(entry.Algorithm))
        {
            (failures ??= []).Add(
                $"{path}:Algorithm must be set for a remote key, to choose its row."
            );
        }
    }
}
