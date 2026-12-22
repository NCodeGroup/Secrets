// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Secrets.Configuration;

/// <summary>
/// Holds one key entry of <see cref="ConfiguredSecretKeysOptions"/>: the key's metadata and exactly one source of its
/// material, <see cref="PemFile"/>, <see cref="Pkcs12File"/>, <see cref="SymmetricKey"/> or <see cref="RemoteKey"/>.
/// </summary>
/// <seealso href="/guides/load-keys-from-configuration/"/>
// See ADR-1598.
[PublicAPI]
public sealed class ConfiguredSecretKeyOptions
{
    /// <summary>
    /// Gets or sets the key's <c>kid</c>, which every entry sets and no two entries share.
    /// </summary>
    public string? KeyId { get; set; }

    /// <summary>
    /// Gets or sets the key's use, such as <c>sig</c>, which a remote key takes from its row.
    /// </summary>
    public string? Use { get; set; }

    /// <summary>
    /// Gets or sets the key's algorithm, such as <c>ES256</c>, which a remote key needs to choose its row.
    /// </summary>
    public string? Algorithm { get; set; }

    /// <summary>
    /// Gets or sets the time from when the key signs.
    /// </summary>
    public DateTimeOffset? ActivatesWhen { get; set; }

    /// <summary>
    /// Gets or sets the time from when the key stops signing.
    /// </summary>
    public DateTimeOffset? RetiresWhen { get; set; }

    /// <summary>
    /// Gets or sets the time from when the key stops verifying.
    /// </summary>
    public DateTimeOffset? ExpiresWhen { get; set; }

    /// <summary>
    /// Gets or sets the path of a PEM private key, encrypted when <see cref="Password"/> is set; a relative path is read
    /// from the application's base directory.
    /// </summary>
    public string? PemFile { get; set; }

    /// <summary>
    /// Gets or sets the path of a PKCS#12 (<c>.pfx</c>) file; a relative path is read from the application's base
    /// directory.
    /// </summary>
    public string? Pkcs12File { get; set; }

    /// <summary>
    /// Gets or sets the password of the PEM or PKCS#12 file.
    /// </summary>
    public string? Password { get; set; }

    /// <summary>
    /// Gets or sets the symmetric material as base64url without padding.
    /// </summary>
    public string? SymmetricKey { get; set; }

    /// <summary>
    /// Gets or sets a key that <c>IRemoteKeyResolver</c> reads.
    /// </summary>
    public ConfiguredRemoteKeyOptions? RemoteKey { get; set; }
}
