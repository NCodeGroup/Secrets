// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Secrets.Configuration;

/// <summary>
/// Holds the key entries a host lists in configuration, bound strictly from the <see cref="DefaultSectionName"/>
/// section, which <c>AddConfiguredSecretKeys</c> loads into the default secret key collection provider.
/// </summary>
/// <seealso href="/guides/load-keys-from-configuration/"/>
// See ADR-1598.
[PublicAPI]
public sealed class ConfiguredSecretKeysOptions
{
    /// <summary>
    /// The name of the configuration section that holds the key entries.
    /// </summary>
    public const string DefaultSectionName = "SecretProtection:Keys";

    /// <summary>
    /// Gets or sets the key entries.
    /// </summary>
    public List<ConfiguredSecretKeyOptions> Keys { get; set; } = [];
}
