// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Secrets.KeyRing.Options;

/// <summary>
/// Contains the options for the key ring remote key provider, bound from the <see cref="DefaultSectionName"/>
/// configuration section.
/// </summary>
/// <seealso href="/guides/use-a-key-ring/"/>
// See ADR-1710 decision 8.
[PublicAPI]
public sealed class KeyRingRemoteKeyProviderOptions
{
    /// <summary>
    /// Gets the name of the configuration section the options are bound from.
    /// </summary>
    public const string DefaultSectionName = "SecretProtection:RemoteKeyProviders:KeyRing";

    /// <summary>
    /// Gets or sets the key stores the provider reaches, each under the name that its keys' identifiers carry as
    /// <c>&lt;store&gt;/&lt;key&gt;</c>, such as <c>tpm</c>. A store's name is lowercase letters and digits in groups
    /// separated by single hyphens. At least one store is required.
    /// </summary>
    public Dictionary<string, KeyRingStoreOptions> Stores { get; set; } = [];
}
