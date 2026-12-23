// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Secrets.KeyRing.Options;

/// <summary>
/// Contains the options for one key store of the key ring remote key provider: a Windows CNG key storage provider or
/// an OpenSSL provider, such as a TPM's or a hardware security module's.
/// </summary>
/// <seealso href="/guides/use-a-key-ring/"/>
// See ADR-1710 decision 8.
[PublicAPI]
public sealed class KeyRingStoreOptions
{
    /// <summary>
    /// The placeholder in a key URI template that the key's percent-encoded name replaces.
    /// </summary>
    internal const string KeyPlaceholder = "{key}";

    /// <summary>
    /// Gets or sets the name of the provider that holds the keys: the CNG key storage provider on Windows, such as
    /// <c>Microsoft Platform Crypto Provider</c>, or the OpenSSL provider on Linux, such as <c>pkcs11</c>. It is
    /// required.
    /// </summary>
    public string? Provider { get; set; }

    /// <summary>
    /// Gets or sets the OpenSSL provider's URI for a key, with one <c>{key}</c> that the key's name replaces as one
    /// percent-encoded component, such as <c>handle:{key}</c>. It is required on Linux and refused on Windows, where
    /// the key's name is its CNG name. It never holds <c>pin-value</c>: a PIN comes from <c>pin-source</c> or the
    /// provider's own login.
    /// </summary>
    public string? KeyUriTemplate { get; set; }

    /// <summary>
    /// Gets or sets the URI of a key's public half, with one <c>{key}</c> as <see cref="KeyUriTemplate"/> has, for an
    /// OpenSSL provider whose private-key object doesn't export its public half. It is optional, and refused on
    /// Windows.
    /// </summary>
    public string? PublicKeyUriTemplate { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the keys are in the machine's key store rather than the current
    /// user's, for a Windows key storage provider. It is refused on Linux.
    /// </summary>
    public bool MachineKey { get; set; }

    /// <summary>
    /// Gets or sets the number of calls that the provider makes to the store at once, since a TPM runs one command at
    /// a time and a hardware security module limits its sessions. It must be at least 1. The default is 1.
    /// </summary>
    public int MaxConcurrency { get; set; } = 1;
}
