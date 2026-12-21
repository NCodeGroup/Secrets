// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Secrets.KeyRing.Options;

/// <summary>
/// Identifies the platform whose key stores the key ring remote key provider reaches.
/// </summary>
// See ADR-1710 decision 9.
internal enum KeyRingPlatform
{
    /// <summary>
    /// Windows, whose key stores are CNG key storage providers.
    /// </summary>
    Windows,

    /// <summary>
    /// Linux, whose key stores are OpenSSL providers.
    /// </summary>
    Linux,

    /// <summary>
    /// A platform that has no key store the provider reaches.
    /// </summary>
    Other,
}
