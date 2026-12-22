// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.KeyRing;

/// <summary>
/// Reads the identifier of a key that a key store of the operating system holds, <c>&lt;store&gt;/&lt;key&gt;</c>: the
/// name of a store in the options, then the key's own name. The provider reads no part of the identifier as a
/// provider name, a URI or a secret, so whoever can write a stored reference can pick only a store the operator
/// configured and a key's name in it.
/// </summary>
// See ADR-1710 decision 3.
internal static class KeyRingKeyId
{
    /// <summary>
    /// The character that ends the store's name.
    /// </summary>
    private const char Separator = '/';

    /// <summary>
    /// The longest name that a key may have.
    /// </summary>
    private const int MaxKeyNameLength = 256;

    /// <summary>
    /// Reads a key identifier, splitting it at the first <c>'/'</c>.
    /// </summary>
    /// <param name="keyId">The identifier to read.</param>
    /// <param name="storeName">When this method returns <see langword="true"/>, the name of the store; otherwise,
    /// an empty string.</param>
    /// <param name="keyName">When this method returns <see langword="true"/>, the key's own name; otherwise, an empty
    /// string.</param>
    /// <returns><see langword="true"/> if the identifier names a valid store and a valid key; otherwise,
    /// <see langword="false"/>.</returns>
    public static bool TryParse(string? keyId, out string storeName, out string keyName)
    {
        storeName = string.Empty;
        keyName = string.Empty;

        if (keyId is null)
        {
            return false;
        }

        var separator = keyId.IndexOf(Separator, StringComparison.Ordinal);
        if (separator < 0)
        {
            return false;
        }

        var store = keyId[..separator];
        if (!RemoteKeyReference.IsValidProviderName(store))
        {
            return false;
        }

        var key = keyId[(separator + 1)..];
        if (!IsValidKeyName(key))
        {
            return false;
        }

        storeName = store;
        keyName = key;
        return true;
    }

    /// <summary>
    /// Determines whether a key's own name may reach a key store: 1 to 256 characters, neither <c>.</c> nor <c>..</c>,
    /// and no control character, <c>'/'</c> or <c>'\'</c>.
    /// </summary>
    /// <param name="key">The key's name, the part of the identifier after the store's name.</param>
    /// <returns><see langword="true"/> if the name is valid; otherwise, <see langword="false"/>.</returns>
    private static bool IsValidKeyName(string key)
    {
        if (key.Length is 0 or > MaxKeyNameLength)
        {
            return false;
        }

        // The key's name becomes a CNG key name or one URI component, so neither a path of its own nor a control
        // character may reach the key store.
        if (key is "." or "..")
        {
            return false;
        }

        foreach (var character in key)
        {
            if (char.IsControl(character) || character is Separator or '\\')
            {
                return false;
            }
        }

        return true;
    }
}
