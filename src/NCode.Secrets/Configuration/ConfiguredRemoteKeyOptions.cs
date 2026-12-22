// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Secrets.Configuration;

/// <summary>
/// Holds a configured entry's reference to a key that a key management service holds, and the key type, size and curve
/// that choose its provider's row with the entry's <c>alg</c>.
/// </summary>
/// <seealso href="/guides/load-keys-from-configuration/"/>
// See ADR-1598.
[PublicAPI]
public sealed class ConfiguredRemoteKeyOptions
{
    /// <summary>
    /// Gets or sets the provider's name and the key's identifier in the service separated by a colon, such as
    /// <c>aws-kms:arn:aws:kms:us-west-2:111122223333:key/1234abcd</c>.
    /// </summary>
    public string? Reference { get; set; }

    /// <summary>
    /// Gets or sets the key's type, <c>rsa</c> or <c>ecc</c>.
    /// </summary>
    public string? KeyType { get; set; }

    /// <summary>
    /// Gets or sets the key's size in bits.
    /// </summary>
    public int KeySizeBits { get; set; }

    /// <summary>
    /// Gets or sets an elliptic-curve key's curve, such as <c>P-256</c>.
    /// </summary>
    public string? Curve { get; set; }
}
