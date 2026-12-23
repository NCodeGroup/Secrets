// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Secrets.Keys;

namespace NCode.Secrets;

/// <summary>
/// Contains constants for the <see cref="KeyMetadata.Use"/> property. Its values are the JSON Web Key <c>use</c> values
/// of RFC 7517 §4.2.
/// </summary>
/// <seealso href="/concepts/keys/"/>
[PublicAPI]
public static class SecretKeyUses
{
    /// <summary>
    /// Contains the constant value for the <see cref="KeyMetadata.Use"/> property when the key is intended for digital
    /// signatures.
    /// </summary>
    public const string Signature = "sig";

    /// <summary>
    /// Contains the constant value for the <see cref="KeyMetadata.Use"/> property when the key is intended for
    /// encryption.
    /// </summary>
    public const string Encryption = "enc";
}
