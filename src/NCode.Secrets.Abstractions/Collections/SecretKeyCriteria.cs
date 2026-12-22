// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Secrets.Keys;

namespace NCode.Secrets.Collections;

/// <summary>
/// Describes which secret keys a caller wants, such as the keys that sign with one algorithm. Every criterion is
/// optional, and the default instance matches every key.
/// </summary>
/// <remarks>
/// Values compare ordinally. A key whose <see cref="KeyMetadata.Use"/> or <see cref="KeyMetadata.Algorithm"/> is
/// <c>null</c> may be used with any compatible use or algorithm (RFC 7517 §4.2 and §4.4), so it matches any requested
/// <see cref="Use"/> or <see cref="Algorithm"/>.
/// </remarks>
/// <seealso href="/concepts/collections/"/>
// See ADR-1595 decision 2.
[PublicAPI]
public readonly record struct SecretKeyCriteria
{
    /// <summary>
    /// Gets the <c>Key ID (kid)</c> a key must have, or <c>null</c> for any key.
    /// </summary>
    public string? KeyId { get; init; }

    /// <summary>
    /// Gets the key type a key must be, such as <see cref="SecretKeyTypes.Rsa"/>, or <c>null</c> for any type.
    /// </summary>
    public string? KeyType { get; init; }

    /// <summary>
    /// Gets the use a key must allow, such as <see cref="SecretKeyUses.Signature"/>, or <c>null</c> for any use.
    /// </summary>
    public string? Use { get; init; }

    /// <summary>
    /// Gets the algorithm a key must allow, such as <c>ES256</c>, or <c>null</c> for any algorithm.
    /// </summary>
    public string? Algorithm { get; init; }

    /// <summary>
    /// Gets a value indicating whether a key must be able to sign, decrypt, agree keys or decapsulate: a symmetric key,
    /// an asymmetric key whose <see cref="AsymmetricSecretKey.HasPrivateKey"/> is <c>true</c>, or a remote key
    /// (<see cref="IRemoteSecretKey"/>), whose key management service holds its private half.
    /// </summary>
    public bool RequirePrivateKey { get; init; }
}
