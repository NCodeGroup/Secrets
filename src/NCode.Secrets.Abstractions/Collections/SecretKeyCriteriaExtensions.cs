// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Secrets.Keys;

namespace NCode.Secrets.Collections;

/// <summary>
/// Provides the one rule that decides whether a <see cref="SecretKey"/> meets a <see cref="SecretKeyCriteria"/>.
/// </summary>
/// <seealso href="/concepts/collections/"/>
// See ADR-1595 decision 2 and ADR-1721 decision 1.
[PublicAPI]
public static class SecretKeyCriteriaExtensions
{
    /// <param name="secretKey">The <see cref="SecretKey"/> to judge.</param>
    extension(SecretKey secretKey)
    {
        /// <summary>
        /// Determines whether the key meets every criterion that <paramref name="criteria"/> sets.
        /// </summary>
        /// <param name="criteria">The criteria the key must meet.</param>
        /// <returns><c>true</c> when the key meets every criterion; otherwise, <c>false</c>.</returns>
        /// <exception cref="ArgumentNullException">The key is <c>null</c>.</exception>
        public bool Matches(SecretKeyCriteria criteria)
        {
            ArgumentNullException.ThrowIfNull(secretKey);

            var metadata = secretKey.Metadata;
            return IsSame(criteria.KeyId, secretKey.KeyId)
                && IsSame(criteria.KeyType, secretKey.KeyType)
                && IsSameOrAny(criteria.Use, metadata.Use)
                && IsSameOrAny(criteria.Algorithm, metadata.Algorithm)
                && (!criteria.RequirePrivateKey || HoldsPrivateHalf(secretKey));
        }
    }

    /// <summary>
    /// Determines whether a key's value meets a criterion that the key must hold: an unset criterion matches any
    /// value, and a set one matches only the same value, compared ordinally, never an unset value.
    /// </summary>
    /// <param name="wanted">The criterion's value, or <c>null</c> when the criterion is unset.</param>
    /// <param name="actual">The key's value, or <c>null</c> when the key has none.</param>
    /// <returns><c>true</c> when the value meets the criterion; otherwise, <c>false</c>.</returns>
    private static bool IsSame(string? wanted, string? actual) =>
        wanted is null || string.Equals(wanted, actual, StringComparison.Ordinal);

    /// <summary>
    /// Determines whether a key's value meets a criterion that an unset value on the key allows: an unset criterion
    /// or an unset value matches, and otherwise the two values must be the same, compared ordinally (RFC 7517 §4.2
    /// and §4.4).
    /// </summary>
    /// <param name="wanted">The criterion's value, or <c>null</c> when the criterion is unset.</param>
    /// <param name="actual">The key's value, or <c>null</c> when the key leaves it unset.</param>
    /// <returns><c>true</c> when the value meets the criterion; otherwise, <c>false</c>.</returns>
    private static bool IsSameOrAny(string? wanted, string? actual) =>
        wanted is null || actual is null || string.Equals(wanted, actual, StringComparison.Ordinal);

    /// <summary>
    /// Determines whether a key can use its private half: a symmetric key always can, a remote key can through its
    /// key management service, and an asymmetric key can when it holds its private half in this process.
    /// </summary>
    /// <param name="secretKey">The key to judge.</param>
    /// <returns><c>true</c> when the key can use its private half; otherwise, <c>false</c>.</returns>
    private static bool HoldsPrivateHalf(SecretKey secretKey) =>
        secretKey switch
        {
            SymmetricSecretKey => true,
            IRemoteSecretKey => true,
            AsymmetricSecretKey asymmetricSecretKey => asymmetricSecretKey.HasPrivateKey,
            _ => false,
        };
}
