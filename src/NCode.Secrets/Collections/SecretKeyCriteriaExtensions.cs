// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Secrets.Keys;

namespace NCode.Secrets.Collections;

/// <summary>
/// Provides the one rule that decides whether a <see cref="SecretKey"/> meets a <see cref="SecretKeyCriteria"/>.
/// </summary>
// See ADR-1595 decision 2.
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
            return IsSameOrUnset(criteria.KeyId, secretKey.KeyId, unsetMatchesAny: false)
                && IsSameOrUnset(criteria.KeyType, secretKey.KeyType, unsetMatchesAny: false)
                && IsSameOrUnset(criteria.Use, metadata.Use, unsetMatchesAny: true)
                && IsSameOrUnset(criteria.Algorithm, metadata.Algorithm, unsetMatchesAny: true)
                && (!criteria.RequirePrivateKey || HoldsPrivateHalf(secretKey));
        }
    }

    private static bool IsSameOrUnset(string? wanted, string? actual, bool unsetMatchesAny) =>
        wanted is null
        || (
            actual is null
                ? unsetMatchesAny
                : string.Equals(wanted, actual, StringComparison.Ordinal)
        );

    private static bool HoldsPrivateHalf(SecretKey secretKey) =>
        secretKey switch
        {
            SymmetricSecretKey => true,
            IRemoteSecretKey => true,
            AsymmetricSecretKey asymmetricSecretKey => asymmetricSecretKey.HasPrivateKey,
            _ => false,
        };
}
