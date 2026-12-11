// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;
using NCode.Secrets.Keys;

namespace NCode.Secrets.Collections;

/// <summary>
/// Provides extension methods that choose keys from a sequence of <see cref="SecretKey"/> instances, such as an
/// <see cref="ISecretKeyCollection"/>, by <see cref="SecretKeyCriteria"/> and by each key's lifecycle at an instant.
/// </summary>
// See ADR-1595 decision 3 and ADR-1579.
[PublicAPI]
public static class SecretKeyCollectionExtensions
{
    /// <param name="secretKeys">The keys to choose from, in the order to keep.</param>
    extension(IEnumerable<SecretKey> secretKeys)
    {
        /// <summary>
        /// Gets the keys that meet <paramref name="criteria"/>, in their order in the sequence.
        /// </summary>
        /// <param name="criteria">The criteria each key must meet.</param>
        /// <returns>The keys that meet the criteria.</returns>
        /// <exception cref="ArgumentNullException">The sequence is <c>null</c>.</exception>
        public IReadOnlyList<SecretKey> Match(SecretKeyCriteria criteria) =>
            Collect(secretKeys, criteria, static _ => true);

        /// <summary>
        /// Gets the keys that meet <paramref name="criteria"/> and are in their active window at
        /// <paramref name="now"/>, so they sign or encrypt, in their order in the sequence.
        /// </summary>
        /// <param name="criteria">The criteria each key must meet.</param>
        /// <param name="now">The instant to judge each key at.</param>
        /// <returns>The active keys that meet the criteria.</returns>
        /// <exception cref="ArgumentNullException">The sequence is <c>null</c>.</exception>
        public IReadOnlyList<SecretKey> GetActive(SecretKeyCriteria criteria, DateTimeOffset now) =>
            Collect(secretKeys, criteria, metadata => metadata.IsActive(now));

        /// <summary>
        /// Gets the keys that meet <paramref name="criteria"/> and have not expired at <paramref name="now"/>, so they
        /// verify, decrypt and are published, in their order in the sequence.
        /// </summary>
        /// <param name="criteria">The criteria each key must meet.</param>
        /// <param name="now">The instant to judge each key at.</param>
        /// <returns>The valid keys that meet the criteria.</returns>
        /// <exception cref="ArgumentNullException">The sequence is <c>null</c>.</exception>
        public IReadOnlyList<SecretKey> GetValid(SecretKeyCriteria criteria, DateTimeOffset now) =>
            Collect(secretKeys, criteria, metadata => !metadata.IsExpired(now));

        /// <summary>
        /// Gets the current key: of the keys that meet <paramref name="criteria"/> and are in their active window at
        /// <paramref name="now"/>, the one that activated last, where a key without an activation instant activated
        /// first. Of keys that activated at the same instant, the first in the sequence is current.
        /// </summary>
        /// <param name="criteria">The criteria the key must meet.</param>
        /// <param name="now">The instant to judge each key at.</param>
        /// <param name="secretKey">When this method returns <c>true</c>, the current key.</param>
        /// <returns><c>true</c> when a key meets the criteria and is active; otherwise, <c>false</c>.</returns>
        /// <exception cref="ArgumentNullException">The sequence is <c>null</c>.</exception>
        public bool TryGetCurrent(
            SecretKeyCriteria criteria,
            DateTimeOffset now,
            [NotNullWhen(true)] out SecretKey? secretKey
        )
        {
            secretKey = null;
            var currentActivation = DateTimeOffset.MinValue;
            foreach (var candidate in secretKeys.GetActive(criteria, now))
            {
                var activation = candidate.Metadata.ActivatesWhen ?? DateTimeOffset.MinValue;
                if (secretKey is not null && activation <= currentActivation)
                    continue;

                secretKey = candidate;
                currentActivation = activation;
            }

            return secretKey is not null;
        }
    }

    private static List<SecretKey> Collect(
        IEnumerable<SecretKey> secretKeys,
        SecretKeyCriteria criteria,
        Func<KeyMetadata, bool> isInWindow
    )
    {
        ArgumentNullException.ThrowIfNull(secretKeys);

        var matches = new List<SecretKey>();
        foreach (var secretKey in secretKeys)
        {
            if (secretKey.Matches(criteria) && isInWindow(secretKey.Metadata))
                matches.Add(secretKey);
        }

        return matches;
    }
}
