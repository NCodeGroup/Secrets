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
/// <seealso href="/concepts/collections/"/>
// See ADR-1595 decision 3, ADR-1579 and ADR-1721 decision 1.
[PublicAPI]
public static class SecretKeyCollectionExtensions
{
    /// <summary>
    /// Gets the empty list that every choice that matches no key returns.
    /// </summary>
    private static IReadOnlyList<SecretKey> NoKeys { get; } = [];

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
            Collect(secretKeys, criteria, now: default, static (_, _) => true) ?? NoKeys;

        /// <summary>
        /// Gets the keys that meet <paramref name="criteria"/> and are in their active window at
        /// <paramref name="now"/>, so they sign or encrypt, in their order in the sequence.
        /// </summary>
        /// <param name="criteria">The criteria each key must meet.</param>
        /// <param name="now">The instant to judge each key at.</param>
        /// <returns>The active keys that meet the criteria.</returns>
        /// <exception cref="ArgumentNullException">The sequence is <c>null</c>.</exception>
        public IReadOnlyList<SecretKey> GetActive(SecretKeyCriteria criteria, DateTimeOffset now) =>
            Collect(secretKeys, criteria, now, IsActive) ?? NoKeys;

        /// <summary>
        /// Gets the keys that meet <paramref name="criteria"/> and have not expired at <paramref name="now"/>, so they
        /// verify, decrypt and are published, in their order in the sequence.
        /// </summary>
        /// <param name="criteria">The criteria each key must meet.</param>
        /// <param name="now">The instant to judge each key at.</param>
        /// <returns>The valid keys that meet the criteria.</returns>
        /// <exception cref="ArgumentNullException">The sequence is <c>null</c>.</exception>
        public IReadOnlyList<SecretKey> GetValid(SecretKeyCriteria criteria, DateTimeOffset now) =>
            Collect(secretKeys, criteria, now, IsValid) ?? NoKeys;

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
            ArgumentNullException.ThrowIfNull(secretKeys);

            secretKey = null;
            var currentActivation = DateTimeOffset.MinValue;
            foreach (var candidate in secretKeys)
            {
                if (!candidate.Matches(criteria) || !IsActive(candidate.Metadata, now))
                    continue;

                var activation = candidate.Metadata.ActivatesWhen ?? DateTimeOffset.MinValue;
                if (secretKey is not null && activation <= currentActivation)
                    continue;

                secretKey = candidate;
                currentActivation = activation;
            }

            return secretKey is not null;
        }
    }

    /// <summary>
    /// Determines whether a key is in its active window at <paramref name="now"/>, so it signs or encrypts.
    /// </summary>
    /// <param name="metadata">The key's metadata.</param>
    /// <param name="now">The instant to judge the key at.</param>
    /// <returns><c>true</c> when the key is active; otherwise, <c>false</c>.</returns>
    private static bool IsActive(KeyMetadata metadata, DateTimeOffset now) =>
        metadata.IsActive(now);

    /// <summary>
    /// Determines whether a key has not expired at <paramref name="now"/>, so it verifies, decrypts and is published.
    /// </summary>
    /// <param name="metadata">The key's metadata.</param>
    /// <param name="now">The instant to judge the key at.</param>
    /// <returns><c>true</c> when the key has not expired; otherwise, <c>false</c>.</returns>
    private static bool IsValid(KeyMetadata metadata, DateTimeOffset now) =>
        !metadata.IsExpired(now);

    /// <summary>
    /// Collects the keys of <paramref name="secretKeys"/> that meet <paramref name="criteria"/> and whose metadata
    /// <paramref name="isInWindow"/> accepts at <paramref name="now"/>, in their order in the sequence. The list is
    /// made at the first match.
    /// </summary>
    /// <param name="secretKeys">The keys to choose from.</param>
    /// <param name="criteria">The criteria each key must meet.</param>
    /// <param name="now">The instant to judge each key at.</param>
    /// <param name="isInWindow">Decides whether a key's lifecycle admits it at <paramref name="now"/>.</param>
    /// <returns>The keys that meet the criteria and are in the window, or <c>null</c> when no key does.</returns>
    /// <exception cref="ArgumentNullException">The sequence is <c>null</c>.</exception>
    private static List<SecretKey>? Collect(
        IEnumerable<SecretKey> secretKeys,
        SecretKeyCriteria criteria,
        DateTimeOffset now,
        Func<KeyMetadata, DateTimeOffset, bool> isInWindow
    )
    {
        ArgumentNullException.ThrowIfNull(secretKeys);

        List<SecretKey>? matches = null;
        foreach (var secretKey in secretKeys)
        {
            if (secretKey.Matches(criteria) && isInWindow(secretKey.Metadata, now))
                (matches ??= []).Add(secretKey);
        }

        return matches;
    }
}
