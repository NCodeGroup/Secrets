// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections;
using System.Diagnostics.CodeAnalysis;
using NCode.Secrets.Keys;

namespace NCode.Secrets.Collections;

/// <summary>
/// Provides a default implementation for the <see cref="ISecretKeyCollection"/> interface. The collection is sorted
/// descending by the <see cref="KeyMetadata.ExpiresWhen"/> property.
/// </summary>
/// <param name="items">A collection of <see cref="SecretKey"/> items.</param>
internal class DefaultSecretKeyCollection(IEnumerable<SecretKey> items) : ISecretKeyCollection
{
    /// <summary>
    /// Gets the secret keys of the collection, sorted descending by their <see cref="KeyMetadata.ExpiresWhen"/>
    /// values.
    /// </summary>
    private List<SecretKey> SecretKeys { get; } =
        items.Order(SecretKeyExpiresWhenComparer.Singleton).ToList();

    /// <summary>
    /// Gets or sets the lookup of secret keys by their key identifiers, or <see langword="null"/> until the first
    /// lookup by key identifier builds it.
    /// </summary>
    private Dictionary<string, SecretKey>? SecretKeysByKeyIdOrNull { get; set; }

    /// <summary>
    /// Gets the lookup of secret keys by their key identifiers, building it on first use.
    /// </summary>
    private Dictionary<string, SecretKey> SecretKeysByKeyId =>
        SecretKeysByKeyIdOrNull ??= LoadSecretKeysByKeyId();

    /// <inheritdoc />
    public int Count => SecretKeys.Count;

    /// <summary>
    /// Builds the lookup of secret keys by their key identifiers. Keys without a key identifier are left out, and when
    /// several keys share a key identifier, the first of them in the collection's order is kept.
    /// </summary>
    /// <returns>The dictionary of secret keys, keyed by their ordinal key identifiers.</returns>
    private Dictionary<string, SecretKey> LoadSecretKeysByKeyId()
    {
        var dictionary = new Dictionary<string, SecretKey>(
            SecretKeys.Count,
            StringComparer.Ordinal
        );

        foreach (var secretKey in SecretKeys)
        {
            var keyId = secretKey.KeyId;
            if (string.IsNullOrEmpty(keyId))
                continue;
            dictionary.TryAdd(keyId, secretKey);
        }

        return dictionary;
    }

    /// <inheritdoc />
    public bool TryGetByKeyId(string keyId, [MaybeNullWhen(false)] out SecretKey secretKey) =>
        SecretKeysByKeyId.TryGetValue(keyId, out secretKey);

    /// <inheritdoc />
    public IEnumerator<SecretKey> GetEnumerator() => SecretKeys.GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
}
