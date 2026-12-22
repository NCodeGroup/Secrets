// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Secrets.KeyTypes;

/// <summary>
/// Provides an extension method that generates a <see cref="SecretKey"/> of a registered key type in one call, through
/// the key type's descriptor in an <see cref="ISecretKeyTypeCatalog"/>.
/// </summary>
/// <seealso href="/guides/generate-a-key/"/>
// See ADR-1595 decision 5.
[PublicAPI]
public static class SecretKeyTypeCatalogExtensions
{
    /// <param name="catalog">The catalog of the registered key types.</param>
    extension(ISecretKeyTypeCatalog catalog)
    {
        /// <summary>
        /// Generates a new key of the registered key type <paramref name="keyType"/>.
        /// </summary>
        /// <param name="keyType">The key type to generate, such as <see cref="SecretKeyTypes.Rsa"/>.</param>
        /// <param name="metadata">The <see cref="KeyMetadata"/> for the new key.</param>
        /// <param name="parameters">The requested generation parameters.</param>
        /// <returns>The new key.</returns>
        /// <exception cref="ArgumentNullException">The catalog, the key type or the parameters are
        /// <c>null</c>.</exception>
        /// <exception cref="ArgumentException">No descriptor is registered for the key type, or its descriptor refuses
        /// the parameters.</exception>
        public SecretKey GenerateKey(
            string keyType,
            KeyMetadata metadata,
            SecretKeyGenerationParameters parameters
        )
        {
            ArgumentNullException.ThrowIfNull(catalog);
            ArgumentNullException.ThrowIfNull(keyType);

            if (!catalog.TryGet(keyType, out var descriptor))
                throw new ArgumentException(
                    $"No key type '{keyType}' is registered in the key type catalog.",
                    nameof(keyType)
                );

            return descriptor.GenerateKey(metadata, parameters);
        }
    }
}
