// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using JetBrains.Annotations;
using NCode.Buffers;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Secrets.KeyTypes;

/// <summary>
/// Provides an extension method that generates a <see cref="SecretKey"/> in one call through a key type's
/// <see cref="ISecretKeyTypeDescriptor"/>: the descriptor validates the parameters, generates the key material, and
/// deserializes it into a key whose private material stays protected in memory.
/// </summary>
/// <seealso href="/guides/generate-a-key/"/>
// See ADR-1595 decision 5.
[PublicAPI]
public static class SecretKeyGenerationExtensions
{
    /// <param name="descriptor">The descriptor of the key type to generate.</param>
    extension(ISecretKeyTypeDescriptor descriptor)
    {
        /// <summary>
        /// Generates a new key of the descriptor's key type.
        /// </summary>
        /// <param name="metadata">The <see cref="KeyMetadata"/> for the new key.</param>
        /// <param name="parameters">The requested generation parameters.</param>
        /// <returns>The new key.</returns>
        /// <exception cref="ArgumentNullException">The descriptor or the parameters are <c>null</c>.</exception>
        /// <exception cref="ArgumentException">The descriptor's
        /// <see cref="ISecretKeyTypeDescriptor.ValidateGeneration"/> refuses the parameters; the message is its
        /// reason.</exception>
        public SecretKey GenerateKey(KeyMetadata metadata, SecretKeyGenerationParameters parameters)
        {
            ArgumentNullException.ThrowIfNull(descriptor);
            ArgumentNullException.ThrowIfNull(parameters);

            var reason = descriptor.ValidateGeneration(parameters);
            if (reason is not null)
                throw new ArgumentException(reason, nameof(parameters));

            using var keyMaterial = BufferFactory.CreateContiguousBufferWriter(isSensitive: true);
            IBufferWriter<byte> keyMaterialWriter = keyMaterial;
            using var generated = descriptor.GenerateKeyMaterial(parameters, ref keyMaterialWriter);
            return descriptor.DeserializeKeyMaterial(
                metadata,
                generated.SecretEncoding,
                keyMaterial.WrittenSpan
            );
        }
    }
}
