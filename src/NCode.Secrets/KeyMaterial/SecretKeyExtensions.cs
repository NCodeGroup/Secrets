// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using JetBrains.Annotations;
using NCode.Secrets.Keys;

namespace NCode.Secrets.KeyMaterial;

/// <summary>
/// Provides extensions methods for the <see cref="SecretKey"/> abstraction.
/// </summary>
/// <seealso href="/concepts/keys/"/>
// See ADR-1603 decision 2.
// See ADR-1719 decision 2.
[PublicAPI]
public static class SecretKeyExtensions
{
    extension(SecretKey secretKey)
    {
        /// <summary>
        /// Validates the <see cref="SecretKey"/> is of the expected type and size.
        /// </summary>
        /// <param name="legalKeyBitSizes">Contains a collection of valid key sizes.</param>
        /// <typeparam name="T">The expected type of the secret key.</typeparam>
        /// <returns>The secret key as the expected type.</returns>
        [Obsolete(
            "Check a key's type and size with the key check of the algorithm library that declares the algorithm's sizes. The next major version of NCode.Secrets removes this member."
        )]
        public T Validate<T>(IEnumerable<KeySizes> legalKeyBitSizes)
            where T : SecretKey
        {
            ArgumentNullException.ThrowIfNull(secretKey);

            // CA2208 does not treat a C# 14 extension-block receiver as a parameter, but
            // `secretKey` is precisely the argument being validated, so naming it is correct.
#pragma warning disable CA2208
            if (secretKey is not T typedSecretKey)
            {
                var secretKeyType = secretKey.GetType();
                throw new ArgumentException(
                    $"The secret key was expected to be a type of '{typeof(T).FullName}', but '{secretKeyType.FullName}' was given instead.",
                    nameof(secretKey)
                );
            }

            if (!KeySizesUtility.IsLegalSize(legalKeyBitSizes, secretKey.KeySizeBits))
            {
                throw new ArgumentException(
                    "The secret key does not have a valid size for this cryptographic algorithm.",
                    nameof(secretKey)
                );
            }
#pragma warning restore CA2208

            return typedSecretKey;
        }
    }
}
