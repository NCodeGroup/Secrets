// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using JetBrains.Annotations;

namespace NCode.Secrets.KeyTypes;

/// <summary>
/// The closed catalog of ML-KEM (FIPS 203) parameter sets supported by the <c>ml-kem</c> secret-key type:
/// <c>ML-KEM-512</c>, <c>ML-KEM-768</c>, and <c>ML-KEM-1024</c>, each named by its BCL
/// <see cref="MLKemAlgorithm.Name"/>.
/// </summary>
/// <seealso href="/concepts/post-quantum-keys/"/>
// See ADR-1597.
[PublicAPI]
public static class MlKemParameterSets
{
    /// <summary>
    /// Gets all supported ML-KEM parameter sets.
    /// </summary>
    public static IReadOnlyList<MLKemAlgorithm> All { get; } =
    [MLKemAlgorithm.MLKem512, MLKemAlgorithm.MLKem768, MLKemAlgorithm.MLKem1024];

    /// <summary>
    /// Resolves a parameter set by its name (for example <c>ML-KEM-768</c>).
    /// </summary>
    /// <param name="name">The parameter-set name to look up, compared case-sensitively.</param>
    /// <param name="algorithm">The matching parameter set when found; otherwise <see langword="null"/>.</param>
    /// <returns>
    /// <see langword="true"/> when <paramref name="name"/> names a supported parameter set; otherwise
    /// <see langword="false"/>.
    /// </returns>
    public static bool TryGetByName(string? name, [NotNullWhen(true)] out MLKemAlgorithm? algorithm)
    {
        foreach (var candidate in All)
        {
            if (string.Equals(candidate.Name, name, StringComparison.Ordinal))
            {
                algorithm = candidate;
                return true;
            }
        }

        algorithm = null;
        return false;
    }

    /// <summary>
    /// Resolves a parameter set by its encapsulation-key size in bits.
    /// </summary>
    /// <param name="keySizeBits">The encapsulation-key size in bits to look up.</param>
    /// <param name="algorithm">The matching parameter set when found; otherwise <see langword="null"/>.</param>
    /// <returns>
    /// <see langword="true"/> when a supported parameter set has that encapsulation-key size; otherwise
    /// <see langword="false"/>.
    /// </returns>
    public static bool TryGetByKeySizeBits(
        int keySizeBits,
        [NotNullWhen(true)] out MLKemAlgorithm? algorithm
    )
    {
        foreach (var candidate in All)
        {
            if (candidate.EncapsulationKeySizeInBytes * 8 == keySizeBits)
            {
                algorithm = candidate;
                return true;
            }
        }

        algorithm = null;
        return false;
    }
}
