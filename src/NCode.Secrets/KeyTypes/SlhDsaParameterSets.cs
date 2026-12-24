// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using JetBrains.Annotations;

namespace NCode.Secrets.KeyTypes;

// .NET 10's SlhDsa and SlhDsaAlgorithm types are [Experimental] (SYSLIB5006) as a whole, but FIPS 205 fixes the
// algorithm and RFC 9909 its PKCS#8 and SubjectPublicKeyInfo encodings (ADR-1597). The type names them throughout, so
// the suppression spans the type and ends after it; remove it once .NET drops the attribute.
#pragma warning disable SYSLIB5006

/// <summary>
/// The closed catalog of SLH-DSA (FIPS 205) parameter sets supported by the <c>slh-dsa</c> secret-key type: the twelve
/// SHA2 and SHAKE parameter sets, each named by its BCL <see cref="SlhDsaAlgorithm.Name"/> (for example
/// <c>SLH-DSA-SHA2-128s</c>). Four parameter sets share each public-key size, so a parameter set is found by its name
/// alone.
/// </summary>
/// <seealso href="/concepts/post-quantum-keys/"/>
// See ADR-1597.
[PublicAPI]
public static class SlhDsaParameterSets
{
    /// <summary>
    /// Gets all supported SLH-DSA parameter sets.
    /// </summary>
    public static IReadOnlyList<SlhDsaAlgorithm> All { get; } =
    [
        SlhDsaAlgorithm.SlhDsaSha2_128s,
        SlhDsaAlgorithm.SlhDsaShake128s,
        SlhDsaAlgorithm.SlhDsaSha2_128f,
        SlhDsaAlgorithm.SlhDsaShake128f,
        SlhDsaAlgorithm.SlhDsaSha2_192s,
        SlhDsaAlgorithm.SlhDsaShake192s,
        SlhDsaAlgorithm.SlhDsaSha2_192f,
        SlhDsaAlgorithm.SlhDsaShake192f,
        SlhDsaAlgorithm.SlhDsaSha2_256s,
        SlhDsaAlgorithm.SlhDsaShake256s,
        SlhDsaAlgorithm.SlhDsaSha2_256f,
        SlhDsaAlgorithm.SlhDsaShake256f,
    ];

    /// <summary>
    /// Resolves a parameter set by its name (for example <c>SLH-DSA-SHA2-128s</c>).
    /// </summary>
    /// <param name="name">The parameter-set name to look up, compared case-sensitively.</param>
    /// <param name="algorithm">The matching parameter set when found; otherwise <see langword="null"/>.</param>
    /// <returns>
    /// <see langword="true"/> when <paramref name="name"/> names a supported parameter set; otherwise
    /// <see langword="false"/>.
    /// </returns>
    public static bool TryGetByName(
        string? name,
        [NotNullWhen(true)] out SlhDsaAlgorithm? algorithm
    )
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
}
#pragma warning restore SYSLIB5006
