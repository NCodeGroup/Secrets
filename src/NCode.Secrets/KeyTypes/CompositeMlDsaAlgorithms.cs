// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NCode.Secrets.KeyMaterial;

namespace NCode.Secrets.KeyTypes;

// .NET 10's CompositeMLDsa and CompositeMLDsaAlgorithm types are [Experimental] (SYSLIB5006) as a whole, but RFC 10073
// fixes the combinations and their PKCS#8 and SubjectPublicKeyInfo encodings (ADR-1605 decision 8). The type names them
// throughout, so the suppression spans the type and ends after it; remove it once .NET drops the attribute.
#pragma warning disable SYSLIB5006

/// <summary>
/// The closed catalog of composite ML-DSA (RFC 10073) combinations supported by the <c>composite-ml-dsa</c> secret-key
/// type: the eighteen combinations of <c>ML-DSA</c> with <c>RSA</c>, <c>ECDSA</c> or <c>EdDSA</c>, each named by its BCL
/// <see cref="CompositeMLDsaAlgorithm.Name"/> (for example <c>MLDSA65-ECDSA-P256-SHA512</c>) and identified by its
/// object identifier. The catalog also holds the one check that the platform supports a combination.
/// </summary>
// See ADR-1605.
internal static class CompositeMlDsaAlgorithms
{
    /// <summary>
    /// Gets the catalog: each combination with its object identifier (RFC 10073) and its <c>ML-DSA</c> component's
    /// parameter set, in the order of their object identifiers.
    /// </summary>
    private static (
        CompositeMLDsaAlgorithm Algorithm,
        string Oid,
        MLDsaAlgorithm MLDsa
    )[] Entries { get; } =
    [
        (
            CompositeMLDsaAlgorithm.MLDsa44WithRSA2048Pss,
            "1.3.6.1.5.5.7.6.37",
            MLDsaAlgorithm.MLDsa44
        ),
        (
            CompositeMLDsaAlgorithm.MLDsa44WithRSA2048Pkcs15,
            "1.3.6.1.5.5.7.6.38",
            MLDsaAlgorithm.MLDsa44
        ),
        (CompositeMLDsaAlgorithm.MLDsa44WithEd25519, "1.3.6.1.5.5.7.6.39", MLDsaAlgorithm.MLDsa44),
        (
            CompositeMLDsaAlgorithm.MLDsa44WithECDsaP256,
            "1.3.6.1.5.5.7.6.40",
            MLDsaAlgorithm.MLDsa44
        ),
        (
            CompositeMLDsaAlgorithm.MLDsa65WithRSA3072Pss,
            "1.3.6.1.5.5.7.6.41",
            MLDsaAlgorithm.MLDsa65
        ),
        (
            CompositeMLDsaAlgorithm.MLDsa65WithRSA3072Pkcs15,
            "1.3.6.1.5.5.7.6.42",
            MLDsaAlgorithm.MLDsa65
        ),
        (
            CompositeMLDsaAlgorithm.MLDsa65WithRSA4096Pss,
            "1.3.6.1.5.5.7.6.43",
            MLDsaAlgorithm.MLDsa65
        ),
        (
            CompositeMLDsaAlgorithm.MLDsa65WithRSA4096Pkcs15,
            "1.3.6.1.5.5.7.6.44",
            MLDsaAlgorithm.MLDsa65
        ),
        (
            CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256,
            "1.3.6.1.5.5.7.6.45",
            MLDsaAlgorithm.MLDsa65
        ),
        (
            CompositeMLDsaAlgorithm.MLDsa65WithECDsaP384,
            "1.3.6.1.5.5.7.6.46",
            MLDsaAlgorithm.MLDsa65
        ),
        (
            CompositeMLDsaAlgorithm.MLDsa65WithECDsaBrainpoolP256r1,
            "1.3.6.1.5.5.7.6.47",
            MLDsaAlgorithm.MLDsa65
        ),
        (CompositeMLDsaAlgorithm.MLDsa65WithEd25519, "1.3.6.1.5.5.7.6.48", MLDsaAlgorithm.MLDsa65),
        (
            CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384,
            "1.3.6.1.5.5.7.6.49",
            MLDsaAlgorithm.MLDsa87
        ),
        (
            CompositeMLDsaAlgorithm.MLDsa87WithECDsaBrainpoolP384r1,
            "1.3.6.1.5.5.7.6.50",
            MLDsaAlgorithm.MLDsa87
        ),
        (CompositeMLDsaAlgorithm.MLDsa87WithEd448, "1.3.6.1.5.5.7.6.51", MLDsaAlgorithm.MLDsa87),
        (
            CompositeMLDsaAlgorithm.MLDsa87WithRSA3072Pss,
            "1.3.6.1.5.5.7.6.52",
            MLDsaAlgorithm.MLDsa87
        ),
        (
            CompositeMLDsaAlgorithm.MLDsa87WithRSA4096Pss,
            "1.3.6.1.5.5.7.6.53",
            MLDsaAlgorithm.MLDsa87
        ),
        (
            CompositeMLDsaAlgorithm.MLDsa87WithECDsaP521,
            "1.3.6.1.5.5.7.6.54",
            MLDsaAlgorithm.MLDsa87
        ),
    ];

    /// <summary>
    /// Resolves a combination by its name (for example <c>MLDSA65-ECDSA-P256-SHA512</c>).
    /// </summary>
    /// <param name="name">The combination name to look up, compared case-sensitively.</param>
    /// <param name="algorithm">The matching combination when found; otherwise <see langword="null"/>.</param>
    /// <returns>
    /// <see langword="true"/> when <paramref name="name"/> names a supported combination; otherwise
    /// <see langword="false"/>.
    /// </returns>
    public static bool TryGetByName(
        string? name,
        [NotNullWhen(true)] out CompositeMLDsaAlgorithm? algorithm
    )
    {
        foreach (var entry in Entries)
        {
            if (string.Equals(entry.Algorithm.Name, name, StringComparison.Ordinal))
            {
                algorithm = entry.Algorithm;
                return true;
            }
        }

        algorithm = null;
        return false;
    }

    /// <summary>
    /// Resolves a combination by its object identifier (for example <c>1.3.6.1.5.5.7.6.45</c>).
    /// </summary>
    /// <param name="oid">The object identifier to look up, in dotted-decimal form, compared case-sensitively.</param>
    /// <param name="algorithm">The matching combination when found; otherwise <see langword="null"/>.</param>
    /// <returns>
    /// <see langword="true"/> when <paramref name="oid"/> identifies a supported combination; otherwise
    /// <see langword="false"/>.
    /// </returns>
    public static bool TryGetByOid(
        string? oid,
        [NotNullWhen(true)] out CompositeMLDsaAlgorithm? algorithm
    )
    {
        foreach (var entry in Entries)
        {
            if (string.Equals(entry.Oid, oid, StringComparison.Ordinal))
            {
                algorithm = entry.Algorithm;
                return true;
            }
        }

        algorithm = null;
        return false;
    }

    /// <summary>
    /// Gets the size of a combination's <c>ML-DSA</c> public key, in bits, which is the size the key model reports for
    /// the combination.
    /// </summary>
    /// <param name="algorithm">The combination.</param>
    /// <returns>The <c>ML-DSA</c> public key's size, in bits.</returns>
    /// <exception cref="ArgumentOutOfRangeException">The combination is not in the catalog.</exception>
    // See ADR-1605 decision 4.
    public static int GetKeySizeBits(CompositeMLDsaAlgorithm algorithm)
    {
        foreach (var entry in Entries)
        {
            if (entry.Algorithm == algorithm)
                return entry.MLDsa.PublicKeySizeInBytes * 8;
        }

        throw new ArgumentOutOfRangeException(
            nameof(algorithm),
            algorithm.Name,
            "The composite ML-DSA combination is not in the catalog."
        );
    }

    /// <summary>
    /// Throws when the platform's cryptography lacks a combination, so that every place that generates, reads or imports
    /// a composite key refuses the same way.
    /// </summary>
    /// <param name="algorithm">The combination.</param>
    /// <exception cref="PlatformNotSupportedException">The platform does not support the combination.</exception>
    // See ADR-1605 decision 7.
    public static void ThrowIfNotSupported(CompositeMLDsaAlgorithm algorithm)
    {
        if (!CompositeMLDsa.IsAlgorithmSupported(algorithm))
        {
            throw new PlatformNotSupportedException(
                $"The platform does not support the composite ML-DSA combination '{algorithm.Name}'."
            );
        }
    }

    /// <summary>
    /// Reads the combination of a composite <c>PKCS#8</c> private key from its algorithm identifier.
    /// </summary>
    /// <param name="pkcs8">The private key using <c>PKCS#8</c> encoding.</param>
    /// <returns>The key's combination, which the platform supports.</returns>
    /// <exception cref="CryptographicException">
    /// The bytes are not a valid encoding, or the key's algorithm is not a composite ML-DSA combination.
    /// </exception>
    /// <exception cref="PlatformNotSupportedException">The platform does not support the key's combination.</exception>
    public static CompositeMLDsaAlgorithm ReadPkcs8(ReadOnlySpan<byte> pkcs8)
    {
        var oid = Pkcs8AlgorithmIdentifier.Read(pkcs8);
        return Resolve(oid);
    }

    /// <summary>
    /// Reads the combination of a composite <c>SubjectPublicKeyInfo</c> from its algorithm identifier.
    /// </summary>
    /// <param name="subjectPublicKeyInfo">The public key using <c>SubjectPublicKeyInfo</c> encoding.</param>
    /// <returns>The key's combination, which the platform supports.</returns>
    /// <exception cref="CryptographicException">
    /// The bytes are not a valid encoding, or the key's algorithm is not a composite ML-DSA combination.
    /// </exception>
    /// <exception cref="PlatformNotSupportedException">The platform does not support the key's combination.</exception>
    public static CompositeMLDsaAlgorithm ReadSubjectPublicKeyInfo(
        ReadOnlySpan<byte> subjectPublicKeyInfo
    )
    {
        var publicKey = PublicKey.CreateFromSubjectPublicKeyInfo(subjectPublicKeyInfo, out _);
        return Resolve(publicKey.Oid.Value);
    }

    /// <summary>
    /// Resolves the combination that an algorithm identifier's object identifier names, and checks that the platform
    /// supports it.
    /// </summary>
    /// <param name="oid">The object identifier, in dotted-decimal form.</param>
    /// <returns>The combination, which the platform supports.</returns>
    /// <exception cref="CryptographicException">The object identifier names no composite ML-DSA combination.</exception>
    /// <exception cref="PlatformNotSupportedException">The platform does not support the combination.</exception>
    private static CompositeMLDsaAlgorithm Resolve(string? oid)
    {
        if (!TryGetByOid(oid, out var algorithm))
        {
            throw new CryptographicException(
                $"The key's algorithm '{oid}' is not a composite ML-DSA combination."
            );
        }

        ThrowIfNotSupported(algorithm);
        return algorithm;
    }
}
#pragma warning restore SYSLIB5006
