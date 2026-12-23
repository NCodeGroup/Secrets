// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using JetBrains.Annotations;

namespace NCode.Secrets.KeyTypes;

/// <summary>
/// Provides the single, discoverable source of truth for the elliptic curves NCode.Secrets supports — used by key
/// generation (to resolve a requested curve) and to name a key's <c>JWK</c> <c>crv</c>. A curve absent from the
/// catalog can't be generated, and a key on it has no curve name. Applications extend the set by registering
/// additional <see cref="EccCurveSpecification"/> services.
/// </summary>
/// <seealso href="/concepts/key-types/"/>
// See NCodeGroup/Jose ADR-1068.
[PublicAPI]
public interface IEccCurveCatalog
{
    /// <summary>
    /// Gets all supported elliptic curves.
    /// </summary>
    IReadOnlyCollection<EccCurveSpecification> Curves { get; }

    /// <summary>
    /// Looks up a curve by its <c>JWK</c> <c>crv</c> name.
    /// </summary>
    /// <param name="curveName">The curve's <c>JWK</c> <c>crv</c> name.</param>
    /// <param name="specification">When this method returns <c>true</c>, the curve with that name.</param>
    /// <returns><c>true</c> when the catalog has a curve with that name; otherwise <c>false</c>.</returns>
    bool TryGetByName(
        string curveName,
        [NotNullWhen(true)] out EccCurveSpecification? specification
    );

    /// <summary>
    /// Gets the curves whose keys are the specified size, in bits, in the order they are registered with the built-in
    /// curves first, or an empty list when no curve has the size. Two curves can share a size, so a size selects a
    /// curve only when it is the one curve of that size.
    /// </summary>
    /// <param name="curveSizeBits">The size of the curves' keys, in bits.</param>
    /// <returns>The curves of that size.</returns>
    IReadOnlyList<EccCurveSpecification> GetByCurveSizeBits(int curveSizeBits);

    /// <summary>
    /// Looks up the curve that matches the specified <see cref="ECCurve"/> (by named-curve OID), used to name a
    /// deserialized key's <c>crv</c> unambiguously even when two curves share a size.
    /// </summary>
    /// <param name="curve">The curve to look up.</param>
    /// <param name="specification">When this method returns <c>true</c>, the matching curve.</param>
    /// <returns><c>true</c> when the catalog has a curve with that named-curve OID; otherwise <c>false</c>.</returns>
    bool TryGetByCurve(ECCurve curve, [NotNullWhen(true)] out EccCurveSpecification? specification);
}
