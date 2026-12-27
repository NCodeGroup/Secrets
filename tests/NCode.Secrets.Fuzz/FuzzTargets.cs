// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Diagnostics.CodeAnalysis;
using SharpFuzz;

namespace NCode.Secrets.Fuzz;

/// <summary>
/// Provides the fuzz targets by name, one per entry point that reads untrusted key material.
/// </summary>
// See ADR-1667 decision 2.
internal static class FuzzTargets
{
    /// <summary>
    /// Gets the targets by their names.
    /// </summary>
    private static FrozenDictionary<string, ReadOnlySpanAction> Targets { get; } =
        new Dictionary<string, ReadOnlySpanAction>(StringComparer.Ordinal)
        {
            ["certificate"] = FormatTargets.Certificate,
            ["composite-ml-dsa"] = KeyKindTargets.CompositeMlDsa,
            ["configuration"] = ConfigurationTarget.Run,
            ["ecc"] = KeyKindTargets.Ecc,
            ["ml-dsa"] = KeyKindTargets.MlDsa,
            ["ml-kem"] = KeyKindTargets.MlKem,
            ["pem"] = FormatTargets.Pem,
            ["pkcs12"] = FormatTargets.Pkcs12,
            ["pkcs8"] = FormatTargets.Pkcs8,
            ["public-key-pem"] = PublicKeyPemTarget.Run,
            ["remote"] = RemoteTarget.Run,
            ["remote-reference"] = RemoteReferenceTarget.Run,
            ["remote-result"] = RemoteResultTarget.Run,
            ["rsa"] = KeyKindTargets.Rsa,
            ["slh-dsa"] = KeyKindTargets.SlhDsa,
            ["spki"] = FormatTargets.Spki,
            ["symmetric"] = KeyKindTargets.Symmetric,
        }.ToFrozenDictionary(StringComparer.Ordinal);

    /// <summary>
    /// Gets the names of the targets, in ordinal order.
    /// </summary>
    public static IEnumerable<string> Names => Targets.Keys.Order(StringComparer.Ordinal);

    /// <summary>
    /// Gets the target that a name names.
    /// </summary>
    /// <param name="name">The target's name.</param>
    /// <param name="target">When this method returns <see langword="true"/>, the target.</param>
    /// <returns><see langword="true"/> when a target has the name; otherwise, <see langword="false"/>.</returns>
    public static bool TryGet(string name, [MaybeNullWhen(false)] out ReadOnlySpanAction target) =>
        Targets.TryGetValue(name, out target);
}
