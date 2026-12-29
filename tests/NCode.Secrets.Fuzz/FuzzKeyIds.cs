// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;

namespace NCode.Secrets.Fuzz;

/// <summary>
/// Provides the checks that the fuzz harness's providers share without a call: a key identifier is taken when it isn't
/// empty, no identity is taken and no key has a location.
/// </summary>
internal static class FuzzKeyIds
{
    /// <summary>
    /// Checks a key identifier as the fuzz harness's providers take it.
    /// </summary>
    /// <param name="keyId">The key identifier to check.</param>
    /// <param name="failure">The reason the identifier is refused, or <see langword="null"/> when it is taken.</param>
    /// <returns><see langword="true"/> when the identifier isn't empty; otherwise, <see langword="false"/>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="keyId"/> is <see langword="null"/>.</exception>
    public static bool TryValidate(string keyId, [NotNullWhen(false)] out string? failure)
    {
        ArgumentNullException.ThrowIfNull(keyId);
        if (keyId.Length > 0)
        {
            failure = null;
            return true;
        }

        failure = "The key identifier is empty.";
        return false;
    }

    /// <summary>
    /// Checks an identity as the fuzz harness's providers take it: they take on none.
    /// </summary>
    /// <param name="identity">The identity to check.</param>
    /// <param name="failure">The reason the identity is refused.</param>
    /// <returns><see langword="false"/>, for every identity.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="identity"/> is <see langword="null"/>.</exception>
    public static bool TryValidateIdentity(
        string identity,
        [NotNullWhen(false)] out string? failure
    )
    {
        ArgumentNullException.ThrowIfNull(identity);
        failure = "The fuzz service takes on no identity.";
        return false;
    }

    /// <summary>
    /// Gets the location of a key as the fuzz harness's providers give it: they give none.
    /// </summary>
    /// <param name="keyId">The key identifier.</param>
    /// <param name="location"><see langword="null"/>, for every key identifier.</param>
    /// <returns><see langword="false"/>, for every key identifier.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="keyId"/> is <see langword="null"/>.</exception>
    public static bool TryGetLocation(string keyId, [NotNullWhen(true)] out string? location)
    {
        ArgumentNullException.ThrowIfNull(keyId);
        location = null;
        return false;
    }
}
