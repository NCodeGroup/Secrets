// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;

namespace NCode.Secrets.Fuzz;

/// <summary>
/// Provides the check of a key identifier that the fuzz harness's providers share: any identifier that isn't empty.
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
}
