// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Fuzz;

/// <summary>
/// Provides the target of <see cref="RemoteKeyReference.TryParse"/>, which reads the reference to a remote key that
/// configuration and a stored key carry, and whose provider name picks the provider that receives the key's
/// identifier: a reference it accepts writes back the text it was parsed from, and one it refuses is the default.
/// </summary>
// See ADR-1724 decisions 1 and 2.
internal static class RemoteReferenceTarget
{
    /// <summary>
    /// Parses the input, as UTF-8 text, as a remote key reference, and checks what it returns.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    /// <exception cref="FuzzInvariantException">A refused text returns a reference that isn't the default, or an
    /// accepted one returns a reference that doesn't write the text back, whose provider name isn't valid or that the
    /// constructor builds differently from its parts.</exception>
    public static void Run(ReadOnlySpan<byte> input)
    {
        if (!FuzzImport.TryDecodeText(input, out var text))
            return;

        if (!RemoteKeyReference.TryParse(text, out var reference))
        {
            if (reference != default)
                throw new FuzzInvariantException(
                    "TryParse refused the text and returned a reference that isn't the default."
                );
            return;
        }

        if (!string.Equals(reference.ToString(), text, StringComparison.Ordinal))
            throw new FuzzInvariantException(
                "The parsed reference doesn't write back the text it was parsed from."
            );

        if (!RemoteKeyReference.IsValidProviderName(reference.Provider))
            throw new FuzzInvariantException("The parsed reference has an invalid provider name.");

        if (reference != new RemoteKeyReference(reference.Provider, reference.KeyId))
            throw new FuzzInvariantException(
                "The constructor builds another reference from the parsed reference's parts."
            );
    }
}
