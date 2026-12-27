// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Buffers;
using NCode.Secrets.KeyMaterial;

namespace NCode.Secrets.Fuzz;

/// <summary>
/// Provides the target of <see cref="PublicKeyPem"/>, which reads the <c>PUBLIC KEY</c> PEM a key management service
/// returns: both of its overloads read the same bytes from a text, or both refuse it.
/// </summary>
// See ADR-1724 decisions 1 and 2.
internal static class PublicKeyPemTarget
{
    /// <summary>
    /// Reads the input, as UTF-8 text, through both overloads and compares what they read.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    /// <exception cref="FuzzInvariantException">The overloads disagree.</exception>
    public static void Run(ReadOnlySpan<byte> input)
    {
        if (!FuzzImport.TryDecodeText(input, out var text))
            return;

        byte[]? array = null;
        try
        {
            array = PublicKeyPem.ReadSubjectPublicKeyInfo(text);
        }
        catch (ArgumentException exception) when (exception.GetType() == typeof(ArgumentException))
        {
            // The documented refusal, which the other overload must match.
        }

        var writer = BufferFactory.CreateArrayBufferWriter();
        var read = true;
        try
        {
            PublicKeyPem.ReadSubjectPublicKeyInfo(text, ref writer);
        }
        catch (ArgumentException exception) when (exception.GetType() == typeof(ArgumentException))
        {
            read = false;
        }

        if (read != (array is not null) || !writer.WrittenSpan.SequenceEqual(array))
            throw new FuzzInvariantException("The overloads of ReadSubjectPublicKeyInfo disagree.");
    }
}
