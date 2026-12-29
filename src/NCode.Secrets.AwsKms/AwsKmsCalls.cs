// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace NCode.Secrets.AwsKms;

/// <summary>
/// Provides the code that every call of the AWS KMS service shares: the streams that the SDK takes and returns, and
/// the check of a response against the request.
/// </summary>
internal static class AwsKmsCalls
{
    /// <summary>
    /// Wraps bytes in a read-only stream for the SDK, without a copy when the bytes are backed by an array.
    /// </summary>
    /// <param name="data">The bytes to wrap.</param>
    /// <returns>
    /// A stream over <paramref name="data"/>: read-only and sharing its array when it has one, otherwise a stream over
    /// a copy of it.
    /// </returns>
    internal static MemoryStream CreateReadOnlyStream(ReadOnlyMemory<byte> data)
    {
        if (MemoryMarshal.TryGetArray(data, out var segment) && segment.Array is { } array)
        {
            return new MemoryStream(array, segment.Offset, segment.Count, writable: false);
        }

        var copy = data.ToArray();
        return new MemoryStream(copy);
    }

    /// <summary>
    /// Copies the bytes of a stream that the service returned into a caller's buffer.
    /// </summary>
    /// <param name="source">The stream that the service returned, or <see langword="null"/> when it is missing.</param>
    /// <param name="destination">The buffer to copy the bytes into.</param>
    /// <param name="subject">The description of the value, which opens the message of a failure.</param>
    /// <returns>The number of bytes copied.</returns>
    /// <exception cref="CryptographicException">
    /// Thrown when <paramref name="source"/> is <see langword="null"/> or does not fit in <paramref name="destination"/>.
    /// </exception>
    internal static int CopyResult(MemoryStream? source, Memory<byte> destination, string subject)
    {
        if (source is null)
        {
            throw new CryptographicException($"{subject} is missing.");
        }

        var length = checked((int)source.Length);
        if (length > destination.Length)
        {
            throw new CryptographicException($"{subject} does not fit in the buffer.");
        }

        source.Position = 0;
        source.ReadExactly(destination.Span[..length]);
        return length;
    }

    /// <summary>
    /// Overwrites the buffer behind a stream with zeros, so a plaintext or a shared secret does not outlive its use.
    /// </summary>
    /// <param name="stream">
    /// The stream to clear, or <see langword="null"/> for none. A stream whose buffer cannot be exposed is left as it
    /// is.
    /// </param>
    internal static void ZeroStream(MemoryStream? stream)
    {
        if (stream is not null && stream.TryGetBuffer(out var buffer))
        {
            var bufferSpan = buffer.AsSpan();
            CryptographicOperations.ZeroMemory(bufferSpan);
        }
    }

    /// <summary>
    /// Checks that a response names the key and the algorithm that the request named.
    /// </summary>
    /// <param name="keyId">The identifier of the key that the request named.</param>
    /// <param name="responseKeyId">The identifier of the key that the response names.</param>
    /// <param name="expectedAlgorithm">The algorithm that the request named.</param>
    /// <param name="responseAlgorithm">The algorithm that the response names, or <see langword="null"/> for none.</param>
    /// <param name="operation">The operation that the request asked for, which completes "was asked to …".</param>
    /// <param name="result">The result of the operation, which completes "the service reports another key …".</param>
    /// <exception cref="IOException">
    /// Thrown when the response names another key or another algorithm than the request.
    /// </exception>
    internal static void CheckResponse(
        string keyId,
        string? responseKeyId,
        string expectedAlgorithm,
        string? responseAlgorithm,
        string operation,
        string result
    )
    {
        if (!string.Equals(responseKeyId, keyId, StringComparison.Ordinal))
        {
            throw new IOException(
                $"AWS KMS key '{keyId}' was asked to {operation}, but the service reports another key {result}."
            );
        }

        if (!string.Equals(responseAlgorithm, expectedAlgorithm, StringComparison.Ordinal))
        {
            throw new IOException(
                $"AWS KMS key '{keyId}' was asked to {operation} with '{expectedAlgorithm}', but the service reports another algorithm {result}."
            );
        }
    }
}
