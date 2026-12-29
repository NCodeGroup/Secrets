// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Secrets.AwsKms;

/// <summary>
/// Holds what <see cref="AwsKmsCalls.CheckResponse"/> compares: the key and the algorithm that a request named and a
/// response names, and the words that describe the call in the message of a failure.
/// </summary>
internal readonly record struct AwsKmsResponseCheck
{
    /// <summary>
    /// Gets the identifier of the key that the request named.
    /// </summary>
    public required string KeyId { get; init; }

    /// <summary>
    /// Gets the identifier of the key that the response names, or <see langword="null"/> for none.
    /// </summary>
    public required string? ResponseKeyId { get; init; }

    /// <summary>
    /// Gets the algorithm that the request named.
    /// </summary>
    public required string Algorithm { get; init; }

    /// <summary>
    /// Gets the algorithm that the response names, or <see langword="null"/> for none.
    /// </summary>
    public required string? ResponseAlgorithm { get; init; }

    /// <summary>
    /// Gets the operation that the request asked for, which completes "was asked to …".
    /// </summary>
    public required string Operation { get; init; }

    /// <summary>
    /// Gets the result of the operation, which completes "the service reports another key …".
    /// </summary>
    public required string Result { get; init; }
}
