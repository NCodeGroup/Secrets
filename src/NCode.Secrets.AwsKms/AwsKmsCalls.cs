// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Amazon.KeyManagementService;
using NCode.Secrets.AwsKms.Facades;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.AwsKms;

/// <summary>
/// Provides the code that every call of the AWS KMS service shares: the checks of a key identifier, an identity and an
/// access, the streams that the SDK takes and returns, and the check of a response against the request.
/// </summary>
internal static partial class AwsKmsCalls
{
    /// <summary>
    /// The message that says a key identifier is not the ARN of a KMS key.
    /// </summary>
    internal const string NotKeyArnMessage = "The key identifier is not the ARN of a KMS key.";

    /// <summary>
    /// The message that says an identity is not the ARN of an IAM role.
    /// </summary>
    internal const string NotIamRoleArnMessage = "The identity is not the ARN of an IAM role.";

    /// <summary>
    /// The message of the <see cref="ArgumentException"/> for an access without a binding, which AWS KMS needs as the
    /// external ID of the role.
    /// </summary>
    internal const string NoBindingMessage =
        "The access has no binding, which AWS KMS needs as the external ID of the IAM role.";

    /// <summary>
    /// Gets the regular expression that the ARN of an IAM role must match: the partition, the 12-digit account, and
    /// then <c>role/</c> and the role's optional path and name.
    /// </summary>
    /// <returns>The generated <see cref="Regex"/> for the ARN of an IAM role.</returns>
    [GeneratedRegex(@"^arn:aws(-[a-z-]+)?:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+\z")]
    private static partial Regex IamRoleArnPattern();

    /// <summary>
    /// Determines whether a key identifier is the ARN of a KMS key or alias.
    /// </summary>
    /// <param name="keyId">The key identifier to check.</param>
    /// <param name="failure">When this method returns <see langword="false"/>, why the key identifier is refused.</param>
    /// <returns><see langword="true"/> when the key identifier is valid; otherwise, <see langword="false"/>.</returns>
    internal static bool TryValidateKeyId(string keyId, [NotNullWhen(false)] out string? failure)
    {
        ArgumentNullException.ThrowIfNull(keyId);

        if (AwsKmsKeyArn.IsValid(keyId))
        {
            failure = null;
            return true;
        }

        failure = NotKeyArnMessage;
        return false;
    }

    /// <summary>
    /// Determines whether an identity is the ARN of an IAM role.
    /// </summary>
    /// <param name="identity">The identity to check.</param>
    /// <param name="failure">When this method returns <see langword="false"/>, why the identity is refused.</param>
    /// <returns><see langword="true"/> when the identity is valid; otherwise, <see langword="false"/>.</returns>
    internal static bool TryValidateIdentity(
        string identity,
        [NotNullWhen(false)] out string? failure
    )
    {
        ArgumentNullException.ThrowIfNull(identity);

        if (IamRoleArnPattern().IsMatch(identity))
        {
            failure = null;
            return true;
        }

        failure = NotIamRoleArnMessage;
        return false;
    }

    /// <summary>
    /// Gets the region that the ARN of a KMS key or alias names.
    /// </summary>
    /// <param name="keyId">The key identifier.</param>
    /// <param name="location">When this method returns <see langword="true"/>, the region of the key.</param>
    /// <returns><see langword="true"/> when the key identifier is valid; otherwise, <see langword="false"/>.</returns>
    internal static bool TryGetLocation(string keyId, [NotNullWhen(true)] out string? location)
    {
        ArgumentNullException.ThrowIfNull(keyId);

        if (AwsKmsKeyArn.IsValid(keyId))
        {
            location = AwsKmsKeyArn.GetRegion(keyId);
            return true;
        }

        location = null;
        return false;
    }

    /// <summary>
    /// Throws when a request carries an access whose identity is not the ARN of an IAM role, or that has no binding,
    /// so no role is assumed without the external ID that ties it to its owner.
    /// </summary>
    /// <param name="access">The access of the request, or <see langword="null"/> for none.</param>
    /// <param name="paramName">The name of the request's parameter.</param>
    /// <exception cref="ArgumentException">Thrown when <paramref name="access"/> is not valid.</exception>
    // See ADR-1745 decision 4.
    internal static void ThrowIfAccessIsNotValid(RemoteKeyAccess? access, string paramName)
    {
        if (access is null)
        {
            return;
        }

        if (!TryValidateIdentity(access.Identity, out var failure))
        {
            throw new ArgumentException(failure, paramName);
        }

        if (string.IsNullOrEmpty(access.Binding))
        {
            throw new ArgumentException(NoBindingMessage, paramName);
        }
    }

    /// <summary>
    /// Runs an operation with the client for a region: through the IAM role that an access names, or with the
    /// credentials of the deployment when there is no access.
    /// </summary>
    /// <typeparam name="TResult">The type of the result of the operation.</typeparam>
    /// <param name="clientFactory">The factory that runs the operation with the client.</param>
    /// <param name="region">The system name of the AWS region, such as <c>us-west-2</c>.</param>
    /// <param name="access">The access of the request, or <see langword="null"/> for none.</param>
    /// <param name="operation">The operation to run with the client.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The result of the operation.</returns>
    // See ADR-1745 decision 4.
    internal static ValueTask<TResult> ExecuteAsync<TResult>(
        IAwsKmsClientFactory clientFactory,
        string region,
        RemoteKeyAccess? access,
        Func<IAmazonKeyManagementService, CancellationToken, ValueTask<TResult>> operation,
        CancellationToken cancellationToken
    ) =>
        access is null
            ? clientFactory.ExecuteAsync(region, operation, cancellationToken)
            : clientFactory.ExecuteAsync(region, access, operation, cancellationToken);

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
    /// <param name="check">The keys and algorithms of the request and the response, and the words of a failure.</param>
    /// <exception cref="IOException">
    /// Thrown when the response names another key or another algorithm than the request.
    /// </exception>
    internal static void CheckResponse(AwsKmsResponseCheck check)
    {
        var keyId = check.KeyId;
        var operation = check.Operation;
        var result = check.Result;
        if (!string.Equals(check.ResponseKeyId, keyId, StringComparison.Ordinal))
        {
            throw new IOException(
                $"AWS KMS key '{keyId}' was asked to {operation}, but the service reports another key {result}."
            );
        }

        var algorithm = check.Algorithm;
        if (!string.Equals(check.ResponseAlgorithm, algorithm, StringComparison.Ordinal))
        {
            throw new IOException(
                $"AWS KMS key '{keyId}' was asked to {operation} with '{algorithm}', but the service reports another algorithm {result}."
            );
        }
    }
}
