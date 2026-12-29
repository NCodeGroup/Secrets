// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;
using NCode.Buffers;
using NCode.Secrets.AwsKms.Facades;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.AwsKms;

/// <summary>
/// Provides an implementation of <see cref="IRemoteKeyWrapper"/> that wraps and unwraps keys with a symmetric key held
/// in AWS Key Management Service, through <c>Encrypt</c> and <c>Decrypt</c>, so the wrapping key never leaves the
/// service.
/// </summary>
/// <remarks>
/// <para>
/// The context goes to the service in the encryption context, under the request's label, as base64url text, so the
/// service refuses to unwrap with another label or context and CloudTrail records it. The identifier that a wrap
/// returns is the ARN of the key that the service reports, which is the ARN of the key even when the request names an
/// alias, and the region of every call is the region in the ARN.
/// </para>
/// <para>
/// For a request with an access, the wrapper assumes the IAM role that the identity names, with the binding as the
/// external ID and the session name as the role session's name, and refuses an access without a binding.
/// </para>
/// </remarks>
// See ADR-1745 decisions 2 to 6.
internal class AwsKmsRemoteKeyWrapper(IAwsKmsClientFactory clientFactory) : IRemoteKeyWrapper
{
    /// <summary>
    /// The part of an ARN that names a key rather than an alias.
    /// </summary>
    private const string KeyArnResource = ":key/";

    /// <summary>
    /// Gets the factory of the clients that reach the service.
    /// </summary>
    private IAwsKmsClientFactory ClientFactory { get; } = clientFactory;

    /// <inheritdoc />
    public string Name => RemoteKeyProviderNames.AwsKms;

    /// <inheritdoc />
    public bool BindsContext => true;

    /// <inheritdoc />
    public bool TryValidateKeyId(string keyId, [NotNullWhen(false)] out string? failure) =>
        AwsKmsCalls.TryValidateKeyId(keyId, out failure);

    /// <inheritdoc />
    public bool TryValidateIdentity(string identity, [NotNullWhen(false)] out string? failure) =>
        AwsKmsCalls.TryValidateIdentity(identity, out failure);

    /// <inheritdoc />
    public bool TryGetLocation(string keyId, [NotNullWhen(true)] out string? location) =>
        AwsKmsCalls.TryGetLocation(keyId, out location);

    /// <inheritdoc />
    /// <exception cref="ArgumentException">
    /// Thrown when the key identifier of <paramref name="request"/> is not the ARN of a KMS key or alias, or its access
    /// names no IAM role or has no binding.
    /// </exception>
    /// <exception cref="IOException">
    /// Thrown when the service reports a wrapped key of another key than requested, or no wrapped key.
    /// </exception>
    public async ValueTask<RemoteKeyWrapResult> WrapAsync(
        RemoteKeyWrapRequest request,
        ReadOnlyMemory<byte> key,
        IBufferWriter<byte> ciphertext,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(ciphertext);
        var keyId = ValidateRequest(request);

        // The SDK demands a stream, so the key is copied into a sensitive rental that the stream reads from; the rental
        // is zeroed when it is disposed.
        using var plaintextLease = BufferFactory.Rent(
            key.Length,
            isSensitive: true,
            out Memory<byte> plaintext
        );
        key.CopyTo(plaintext);

        using var plaintextStream = CreateStream(plaintext, key.Length);
        var encryptRequest = new EncryptRequest
        {
            KeyId = keyId,
            Plaintext = plaintextStream,
            EncryptionAlgorithm = EncryptionAlgorithmSpec.SYMMETRIC_DEFAULT,
            EncryptionContext = CreateEncryptionContext(request),
        };

        var region = AwsKmsKeyArn.GetRegion(keyId);
        var response = await ExecuteAsync(
                region,
                request.Access,
                (client, token) =>
                {
                    var encryptTask = client.EncryptAsync(encryptRequest, token);
                    return new ValueTask<EncryptResponse>(encryptTask);
                },
                cancellationToken
            )
            .ConfigureAwait(false);

        var responseKeyId = response.KeyId;
        if (!IsKeyOfRequest(keyId, responseKeyId))
        {
            throw new IOException(
                $"AWS KMS key '{keyId}' was asked to wrap a key, but the service reports another key wrapped it."
            );
        }

        if (response.CiphertextBlob is not { } wrapped)
        {
            throw new IOException(
                $"AWS KMS key '{keyId}' was asked to wrap a key, but the service reports no wrapped key."
            );
        }

        CopyToWriter(wrapped, ciphertext);
        return new RemoteKeyWrapResult { KeyId = responseKeyId };
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentException">
    /// Thrown when the key identifier of <paramref name="request"/> is not the ARN of a KMS key or alias, or its access
    /// names no IAM role or has no binding.
    /// </exception>
    /// <exception cref="CryptographicException">
    /// Thrown when the service refuses the wrapped key, or the label or context of the request.
    /// </exception>
    /// <exception cref="IOException">
    /// Thrown when the service reports that another key unwrapped it, or reports no key.
    /// </exception>
    public async ValueTask UnwrapAsync(
        RemoteKeyWrapRequest request,
        ReadOnlyMemory<byte> ciphertext,
        IBufferWriter<byte> key,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(key);
        var keyId = ValidateRequest(request);

        using var ciphertextStream = AwsKmsCalls.CreateReadOnlyStream(ciphertext);
        var decryptRequest = new DecryptRequest
        {
            KeyId = keyId,
            CiphertextBlob = ciphertextStream,
            EncryptionAlgorithm = EncryptionAlgorithmSpec.SYMMETRIC_DEFAULT,
            EncryptionContext = CreateEncryptionContext(request),
        };

        var region = AwsKmsKeyArn.GetRegion(keyId);

        DecryptResponse response;
        try
        {
            response = await ExecuteAsync(
                    region,
                    request.Access,
                    (client, token) =>
                    {
                        var decryptTask = client.DecryptAsync(decryptRequest, token);
                        return new ValueTask<DecryptResponse>(decryptTask);
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (Exception exception)
            when (exception is InvalidCiphertextException or IncorrectKeyException)
        {
            // Only a ciphertext, key or context that the service refuses is a cryptographic failure, so an outage is
            // never read as a wrong key.
            throw new CryptographicException(
                $"AWS KMS key '{keyId}' refused the wrapped key, or its label or context.",
                exception
            );
        }

        try
        {
            if (!IsKeyOfRequest(keyId, response.KeyId))
            {
                throw new IOException(
                    $"AWS KMS key '{keyId}' was asked to unwrap a key, but the service reports another key unwrapped it."
                );
            }

            if (response.Plaintext is not { } plaintext)
            {
                throw new IOException(
                    $"AWS KMS key '{keyId}' was asked to unwrap a key, but the service reports no key."
                );
            }

            CopyToWriter(plaintext, key);
        }
        finally
        {
            AwsKmsCalls.ZeroStream(response.Plaintext);
        }
    }

    /// <summary>
    /// Checks the key identifier and the access of a request.
    /// </summary>
    /// <param name="request">The request to check.</param>
    /// <returns>The key identifier of the request.</returns>
    /// <exception cref="ArgumentException">Thrown when the request is not valid.</exception>
    private static string ValidateRequest(RemoteKeyWrapRequest request)
    {
        var keyId = request.KeyId;
        if (!AwsKmsKeyArn.IsValid(keyId))
        {
            throw new ArgumentException(AwsKmsCalls.NotKeyArnMessage, nameof(request));
        }

        AwsKmsCalls.ThrowIfAccessIsNotValid(request.Access, nameof(request));
        return keyId;
    }

    /// <summary>
    /// Determines whether the key that a response names is the key of the request: the same ARN when the request names
    /// a key, or the ARN of a key in the same region and account when it names an alias.
    /// </summary>
    /// <param name="keyId">The ARN that the request names.</param>
    /// <param name="responseKeyId">The ARN that the response names.</param>
    /// <returns><see langword="true"/> when the response names the key of the request.</returns>
    private static bool IsKeyOfRequest(string keyId, [NotNullWhen(true)] string? responseKeyId)
    {
        if (
            !AwsKmsKeyArn.IsValid(responseKeyId)
            || !responseKeyId.Contains(KeyArnResource, StringComparison.Ordinal)
        )
        {
            return false;
        }

        if (keyId.Contains(KeyArnResource, StringComparison.Ordinal))
        {
            return string.Equals(responseKeyId, keyId, StringComparison.Ordinal);
        }

        // An alias ARN and the ARN of its key share the partition, the region and the account.
        var aliasStart = keyId.IndexOf(":alias/", StringComparison.Ordinal);
        var responseStart = responseKeyId.IndexOf(KeyArnResource, StringComparison.Ordinal);
        var aliasPrefix = keyId.AsSpan(0, aliasStart);
        var responsePrefix = responseKeyId.AsSpan(0, responseStart);
        return aliasPrefix.SequenceEqual(responsePrefix);
    }

    /// <summary>
    /// Runs an operation with the client for a region: through the IAM role that an access names, or with the
    /// credentials of the deployment when there is no access.
    /// </summary>
    /// <typeparam name="TResult">The type of the result of the operation.</typeparam>
    /// <param name="region">The system name of the AWS region, such as <c>us-west-2</c>.</param>
    /// <param name="access">The access of the request, or <see langword="null"/> for none.</param>
    /// <param name="operation">The operation to run with the client.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The result of the operation.</returns>
    private ValueTask<TResult> ExecuteAsync<TResult>(
        string region,
        RemoteKeyAccess? access,
        Func<IAmazonKeyManagementService, CancellationToken, ValueTask<TResult>> operation,
        CancellationToken cancellationToken
    ) =>
        access is null
            ? ClientFactory.ExecuteAsync(region, operation, cancellationToken)
            : ClientFactory.ExecuteAsync(region, access, operation, cancellationToken);

    /// <summary>
    /// Creates the encryption context of a request: its context as base64url text under its label.
    /// </summary>
    /// <param name="request">The request whose label and context to send.</param>
    /// <returns>The encryption context.</returns>
    private static Dictionary<string, string> CreateEncryptionContext(
        RemoteKeyWrapRequest request
    ) =>
        new(StringComparer.Ordinal)
        {
            // The context holds identifiers only, and the SDK requires a string.
            [request.Label] = BinaryTextEncoding.EncodeToString(
                request.Context.Span,
                BinaryTextFormat.Base64UrlStrict
            ),
        };

    /// <summary>
    /// Creates a read-only stream over the first bytes of a rental, which the SDK requires to be backed by an array.
    /// </summary>
    /// <param name="rental">The rental.</param>
    /// <param name="length">The number of bytes of the stream.</param>
    /// <returns>The stream.</returns>
    private static MemoryStream CreateStream(Memory<byte> rental, int length)
    {
        if (
            !MemoryMarshal.TryGetArray<byte>(rental, out var segment)
            || segment.Array is not { } array
        )
        {
            throw new InvalidOperationException(
                "The rented buffer is not backed by an array, which the AWS SDK requires."
            );
        }

        return new MemoryStream(array, segment.Offset, length, writable: false);
    }

    /// <summary>
    /// Copies the bytes of a stream that the service returned into a caller's writer, which advances only once every
    /// byte is copied.
    /// </summary>
    /// <param name="source">The stream that the service returned.</param>
    /// <param name="destination">The writer to copy the bytes into.</param>
    private static void CopyToWriter(MemoryStream source, IBufferWriter<byte> destination)
    {
        var length = checked((int)source.Length);
        var span = destination.GetSpan(length)[..length];
        source.Position = 0;
        source.ReadExactly(span);
        destination.Advance(length);
    }
}
