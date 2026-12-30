// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Google.Cloud.Kms.V1;
using Google.Protobuf;
using NCode.Secrets.GoogleCloudKms.Facades;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.GoogleCloudKms;

/// <summary>
/// Provides an implementation of <see cref="IRemoteKeyWrapper"/> that wraps and unwraps keys with a symmetric
/// encryption key held in Google Cloud Key Management Service, through <c>Encrypt</c> and <c>Decrypt</c>, so the key
/// never leaves the service.
/// </summary>
/// <remarks>
/// <para>
/// The request's context goes to the service as the additional authenticated data, so the service refuses to unwrap
/// the key with any other context; the label is not sent. A wrap names a crypto key, whose primary version encrypts, or
/// one of its versions, and returns the name of the version that the service reports, which must belong to the crypto
/// key. An unwrap names that version, and the service decrypts with the crypto key it belongs to.
/// </para>
/// <para>
/// Every request and response carries CRC32C checksums, so a value corrupted in transit is an
/// <see cref="IOException"/>. The service answers a damaged request and a ciphertext or context it refuses with the
/// same status, so an unwrap is sent twice, and a second refusal is a <see cref="CryptographicException"/>. For a
/// request with an access, the wrapper impersonates the service account that the access names.
/// </para>
/// <para>
/// The wrapper sends the caller's key without a copy, and zeroes the unwrapped key that a response holds once it is
/// copied to the caller. The copies of a key that the SDK, gRPC and TLS make in their own buffers, as they send a
/// request or read a response, are beyond its reach and aren't zeroed.
/// </para>
/// </remarks>
// See ADR-1745 decisions 2 to 6.
internal class GoogleCloudKmsRemoteKeyWrapper(IGoogleCloudKmsClientFactory clientFactory)
    : IRemoteKeyWrapper
{
    /// <summary>
    /// The message of the <see cref="ArgumentException"/> for a key identifier that names no crypto key.
    /// </summary>
    internal const string NotCryptoKeyNameMessage =
        "The key identifier is not the name of a Cloud KMS crypto key or crypto key version.";

    /// <summary>
    /// The message of the <see cref="ArgumentException"/> for an unwrap whose key identifier names no crypto key
    /// version.
    /// </summary>
    internal const string NotCryptoKeyVersionNameMessage =
        "The key identifier of an unwrap is not the name of a Cloud KMS crypto key version.";

    /// <summary>
    /// Gets the factory of the clients through which the wrapper calls the service.
    /// </summary>
    private IGoogleCloudKmsClientFactory ClientFactory { get; } = clientFactory;

    /// <inheritdoc />
    public string Name => RemoteKeyProviderNames.GoogleCloudKms;

    /// <inheritdoc />
    public bool BindsContext => true;

    /// <inheritdoc />
    public bool TryValidateKeyId(string keyId, [NotNullWhen(false)] out string? failure)
    {
        ArgumentNullException.ThrowIfNull(keyId);

        if (
            GoogleCloudKmsKeyName.IsCryptoKeyName(keyId)
            || GoogleCloudKmsKeyName.IsCryptoKeyVersionName(keyId)
        )
        {
            failure = null;
            return true;
        }

        failure = NotCryptoKeyNameMessage;
        return false;
    }

    /// <inheritdoc />
    public bool TryValidateIdentity(string identity, [NotNullWhen(false)] out string? failure) =>
        GoogleCloudKmsCalls.TryValidateIdentity(identity, out failure);

    /// <inheritdoc />
    public bool TryGetLocation(string keyId, [NotNullWhen(true)] out string? location)
    {
        ArgumentNullException.ThrowIfNull(keyId);

        if (TryValidateKeyId(keyId, out _))
        {
            location = GoogleCloudKmsKeyName.GetLocation(keyId);
            return true;
        }

        location = null;
        return false;
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentException">
    /// Thrown when the key identifier of <paramref name="request"/> names no crypto key or crypto key version, or its
    /// access names no service account.
    /// </exception>
    /// <exception cref="IOException">
    /// Thrown when the service does not confirm the integrity of the request and response, or reports a crypto key
    /// version that does not belong to the requested key.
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

        // The call only reads the caller's buffers and they outlive it, so they are wrapped without a copy.
        var context = request.Context;
        var encryptRequest = new EncryptRequest
        {
            Name = keyId,
            Plaintext = UnsafeByteOperations.UnsafeWrap(key),
            AdditionalAuthenticatedData = UnsafeByteOperations.UnsafeWrap(context),
            PlaintextCrc32C = GoogleCloudKmsChecksum.Compute(key.Span),
            AdditionalAuthenticatedDataCrc32C = GoogleCloudKmsChecksum.Compute(context.Span),
        };

        var callSettings = GoogleCloudKmsCalls.CreateCallSettings(
            GoogleCloudKmsCallSettings.Retrying,
            cancellationToken
        );

        var response = await GoogleCloudKmsCalls
            .ExecuteAsync(
                ClientFactory,
                request.Access,
                (client, _) =>
                {
                    var encryptTask = client.EncryptAsync(encryptRequest, callSettings);
                    return new ValueTask<EncryptResponse>(encryptTask);
                },
                cancellationToken
            )
            .ConfigureAwait(false);

        var wrapped = response.Ciphertext.Span;
        if (
            !response.VerifiedPlaintextCrc32C
            || !response.VerifiedAdditionalAuthenticatedDataCrc32C
            || response.CiphertextCrc32C != GoogleCloudKmsChecksum.Compute(wrapped)
        )
        {
            throw new IOException(
                $"Google Cloud KMS did not confirm the integrity of the encrypt request and response for '{keyId}'; the call can be retried."
            );
        }

        // The service reports the version it encrypted with, which confirms that the requested key was used.
        var versionName = response.Name;
        if (!IsVersionOfRequestedKey(versionName, keyId))
        {
            throw new IOException(
                $"Google Cloud KMS key '{keyId}' was asked to wrap a key, but the service reports that '{versionName}' wrapped it; the call can be retried."
            );
        }

        ciphertext.Write(wrapped);
        return new RemoteKeyWrapResult { KeyId = versionName };
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentException">
    /// Thrown when the key identifier of <paramref name="request"/> names no crypto key version, or its access names no
    /// service account.
    /// </exception>
    /// <exception cref="CryptographicException">
    /// Thrown when the service refuses the wrapped key or the context twice.
    /// </exception>
    /// <exception cref="IOException">
    /// Thrown when the service does not confirm the integrity of the request and response.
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
        if (!GoogleCloudKmsKeyName.IsCryptoKeyVersionName(keyId))
        {
            throw new ArgumentException(NotCryptoKeyVersionNameMessage, nameof(request));
        }

        // The calls only read the caller's buffers and they outlive them, so they are wrapped without a copy. Decrypt
        // names the crypto key, so a wrapped key is never decrypted under any other crypto key.
        var context = request.Context;
        var decryptRequest = new DecryptRequest
        {
            Name = GoogleCloudKmsKeyName.GetCryptoKeyName(keyId),
            Ciphertext = UnsafeByteOperations.UnsafeWrap(ciphertext),
            AdditionalAuthenticatedData = UnsafeByteOperations.UnsafeWrap(context),
            CiphertextCrc32C = GoogleCloudKmsChecksum.Compute(ciphertext.Span),
            AdditionalAuthenticatedDataCrc32C = GoogleCloudKmsChecksum.Compute(context.Span),
        };

        var callSettings = GoogleCloudKmsCalls.CreateCallSettings(
            GoogleCloudKmsCallSettings.Retrying,
            cancellationToken
        );

        var response = await GoogleCloudKmsCalls
            .RunRefusableAsync(
                ClientFactory,
                request.Access,
                (client, _) =>
                {
                    var decryptTask = client.DecryptAsync(decryptRequest, callSettings);
                    return new ValueTask<DecryptResponse>(decryptTask);
                },
                keyId,
                cancellationToken
            )
            .ConfigureAwait(false);

        // The response owns the plaintext and leaves the unwrapped key in it, so it is zeroed once copied.
        var plaintext = MemoryMarshal.AsMemory(response.Plaintext.Memory).Span;
        try
        {
            if (response.PlaintextCrc32C != GoogleCloudKmsChecksum.Compute(plaintext))
            {
                throw new IOException(
                    $"Google Cloud KMS did not confirm the integrity of the decryption for '{keyId}'; the call can be retried."
                );
            }

            var length = plaintext.Length;
            var destination = key.GetSpan(length)[..length];
            plaintext.CopyTo(destination);
            key.Advance(length);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <summary>
    /// Checks the key identifier and the access of a request.
    /// </summary>
    /// <param name="request">The request to check.</param>
    /// <returns>The key identifier of the request.</returns>
    /// <exception cref="ArgumentException">Thrown when the request is not valid.</exception>
    private string ValidateRequest(RemoteKeyWrapRequest request)
    {
        var keyId = request.KeyId;
        if (!TryValidateKeyId(keyId, out var failure))
        {
            throw new ArgumentException(failure, nameof(request));
        }

        GoogleCloudKmsCalls.ThrowIfAccessIsNotValid(request.Access, nameof(request));
        return keyId;
    }

    /// <summary>
    /// Determines whether the version that the service reports is the requested key: a version of the requested
    /// crypto key, or the requested version itself.
    /// </summary>
    /// <param name="versionName">The name of the version that the service reports.</param>
    /// <param name="keyId">The name of the requested crypto key or crypto key version.</param>
    /// <returns><see langword="true"/> when the reported version is the requested key.</returns>
    private static bool IsVersionOfRequestedKey(string versionName, string keyId)
    {
        if (!GoogleCloudKmsKeyName.IsCryptoKeyVersionName(versionName))
        {
            return false;
        }

        if (GoogleCloudKmsKeyName.IsCryptoKeyVersionName(keyId))
        {
            return string.Equals(versionName, keyId, StringComparison.Ordinal);
        }

        var cryptoKeyName = GoogleCloudKmsKeyName.GetCryptoKeyName(versionName);
        return string.Equals(cryptoKeyName, keyId, StringComparison.Ordinal);
    }
}
