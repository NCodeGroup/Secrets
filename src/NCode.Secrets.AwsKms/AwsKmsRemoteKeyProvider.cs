// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;
using Microsoft.Extensions.Options;
using NCode.Secrets.AwsKms.Facades;
using NCode.Secrets.AwsKms.Options;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.AwsKms;

/// <summary>
/// Provides an implementation of <see cref="IRemoteKeyService"/>, <see cref="IRemotePublicKeyReader"/>,
/// <see cref="IRemoteKeySigner"/>, <see cref="IRemoteKeyDecryptor"/>, <see cref="IRemoteKeyAgreement"/>,
/// <see cref="IRemoteKeyDecapsulator"/> and <see cref="IRemoteKeyManager"/> that creates signing, decryption, key
/// agreement and key encapsulation keys in AWS Key Management Service, signs, decrypts, agrees and decapsulates with
/// them, and schedules them for deletion, so the private half of a key never leaves the service. The provider reaches
/// the service with the credentials of the deployment.
/// </summary>
/// <remarks>
/// <para>
/// AWS KMS has no versions of an asymmetric key, so every key the provider creates is a new KMS key in the configured
/// region, tagged under the configured tag prefix with its owner, secret, algorithm, group and deployment. The
/// identifier of a key is its ARN, and every call that uses the key goes to the region that the ARN names.
/// </para>
/// <para>
/// The provider refuses a public key that is not a key of the requested usage and specification for the requested
/// algorithm with a <see cref="CryptographicException"/>, and a response that names another key or another algorithm
/// than requested with an <see cref="IOException"/>, because the call can be retried. A ciphertext that the service
/// refuses is a <see cref="CryptographicException"/>. Logs and messages carry identifiers only, never the signing
/// input, a digest, a signature, a ciphertext, a plaintext or a shared secret.
/// </para>
/// <para>
/// The call that creates a key is made once, by a client that never retries; the calls that read, sign, decrypt, agree,
/// decapsulate and schedule deletion keep the retry of the SDK.
/// </para>
/// </remarks>
// See ADR-1576 and ADR-1604.
// See ADR-1577.
internal partial class AwsKmsRemoteKeyProvider(
    IAwsKmsClientFactory clientFactory,
    IOptions<AwsKmsRemoteKeyProviderOptions> options
)
    : IRemotePublicKeyReader,
        IRemoteKeySigner,
        IRemoteKeyDecryptor,
        IRemoteKeyAgreement,
        IRemoteKeyDecapsulator,
        IRemoteKeyManager
{
    /// <summary>
    /// Gets the regular expression that the ARN of an IAM role must match: the partition, the 12-digit account, and
    /// then <c>role/</c> and the role's optional path and name.
    /// </summary>
    /// <returns>The generated <see cref="Regex"/> for the ARN of an IAM role.</returns>
    [GeneratedRegex(@"^arn:aws(-[a-z-]+)?:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+\z")]
    private static partial Regex IamRoleArnPattern();

    /// <summary>
    /// The message of the <see cref="ArgumentException"/> for a request that carries an access, which the service
    /// can't take on yet.
    /// </summary>
    private const string NoAccessMessage = "The AWS KMS service takes on no access yet.";

    /// <summary>
    /// The message that says an identity is not the ARN of an IAM role.
    /// </summary>
    private const string NotIamRoleArnMessage = "The identity is not the ARN of an IAM role.";

    /// <summary>
    /// Throws when a request carries an access, which the service can't take on yet.
    /// </summary>
    /// <param name="access">The access of the request.</param>
    /// <param name="paramName">The name of the request's parameter.</param>
    /// <exception cref="ArgumentException">Thrown when <paramref name="access"/> isn't <see langword="null"/>.</exception>
    private static void ThrowIfAccess(RemoteKeyAccess? access, string paramName)
    {
        if (access is not null)
        {
            throw new ArgumentException(NoAccessMessage, paramName);
        }
    }

    /// <summary>
    /// The name of the tag that carries the identifier of the owner of a key.
    /// </summary>
    internal const string OwnerTagName = "owner";

    /// <summary>
    /// The name of the tag that carries the identifier of the secret of a key.
    /// </summary>
    internal const string SecretTagName = "secret";

    /// <summary>
    /// The name of the tag that carries the JOSE algorithm of a key, or for a post-quantum key its parameter set.
    /// </summary>
    internal const string AlgorithmTagName = "algorithm";

    /// <summary>
    /// The name of the tag that carries the group of a key, the name of the stable key whose versions are one owner's
    /// successive keys.
    /// </summary>
    internal const string GroupTagName = "group";

    /// <summary>
    /// The name of the tag that carries the name of the deployment that created a key.
    /// </summary>
    internal const string DeploymentTagName = "deployment";

    /// <summary>
    /// The number of keys that a call to list keys asks for in a page.
    /// </summary>
    // ListKeys returns at most 1,000 keys and ListResourceTags at most 50 tags per page, the service's maximum.
    private const int ListKeysPageSize = 1000;

    /// <summary>
    /// The number of tags that a call to list the tags of a key asks for in a page.
    /// </summary>
    private const int ListResourceTagsPageSize = 50;

    /// <summary>
    /// The message of the <see cref="ArgumentException"/> for a key identifier that is not the ARN of a KMS key.
    /// </summary>
    private const string NotKeyArnMessage = "The key identifier is not the ARN of a KMS key.";

    /// <summary>
    /// The message of the <see cref="InvalidOperationException"/> for a call that needs the configured region when it
    /// is not set.
    /// </summary>
    private const string RegionNotSetMessage =
        $"{AwsKmsRemoteKeyProviderOptions.DefaultSectionName}:Region is not set.";

    /// <summary>
    /// The message of the <see cref="ArgumentException"/> for a mapping row that is not of a kind the provider holds.
    /// </summary>
    private const string NotARowKindMessage =
        "The mapping row is not a signing, decryption, key agreement or key encapsulation row.";

    /// <summary>
    /// The error code of the service's refusal of a call that the deployment's credentials may not make.
    /// </summary>
    private const string AccessDeniedErrorCode = "AccessDeniedException";

    /// <summary>
    /// Gets the key of a tag: the configured tag prefix, a colon and the tag's name, such as <c>my-app:owner</c>.
    /// </summary>
    /// <param name="tagPrefix">The configured tag prefix.</param>
    /// <param name="name">The name of the tag, such as <see cref="OwnerTagName"/>.</param>
    /// <returns>The key of the tag.</returns>
    internal static string GetTagKey(string tagPrefix, string name) => $"{tagPrefix}:{name}";

    /// <summary>
    /// Gets the factory of the clients that reach the service, one for each region.
    /// </summary>
    private IAwsKmsClientFactory ClientFactory { get; } = clientFactory;

    /// <summary>
    /// Gets the options of the provider, such as the configured region, tag prefix and pending deletion window.
    /// </summary>
    private IOptions<AwsKmsRemoteKeyProviderOptions> ProviderOptions { get; } = options;

    /// <inheritdoc />
    public string Name => RemoteKeyProviderNames.AwsKms;

    /// <inheritdoc />
    public bool TryValidateKeyId(string keyId, [NotNullWhen(false)] out string? failure)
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

    /// <inheritdoc />
    public bool TryValidateIdentity(string identity, [NotNullWhen(false)] out string? failure)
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

    /// <inheritdoc />
    public bool TryGetLocation(string keyId, [NotNullWhen(true)] out string? location)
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

    /// <inheritdoc />
    /// <exception cref="InvalidOperationException">
    /// Thrown when the configured region or tag prefix is not set.
    /// </exception>
    /// <exception cref="CryptographicException">
    /// Thrown when the service creates a key whose identifier is not a KMS key ARN.
    /// </exception>
    public async ValueTask<RemoteKeyCreationResult> CreateKeyAsync(
        RemoteKeyCreationRequest request,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);

        var region = ProviderOptions.Value.Region;
        if (string.IsNullOrEmpty(region))
        {
            throw new InvalidOperationException(RegionNotSetMessage);
        }

        var tagPrefix = GetTagPrefix();

        var row = request.Algorithm;
        var createRequest = new CreateKeyRequest
        {
            KeySpec = KeySpec.FindValue(row.KeySpec),
            KeyUsage = GetKeyUsage(row),
            Description = $"{tagPrefix} key {request.SecretId} of {request.OwnerId}",
            Tags =
            [
                new Tag { TagKey = GetTagKey(tagPrefix, OwnerTagName), TagValue = request.OwnerId },
                new Tag
                {
                    TagKey = GetTagKey(tagPrefix, SecretTagName),
                    TagValue = request.SecretId,
                },
                new Tag
                {
                    TagKey = GetTagKey(tagPrefix, AlgorithmTagName),
                    TagValue = row.Algorithm,
                },
                new Tag
                {
                    TagKey = GetTagKey(tagPrefix, GroupTagName),
                    TagValue = request.GroupName,
                },
                new Tag
                {
                    TagKey = GetTagKey(tagPrefix, DeploymentTagName),
                    TagValue = request.Deployment,
                },
            ],
        };

        // Creating a key is not repeatable: a retry after a lost response would create a second key that nothing records.
        var created = await ClientFactory
            .ExecuteWithoutRetryAsync(
                region,
                (client, token) =>
                {
                    var createKeyTask = client.CreateKeyAsync(createRequest, token);
                    return new ValueTask<CreateKeyResponse>(createKeyTask);
                },
                cancellationToken
            )
            .ConfigureAwait(false);

        var keyArn = created.KeyMetadata?.Arn;
        if (!AwsKmsKeyArn.IsValid(keyArn))
        {
            throw new CryptographicException(
                "AWS KMS created a key whose identifier is not a KMS key ARN."
            );
        }

        return new RemoteKeyCreationResult { KeyId = keyArn };
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentException">
    /// Thrown when the key identifier of <paramref name="request"/> is not a KMS key ARN.
    /// </exception>
    /// <exception cref="IOException">
    /// Thrown when the service reports a public key of another key than requested.
    /// </exception>
    /// <exception cref="CryptographicException">
    /// Thrown when the service reports a public key that is missing or is not a key of the usage and specification of
    /// the requested row, or that does not support the row's algorithm.
    /// </exception>
    public async ValueTask GetPublicKeyAsync(
        RemotePublicKeyRequest request,
        IBufferWriter<byte> subjectPublicKeyInfo,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(subjectPublicKeyInfo);
        ThrowIfAccess(request.Access, nameof(request));

        var keyId = request.KeyId;
        if (!AwsKmsKeyArn.IsValid(keyId))
        {
            throw new ArgumentException(NotKeyArnMessage, nameof(request));
        }

        var row = request.Algorithm;
        var region = AwsKmsKeyArn.GetRegion(keyId);
        var publicKeyRequest = new GetPublicKeyRequest { KeyId = keyId };

        var publicKey = await ClientFactory
            .ExecuteAsync(
                region,
                (client, token) =>
                {
                    var publicKeyTask = client.GetPublicKeyAsync(publicKeyRequest, token);
                    return new ValueTask<GetPublicKeyResponse>(publicKeyTask);
                },
                cancellationToken
            )
            .ConfigureAwait(false);

        if (!string.Equals(publicKey.KeyId, keyId, StringComparison.Ordinal))
        {
            throw new IOException(
                $"AWS KMS key '{keyId}' was asked for its public key, but the service reports the public key of another key."
            );
        }

        var expectedUsage = GetKeyUsage(row);
        if (publicKey.KeyUsage != expectedUsage)
        {
            var kindName = GetKindName(row);
            throw new CryptographicException($"AWS KMS key '{keyId}' is not a {kindName} key.");
        }

        if (publicKey.KeySpec?.Value != row.KeySpec)
        {
            throw new CryptographicException(
                $"AWS KMS key '{keyId}' does not have the key specification '{row.KeySpec}'."
            );
        }

        var (supported, serviceAlgorithm) = row switch
        {
            RemoteSigningAlgorithm signing => (
                publicKey.SigningAlgorithms,
                signing.SigningAlgorithm
            ),
            RemoteDecryptionAlgorithm decryption => (
                publicKey.EncryptionAlgorithms,
                decryption.EncryptionAlgorithm
            ),
            RemoteKeyAgreementAlgorithm agreement => (
                publicKey.KeyAgreementAlgorithms,
                agreement.KeyAgreementAlgorithm
            ),
            RemoteKeyEncapsulationAlgorithm encapsulation => (
                publicKey.EncapsulationAlgorithms,
                encapsulation.KeyEncapsulationAlgorithm
            ),
            _ => throw new ArgumentException(NotARowKindMessage, nameof(request)),
        };

        if (supported is null || !supported.Contains(serviceAlgorithm, StringComparer.Ordinal))
        {
            var kindName = GetKindName(row);
            throw new CryptographicException(
                $"AWS KMS key '{keyId}' does not support the {kindName} algorithm '{serviceAlgorithm}'."
            );
        }

        if (publicKey.PublicKey is not { Length: > 0 } stream)
        {
            throw new CryptographicException($"AWS KMS key '{keyId}' has no public key.");
        }

        var length = checked((int)stream.Length);
        var destinationBuffer = subjectPublicKeyInfo.GetSpan(length)[..length];
        stream.ReadExactly(destinationBuffer);
        subjectPublicKeyInfo.Advance(length);
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentException">
    /// Thrown when the key identifier of <paramref name="request"/> is not a KMS key ARN.
    /// </exception>
    /// <exception cref="IOException">
    /// Thrown when the service reports that another key or another algorithm made the signature.
    /// </exception>
    /// <exception cref="CryptographicException">
    /// Thrown when the signature does not fit in the buffer.
    /// </exception>
    public async ValueTask<int> SignAsync(
        RemoteSignatureRequest request,
        Memory<byte> signature,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        ThrowIfAccess(request.Access, nameof(request));

        var keyId = request.KeyId;
        if (!AwsKmsKeyArn.IsValid(keyId))
        {
            throw new ArgumentException(NotKeyArnMessage, nameof(request));
        }

        var row = request.Algorithm;
        var region = AwsKmsKeyArn.GetRegion(keyId);

        // The SDK takes the message as a stream, so an array-backed input is wrapped without a copy.
        using var message = CreateReadOnlyStream(request.Data);

        // An ML-DSA row has the service sign the message representative μ, and a row that names no digest has the
        // service receive the whole signing input.
        var messageType =
            row.IsExternalMu ? MessageType.EXTERNAL_MU
            : row.DigestAlgorithm is null ? MessageType.RAW
            : MessageType.DIGEST;

        var signRequest = new SignRequest
        {
            KeyId = keyId,
            Message = message,
            MessageType = messageType,
            SigningAlgorithm = SigningAlgorithmSpec.FindValue(row.SigningAlgorithm),
        };

        var response = await ClientFactory
            .ExecuteAsync(
                region,
                (client, token) =>
                {
                    var signTask = client.SignAsync(signRequest, token);
                    return new ValueTask<SignResponse>(signTask);
                },
                cancellationToken
            )
            .ConfigureAwait(false);

        if (!string.Equals(response.KeyId, keyId, StringComparison.Ordinal))
        {
            throw new IOException(
                $"AWS KMS key '{keyId}' was asked to sign, but the service reports another key made the signature."
            );
        }

        if (
            !string.Equals(
                response.SigningAlgorithm?.Value,
                row.SigningAlgorithm,
                StringComparison.Ordinal
            )
        )
        {
            throw new IOException(
                $"AWS KMS key '{keyId}' was asked to sign with '{row.SigningAlgorithm}', but the service reports another algorithm made the signature."
            );
        }

        var length = checked((int)response.Signature.Length);
        if (length > signature.Length)
        {
            throw new CryptographicException(
                $"The signature of AWS KMS key '{keyId}' does not fit in the buffer."
            );
        }

        response.Signature.ReadExactly(signature.Span[..length]);
        return length;
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentException">
    /// Thrown when the key identifier of <paramref name="request"/> is not a KMS key ARN.
    /// </exception>
    /// <exception cref="IOException">
    /// Thrown when the service reports that another key or another algorithm decrypted the ciphertext.
    /// </exception>
    /// <exception cref="CryptographicException">
    /// Thrown when the service refuses the ciphertext or the plaintext does not fit in the buffer.
    /// </exception>
    public async ValueTask<int> DecryptAsync(
        RemoteDecryptionRequest request,
        Memory<byte> plaintext,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        ThrowIfAccess(request.Access, nameof(request));

        var keyId = request.KeyId;
        if (!AwsKmsKeyArn.IsValid(keyId))
        {
            throw new ArgumentException(NotKeyArnMessage, nameof(request));
        }

        var row = request.Algorithm;
        var region = AwsKmsKeyArn.GetRegion(keyId);

        using var ciphertext = CreateReadOnlyStream(request.Ciphertext);
        var decryptRequest = new DecryptRequest
        {
            KeyId = keyId,
            CiphertextBlob = ciphertext,
            EncryptionAlgorithm = EncryptionAlgorithmSpec.FindValue(row.EncryptionAlgorithm),
        };

        DecryptResponse response;
        try
        {
            response = await ClientFactory
                .ExecuteAsync(
                    region,
                    (client, token) =>
                    {
                        var decryptTask = client.DecryptAsync(decryptRequest, token);
                        return new ValueTask<DecryptResponse>(decryptTask);
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (InvalidCiphertextException exception)
        {
            throw new CryptographicException(
                $"AWS KMS key '{keyId}' refused the ciphertext.",
                exception
            );
        }

        try
        {
            if (!string.Equals(response.KeyId, keyId, StringComparison.Ordinal))
            {
                throw new IOException(
                    $"AWS KMS key '{keyId}' was asked to decrypt, but the service reports another key decrypted the ciphertext."
                );
            }

            if (
                !string.Equals(
                    response.EncryptionAlgorithm?.Value,
                    row.EncryptionAlgorithm,
                    StringComparison.Ordinal
                )
            )
            {
                throw new IOException(
                    $"AWS KMS key '{keyId}' was asked to decrypt with '{row.EncryptionAlgorithm}', but the service reports another algorithm decrypted the ciphertext."
                );
            }

            return CopyResult(
                response.Plaintext,
                plaintext,
                $"The plaintext of AWS KMS key '{keyId}'"
            );
        }
        finally
        {
            ZeroStream(response.Plaintext);
        }
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentException">
    /// Thrown when the key identifier of <paramref name="request"/> is not a KMS key ARN.
    /// </exception>
    /// <exception cref="IOException">
    /// Thrown when the service reports that another key or another algorithm derived the shared secret.
    /// </exception>
    /// <exception cref="CryptographicException">
    /// Thrown when the service refuses the peer public key or the shared secret does not fit in the buffer.
    /// </exception>
    public async ValueTask<int> DeriveSharedSecretAsync(
        RemoteKeyAgreementRequest request,
        Memory<byte> sharedSecret,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        ThrowIfAccess(request.Access, nameof(request));

        var keyId = request.KeyId;
        if (!AwsKmsKeyArn.IsValid(keyId))
        {
            throw new ArgumentException(NotKeyArnMessage, nameof(request));
        }

        var row = request.Algorithm;
        var region = AwsKmsKeyArn.GetRegion(keyId);

        using var peerPublicKey = CreateReadOnlyStream(request.PeerSubjectPublicKeyInfo);
        var deriveRequest = new DeriveSharedSecretRequest
        {
            KeyId = keyId,
            KeyAgreementAlgorithm = KeyAgreementAlgorithmSpec.FindValue(row.KeyAgreementAlgorithm),
            PublicKey = peerPublicKey,
        };

        DeriveSharedSecretResponse response;
        try
        {
            response = await ClientFactory
                .ExecuteAsync(
                    region,
                    (client, token) =>
                    {
                        var deriveTask = client.DeriveSharedSecretAsync(deriveRequest, token);
                        return new ValueTask<DeriveSharedSecretResponse>(deriveTask);
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (InvalidKeyUsageException exception)
        {
            throw new CryptographicException(
                $"AWS KMS key '{keyId}' refused the peer public key.",
                exception
            );
        }

        try
        {
            if (!string.Equals(response.KeyId, keyId, StringComparison.Ordinal))
            {
                throw new IOException(
                    $"AWS KMS key '{keyId}' was asked to agree a key, but the service reports another key derived the shared secret."
                );
            }

            if (
                !string.Equals(
                    response.KeyAgreementAlgorithm?.Value,
                    row.KeyAgreementAlgorithm,
                    StringComparison.Ordinal
                )
            )
            {
                throw new IOException(
                    $"AWS KMS key '{keyId}' was asked to agree a key with '{row.KeyAgreementAlgorithm}', but the service reports another algorithm derived the shared secret."
                );
            }

            return CopyResult(
                response.SharedSecret,
                sharedSecret,
                $"The shared secret of AWS KMS key '{keyId}'"
            );
        }
        finally
        {
            ZeroStream(response.SharedSecret);
        }
    }

    /// <summary>
    /// Asks AWS KMS to decapsulate the ciphertext with the request's ML-KEM key and writes the shared secret into the
    /// caller's buffer.
    /// </summary>
    /// <param name="request">The decapsulation to perform.</param>
    /// <param name="sharedSecret">The buffer that receives the shared secret.</param>
    /// <param name="cancellationToken">A token to cancel the operation.</param>
    /// <returns>The number of bytes written to <paramref name="sharedSecret"/>.</returns>
    /// <exception cref="ArgumentException">
    /// Thrown when the key identifier of <paramref name="request"/> is not a KMS key ARN.
    /// </exception>
    /// <exception cref="IOException">
    /// Thrown when the service reports that another key or another algorithm decapsulated the ciphertext.
    /// </exception>
    /// <exception cref="CryptographicException">
    /// Thrown when the service refuses the ciphertext or the shared secret does not fit in the buffer.
    /// </exception>
    // See ADR-1604 decision 6.
    public async ValueTask<int> DecapsulateAsync(
        RemoteDecapsulationRequest request,
        Memory<byte> sharedSecret,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        ThrowIfAccess(request.Access, nameof(request));

        var keyId = request.KeyId;
        if (!AwsKmsKeyArn.IsValid(keyId))
        {
            throw new ArgumentException(NotKeyArnMessage, nameof(request));
        }

        var row = request.Algorithm;
        var region = AwsKmsKeyArn.GetRegion(keyId);

        using var ciphertext = CreateReadOnlyStream(request.Ciphertext);
        var decapsulateRequest = new DecapsulateRequest
        {
            KeyId = keyId,
            SharedSecretCiphertextBlob = ciphertext,
            EncapsulationAlgorithm = EncapsulationAlgorithmSpec.FindValue(
                row.KeyEncapsulationAlgorithm
            ),
        };

        DecapsulateResponse response;
        try
        {
            response = await ClientFactory
                .ExecuteAsync(
                    region,
                    (client, token) =>
                    {
                        var decapsulateTask = client.DecapsulateAsync(decapsulateRequest, token);
                        return new ValueTask<DecapsulateResponse>(decapsulateTask);
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (InvalidCiphertextException exception)
        {
            throw new CryptographicException(
                $"AWS KMS key '{keyId}' refused the ciphertext.",
                exception
            );
        }

        try
        {
            if (!string.Equals(response.KeyId, keyId, StringComparison.Ordinal))
            {
                throw new IOException(
                    $"AWS KMS key '{keyId}' was asked to decapsulate, but the service reports another key decapsulated the ciphertext."
                );
            }

            if (
                !string.Equals(
                    response.EncapsulationAlgorithm?.Value,
                    row.KeyEncapsulationAlgorithm,
                    StringComparison.Ordinal
                )
            )
            {
                throw new IOException(
                    $"AWS KMS key '{keyId}' was asked to decapsulate with '{row.KeyEncapsulationAlgorithm}', but the service reports another algorithm decapsulated the ciphertext."
                );
            }

            return CopyResult(
                response.SharedSecret,
                sharedSecret,
                $"The shared secret of AWS KMS key '{keyId}'"
            );
        }
        finally
        {
            ZeroStream(response.SharedSecret);
        }
    }

    /// <summary>
    /// Wraps bytes in a read-only stream for the SDK, without a copy when the bytes are backed by an array.
    /// </summary>
    /// <param name="data">The bytes to wrap.</param>
    /// <returns>
    /// A stream over <paramref name="data"/>: read-only and sharing its array when it has one, otherwise a stream over
    /// a copy of it.
    /// </returns>
    private static MemoryStream CreateReadOnlyStream(ReadOnlyMemory<byte> data)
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
    private static int CopyResult(MemoryStream? source, Memory<byte> destination, string subject)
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
    private static void ZeroStream(MemoryStream? stream)
    {
        if (stream is not null && stream.TryGetBuffer(out var buffer))
        {
            var bufferSpan = buffer.AsSpan();
            CryptographicOperations.ZeroMemory(bufferSpan);
        }
    }

    /// <summary>
    /// Gets the usage that the service requires of a KMS key for a mapping row.
    /// </summary>
    /// <param name="row">The mapping row.</param>
    /// <returns>The key usage of the row: signing, decryption, key agreement or key encapsulation.</returns>
    /// <exception cref="ArgumentException">
    /// Thrown when <paramref name="row"/> is not a signing, decryption, key agreement or key encapsulation row.
    /// </exception>
    private static KeyUsageType GetKeyUsage(RemoteKeyAlgorithm row) =>
        row switch
        {
            RemoteSigningAlgorithm => KeyUsageType.SIGN_VERIFY,
            RemoteDecryptionAlgorithm => KeyUsageType.ENCRYPT_DECRYPT,
            RemoteKeyAgreementAlgorithm => KeyUsageType.KEY_AGREEMENT,
            RemoteKeyEncapsulationAlgorithm => KeyUsageType.ENCAPSULATE_DECAPSULATE,
            _ => throw new ArgumentException(NotARowKindMessage, nameof(row)),
        };

    /// <summary>
    /// Gets the name of the kind of a mapping row, for the message of a failure.
    /// </summary>
    /// <param name="row">The mapping row.</param>
    /// <returns>
    /// The kind of the row: <c>signing</c>, <c>decryption</c>, <c>key agreement</c> or <c>key encapsulation</c>.
    /// </returns>
    /// <exception cref="ArgumentException">
    /// Thrown when <paramref name="row"/> is not a signing, decryption, key agreement or key encapsulation row.
    /// </exception>
    private static string GetKindName(RemoteKeyAlgorithm row) =>
        row switch
        {
            RemoteSigningAlgorithm => "signing",
            RemoteDecryptionAlgorithm => "decryption",
            RemoteKeyAgreementAlgorithm => "key agreement",
            RemoteKeyEncapsulationAlgorithm => "key encapsulation",
            _ => throw new ArgumentException(NotARowKindMessage, nameof(row)),
        };

    /// <inheritdoc />
    /// <exception cref="ArgumentException">
    /// Thrown when <paramref name="keyId"/> is not a KMS key ARN.
    /// </exception>
    public async ValueTask DestroyKeyAsync(string keyId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(keyId);

        if (!AwsKmsKeyArn.IsValid(keyId))
        {
            throw new ArgumentException(NotKeyArnMessage, nameof(keyId));
        }

        var region = AwsKmsKeyArn.GetRegion(keyId);
        var deletionRequest = new ScheduleKeyDeletionRequest
        {
            KeyId = keyId,
            PendingWindowInDays = ProviderOptions.Value.PendingWindowInDays,
        };

        try
        {
            await ClientFactory
                .ExecuteAsync(
                    region,
                    (client, token) =>
                    {
                        var scheduleTask = client.ScheduleKeyDeletionAsync(deletionRequest, token);
                        return new ValueTask<ScheduleKeyDeletionResponse>(scheduleTask);
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (NotFoundException)
        {
            // The key is already deleted.
        }
        catch (KMSInvalidStateException)
        {
            // A key that is already pending deletion is destroyed. Any other state propagates.
            if (
                !await IsPendingDeletionAsync(region, keyId, cancellationToken)
                    .ConfigureAwait(false)
            )
            {
                throw;
            }
        }
    }

    /// <summary>
    /// Determines whether a KMS key is already scheduled for deletion, by describing the key in its region.
    /// </summary>
    /// <param name="region">The region that holds the key.</param>
    /// <param name="keyId">The ARN of the KMS key.</param>
    /// <param name="cancellationToken">The token that cancels the call.</param>
    /// <returns><see langword="true"/> when the key is pending deletion; otherwise, <see langword="false"/>.</returns>
    private async ValueTask<bool> IsPendingDeletionAsync(
        string region,
        string keyId,
        CancellationToken cancellationToken
    )
    {
        var describeRequest = new DescribeKeyRequest { KeyId = keyId };

        var response = await ClientFactory
            .ExecuteAsync(
                region,
                (client, token) =>
                {
                    var describeTask = client.DescribeKeyAsync(describeRequest, token);
                    return new ValueTask<DescribeKeyResponse>(describeTask);
                },
                cancellationToken
            )
            .ConfigureAwait(false);

        return response.KeyMetadata?.KeyState == KeyState.PendingDeletion;
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentException">
    /// Thrown when <paramref name="keyId"/> is not a KMS key ARN.
    /// </exception>
    /// <exception cref="InvalidOperationException">
    /// Thrown when the configured tag prefix is not set.
    /// </exception>
    public async ValueTask RetagKeyAsync(
        string keyId,
        string deployment,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(keyId);
        ArgumentNullException.ThrowIfNull(deployment);

        if (!AwsKmsKeyArn.IsValid(keyId))
        {
            throw new ArgumentException(NotKeyArnMessage, nameof(keyId));
        }

        var tagPrefix = GetTagPrefix();

        var region = AwsKmsKeyArn.GetRegion(keyId);
        var tagRequest = new TagResourceRequest
        {
            KeyId = keyId,
            Tags =
            [
                new Tag { TagKey = GetTagKey(tagPrefix, DeploymentTagName), TagValue = deployment },
            ],
        };

        try
        {
            await ClientFactory
                .ExecuteAsync(
                    region,
                    (client, token) =>
                    {
                        var tagTask = client.TagResourceAsync(tagRequest, token);
                        return new ValueTask<TagResourceResponse>(tagTask);
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (NotFoundException)
        {
            // The key is already deleted.
        }
    }

    /// <inheritdoc />
    public bool IsInLocation(string keyId)
    {
        ArgumentNullException.ThrowIfNull(keyId);

        var region = ProviderOptions.Value.Region;
        if (string.IsNullOrEmpty(region) || !AwsKmsKeyArn.IsValid(keyId))
        {
            return false;
        }

        var keyRegion = AwsKmsKeyArn.GetRegion(keyId);
        return string.Equals(keyRegion, region, StringComparison.Ordinal);
    }

    /// <inheritdoc />
    /// <exception cref="InvalidOperationException">
    /// Thrown when the configured region or tag prefix is not set.
    /// </exception>
    public async IAsyncEnumerable<RemoteKeyListing> ListKeysAsync(
        RemoteKeyListRequest request,
        [EnumeratorCancellation] CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);

        var region = ProviderOptions.Value.Region;
        if (string.IsNullOrEmpty(region))
        {
            throw new InvalidOperationException(RegionNotSetMessage);
        }

        var tagPrefix = GetTagPrefix();

        string? marker = null;
        do
        {
            var listRequest = new ListKeysRequest { Limit = ListKeysPageSize, Marker = marker };
            var page = await ClientFactory
                .ExecuteAsync(
                    region,
                    (client, token) =>
                    {
                        var listTask = client.ListKeysAsync(listRequest, token);
                        return new ValueTask<ListKeysResponse>(listTask);
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);

            if (page.Keys is not null)
            {
                foreach (var entry in page.Keys)
                {
                    var listing = await ReadListingAsync(
                            region,
                            entry.KeyArn,
                            request.Deployment,
                            tagPrefix,
                            cancellationToken
                        )
                        .ConfigureAwait(false);

                    if (listing is not null)
                    {
                        yield return listing;
                    }
                }
            }

            marker = page.Truncated == true ? page.NextMarker : null;
        } while (marker is not null);
    }

    /// <summary>
    /// Gets the configured tag prefix, which the key of every tag that the provider writes or reads begins with.
    /// </summary>
    /// <returns>The configured tag prefix.</returns>
    /// <exception cref="InvalidOperationException">
    /// Thrown when the configured tag prefix is not set.
    /// </exception>
    private string GetTagPrefix()
    {
        var tagPrefix = ProviderOptions.Value.TagPrefix;
        if (string.IsNullOrEmpty(tagPrefix))
        {
            throw new InvalidOperationException(
                "SecretProtection:RemoteKeyProviders:AwsKms:TagPrefix is not set."
            );
        }

        return tagPrefix;
    }

    /// <summary>
    /// Reads the tags and metadata of a key and returns its listing when the key is an enabled customer-managed key
    /// whose group tag under the tag prefix is set and whose deployment tag equals the requested deployment.
    /// </summary>
    /// <param name="region">The region whose service holds the key.</param>
    /// <param name="keyArn">The ARN of the key, as the service lists it.</param>
    /// <param name="deployment">The deployment whose keys are listed.</param>
    /// <param name="tagPrefix">The configured tag prefix, which the keys of the tags read begin with.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>
    /// The listing of the key, or <see langword="null"/> when the key is not one of the deployment's enabled keys or
    /// its tags cannot be read.
    /// </returns>
    private async ValueTask<RemoteKeyListing?> ReadListingAsync(
        string region,
        string? keyArn,
        string deployment,
        string tagPrefix,
        CancellationToken cancellationToken
    )
    {
        if (string.IsNullOrEmpty(keyArn))
        {
            return null;
        }

        var tagsRequest = new ListResourceTagsRequest
        {
            KeyId = keyArn,
            Limit = ListResourceTagsPageSize,
        };

        ListResourceTagsResponse tagsResponse;
        try
        {
            tagsResponse = await ClientFactory
                .ExecuteAsync(
                    region,
                    (client, token) =>
                    {
                        var tagsTask = client.ListResourceTagsAsync(tagsRequest, token);
                        return new ValueTask<ListResourceTagsResponse>(tagsTask);
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (NotFoundException)
        {
            return null;
        }
        catch (AmazonKeyManagementServiceException exception)
            when (string.Equals(
                    exception.ErrorCode,
                    AccessDeniedErrorCode,
                    StringComparison.Ordinal
                )
            )
        {
            return null;
        }

        var tags = tagsResponse.Tags ?? (IReadOnlyCollection<Tag>)[];
        var groupTagKey = GetTagKey(tagPrefix, GroupTagName);
        var groupName = FindTag(tags, groupTagKey);
        if (string.IsNullOrEmpty(groupName))
        {
            return null;
        }

        var deploymentTagKey = GetTagKey(tagPrefix, DeploymentTagName);
        var deploymentTag = FindTag(tags, deploymentTagKey);
        if (!string.Equals(deploymentTag, deployment, StringComparison.Ordinal))
        {
            return null;
        }

        var describeRequest = new DescribeKeyRequest { KeyId = keyArn };
        var describeResponse = await ClientFactory
            .ExecuteAsync(
                region,
                (client, token) =>
                {
                    var describeTask = client.DescribeKeyAsync(describeRequest, token);
                    return new ValueTask<DescribeKeyResponse>(describeTask);
                },
                cancellationToken
            )
            .ConfigureAwait(false);

        var metadata = describeResponse.KeyMetadata;
        if (
            metadata is not { CreationDate: { } creationDate }
            || metadata.KeyManager != KeyManagerType.CUSTOMER
            || metadata.KeyState != KeyState.Enabled
        )
        {
            return null;
        }

        var creationTime = DateTime.SpecifyKind(creationDate, DateTimeKind.Utc);
        var ownerTagKey = GetTagKey(tagPrefix, OwnerTagName);
        var secretTagKey = GetTagKey(tagPrefix, SecretTagName);
        return new RemoteKeyListing
        {
            KeyId = keyArn,
            GroupName = groupName,
            CreatedWhen = new DateTimeOffset(creationTime),
            OwnerId = FindTag(tags, ownerTagKey),
            SecretId = FindTag(tags, secretTagKey),
        };
    }

    /// <summary>
    /// Finds the value of the tag with a key in the tags of a KMS key.
    /// </summary>
    /// <param name="tags">The tags of the KMS key.</param>
    /// <param name="key">The key of the tag to find, compared ordinally.</param>
    /// <returns>The value of the first tag with the key, or <see langword="null"/> when there is none.</returns>
    private static string? FindTag(IReadOnlyCollection<Tag> tags, string key) =>
        tags.FirstOrDefault(x => string.Equals(x.TagKey, key, StringComparison.Ordinal))?.TagValue;
}
