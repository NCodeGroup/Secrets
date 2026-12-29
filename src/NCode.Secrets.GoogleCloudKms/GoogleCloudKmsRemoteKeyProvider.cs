// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Collections.Frozen;
using System.Diagnostics.CodeAnalysis;
using System.Formats.Asn1;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Google.Api.Gax.Grpc;
using Google.Cloud.Kms.V1;
using Google.Protobuf;
using Google.Protobuf.Reflection;
using Grpc.Core;
using Microsoft.Extensions.Options;
using NCode.Buffers;
using NCode.Secrets.GoogleCloudKms.Facades;
using NCode.Secrets.GoogleCloudKms.Options;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.RemoteKeys;
using FieldMask = Google.Protobuf.WellKnownTypes.FieldMask;

namespace NCode.Secrets.GoogleCloudKms;

/// <summary>
/// Provides an implementation of <see cref="IRemoteKeyProvider"/> that creates signing, decryption and key
/// encapsulation keys in Google Cloud Key Management Service, signs, decrypts and decapsulates with them, and
/// destroys them, so the private half of a key never leaves the service. The provider reaches the service with the
/// credentials of the deployment.
/// </summary>
/// <remarks>
/// <para>
/// The group of a creation request names a Cloud KMS crypto key in the configured key ring, and every key the provider
/// creates for the group is a version of that crypto key. The provider creates the crypto key, a signing,
/// decryption or key encapsulation key as the requested row says, with the algorithm of the row, the configured
/// protection level and labels under the configured label prefix that name its group, algorithm and deployment, the
/// first time a version is created in a crypto key that does not exist. The identifier of a key is the resource name
/// of its crypto key version.
/// </para>
/// <para>
/// A version of a hardware key is generated asynchronously, so reading the public key of a version polls the version
/// until it is enabled, with a delay that doubles from 250 milliseconds to 4 seconds, for 60 seconds at most. Creating
/// a key returns the version name as soon as the service reports it, so the caller can destroy the version when a later
/// step fails.
/// </para>
/// <para>
/// Every request and response carries CRC32C checksums, so a value corrupted in transit is detected. A response that
/// fails its check fails with an <see cref="IOException"/>, because the call can be retried. Reads, signing,
/// decryption, decapsulation and destruction are retried by the client library with jittered back-off; a call that
/// creates a crypto key or a crypto key version is made once and never retried. A ciphertext that the service refuses
/// fails with a <see cref="CryptographicException"/>. Cloud KMS agrees no keys, so the provider holds no key agreement
/// key. Logs and messages carry identifiers only, never the signing input, a digest, a signature, a ciphertext, a
/// content key or a shared secret.
/// </para>
/// </remarks>
// See ADR-1576 and ADR-1655.
internal partial class GoogleCloudKmsRemoteKeyProvider(
    IGoogleCloudKmsClientFactory clientFactory,
    IOptions<GoogleCloudKmsRemoteKeyProviderOptions> options,
    TimeProvider timeProvider
)
    : IRemoteKeyProvider,
        IRemotePublicKeyReader,
        IRemoteKeySigner,
        IRemoteKeyDecryptor,
        IRemoteKeyDecapsulator,
        IRemoteKeyManager
{
    /// <summary>
    /// Gets the regular expression that a service account e-mail address must match: a local part of lowercase
    /// letters, digits, <c>.</c>, <c>_</c> and <c>-</c> that starts with a letter or digit, and a domain of lowercase
    /// labels that ends in <c>.gserviceaccount.com</c>.
    /// </summary>
    /// <returns>The generated <see cref="Regex"/> for a service account e-mail address.</returns>
    [GeneratedRegex(
        @"^[a-z0-9][a-z0-9._-]*@[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.gserviceaccount\.com\z"
    )]
    private static partial Regex ServiceAccountPattern();

    /// <summary>
    /// The message of the <see cref="ArgumentException"/> for a request that carries an access, which the service
    /// can't take on yet.
    /// </summary>
    private const string NoAccessMessage = "The Google Cloud KMS service takes on no access yet.";

    /// <summary>
    /// The message that says an identity is not that of a Google Cloud service account.
    /// </summary>
    private const string NotServiceAccountMessage =
        "The identity is not the e-mail address of a Google Cloud service account.";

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
    /// The name of the label that carries the group of a crypto key.
    /// </summary>
    internal const string GroupLabelName = "group";

    /// <summary>
    /// The name of the label that carries the JOSE algorithm of a crypto key, in lower case.
    /// </summary>
    internal const string AlgorithmLabelName = "algorithm";

    /// <summary>
    /// The name of the label that carries the name of the deployment that created a crypto key.
    /// </summary>
    internal const string DeploymentLabelName = "deployment";

    /// <summary>
    /// The message of the <see cref="ArgumentException"/> for a key identifier that is not the name of a Cloud KMS
    /// crypto key version.
    /// </summary>
    private const string NotCryptoKeyVersionNameMessage =
        "The key identifier is not the name of a Cloud KMS crypto key version.";

    /// <summary>
    /// Gets the key of a label: the configured label prefix, a hyphen and the label's name, such as
    /// <c>my-app-group</c>.
    /// </summary>
    /// <param name="labelPrefix">The configured label prefix.</param>
    /// <param name="name">The name of the label, such as <see cref="GroupLabelName"/>.</param>
    /// <returns>The key of the label.</returns>
    internal static string GetLabelKey(string labelPrefix, string name) => $"{labelPrefix}-{name}";

    /// <summary>
    /// Gets the delay after the first poll that finds a key version not yet enabled; the delay doubles after each later
    /// poll.
    /// </summary>
    private static TimeSpan InitialPollDelay { get; } = TimeSpan.FromMilliseconds(250);

    /// <summary>
    /// Gets the longest delay between two polls for a key version to be enabled.
    /// </summary>
    private static TimeSpan MaxPollDelay { get; } = TimeSpan.FromSeconds(4);

    /// <summary>
    /// Gets the total time to wait for a key version to be enabled before giving up.
    /// </summary>
    private static TimeSpan PollTimeout { get; } = TimeSpan.FromSeconds(60);

    /// <summary>
    /// Gets the members of the client library's algorithm enumeration, by their wire names.
    /// </summary>
    // The wire name of each algorithm, such as RSA_SIGN_PSS_3072_SHA256, is the original name of the enum member in
    // the protocol buffer definition.
    private static FrozenDictionary<
        string,
        CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm
    > KeySpecs { get; } = CreateKeySpecs();

    /// <summary>
    /// Gets the factory of the clients through which the provider calls the service.
    /// </summary>
    private IGoogleCloudKmsClientFactory ClientFactory { get; } = clientFactory;

    /// <summary>
    /// Gets the provider options, which name the key ring, the label prefix and the protection level of the keys it
    /// creates.
    /// </summary>
    private IOptions<GoogleCloudKmsRemoteKeyProviderOptions> ProviderOptions { get; } = options;

    /// <summary>
    /// Gets the time provider that paces the polling of a key version that is not yet enabled.
    /// </summary>
    private TimeProvider TimeProvider { get; } = timeProvider;

    /// <inheritdoc />
    public string Name => RemoteKeyProviderNames.GoogleCloudKms;

    /// <summary>
    /// Maps the wire name of a Cloud KMS algorithm to the member of the client library's enumeration.
    /// </summary>
    /// <param name="keySpec">The wire name of the algorithm, such as <c>RSA_SIGN_PSS_3072_SHA256</c>.</param>
    /// <param name="algorithm">The member that has the wire name.</param>
    /// <returns><see langword="true"/> if a member has the wire name; otherwise, <see langword="false"/>.</returns>
    internal static bool TryGetAlgorithm(
        string keySpec,
        out CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm algorithm
    ) => KeySpecs.TryGetValue(keySpec, out algorithm);

    /// <inheritdoc />
    /// <exception cref="InvalidOperationException">
    /// Thrown when the configured key ring is not a Cloud KMS key ring name, or the label prefix is not set, or the row
    /// of <paramref name="request"/> is post-quantum while <c>HardwareProtected</c> is <see langword="true"/>.
    /// </exception>
    /// <exception cref="ArgumentException">
    /// Thrown when the key specification of the algorithm of <paramref name="request"/> is not a Cloud KMS algorithm.
    /// </exception>
    /// <exception cref="IOException">
    /// Thrown when the service creates a key version that does not belong to the crypto key.
    /// </exception>
    public async ValueTask<RemoteKeyCreationResult> CreateKeyAsync(
        RemoteKeyCreationRequest request,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);

        var keyRing = GetKeyRing();
        var labelPrefix = GetLabelPrefix();

        var row = request.Algorithm;
        if (!TryGetAlgorithm(row.KeySpec, out _))
        {
            throw new ArgumentException(
                $"The key specification '{row.KeySpec}' is not a Cloud KMS algorithm.",
                nameof(request)
            );
        }

        // Cloud KMS offers a post-quantum key at the SOFTWARE protection level alone (ADR-1604 decision 9, ADR-1655
        // decision 2).
        if (
            ProviderOptions.Value.HardwareProtected
            && row.SecretType is SecretKeyTypes.Akp or SecretKeyTypes.SlhDsa or SecretKeyTypes.MlKem
        )
        {
            throw new InvalidOperationException(
                $"Google Cloud KMS holds the post-quantum key '{row.Algorithm}' only as a software key; set SecretProtection:RemoteKeyProviders:GoogleCloudKms:HardwareProtected to false to create it."
            );
        }

        var cryptoKeyName = $"{keyRing}/cryptoKeys/{GetCryptoKeyId(request)}";

        var version = await CreateVersionAsync(
                cryptoKeyName,
                request,
                labelPrefix,
                cancellationToken
            )
            .ConfigureAwait(false);

        var versionName = version.Name;
        var versionOfCryptoKey = false;
        if (GoogleCloudKmsKeyName.IsCryptoKeyVersionName(versionName))
        {
            var versionCryptoKeyName = GoogleCloudKmsKeyName.GetCryptoKeyName(versionName);
            versionOfCryptoKey = string.Equals(
                versionCryptoKeyName,
                cryptoKeyName,
                StringComparison.Ordinal
            );
        }

        if (!versionOfCryptoKey)
        {
            throw new IOException(
                $"Google Cloud KMS created '{versionName}', which is not a version of the crypto key '{cryptoKeyName}'; the response names another key."
            );
        }

        return new RemoteKeyCreationResult { KeyId = versionName };
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentException">
    /// Thrown when the key identifier of <paramref name="request"/> is not a Cloud KMS crypto key version name, or the
    /// key specification of its algorithm is not a Cloud KMS algorithm.
    /// </exception>
    /// <exception cref="InvalidOperationException">
    /// Thrown when the service fails to generate the key version or does not enable it within 60 seconds.
    /// </exception>
    /// <exception cref="CryptographicException">
    /// Thrown when the service reports a public key of another algorithm, a public key that is not a PEM-encoded
    /// <c>SubjectPublicKeyInfo</c>, or a post-quantum public key that is not in the format <c>NIST_PQC</c>.
    /// </exception>
    /// <exception cref="IOException">
    /// Thrown when the service does not confirm the integrity of the public key.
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
        ThrowIfNotCryptoKeyVersionName(keyId, nameof(request));

        var row = request.Algorithm;
        if (!TryGetAlgorithm(row.KeySpec, out var algorithm))
        {
            throw new ArgumentException(
                $"The key specification '{row.KeySpec}' is not a Cloud KMS algorithm.",
                nameof(request)
            );
        }

        await WaitUntilEnabledAsync(keyId, cancellationToken).ConfigureAwait(false);

        if (GetPostQuantumOid(algorithm) is { } oid)
        {
            await ReadPostQuantumPublicKeyAsync(
                    keyId,
                    algorithm,
                    oid,
                    subjectPublicKeyInfo,
                    cancellationToken
                )
                .ConfigureAwait(false);
            return;
        }

        await ReadPublicKeyAsync(keyId, algorithm, subjectPublicKeyInfo, cancellationToken)
            .ConfigureAwait(false);
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentException">
    /// Thrown when the key identifier of <paramref name="request"/> is not a Cloud KMS crypto key version name, or the
    /// algorithm of the request names a digest that Cloud KMS does not accept.
    /// </exception>
    /// <exception cref="IOException">
    /// Thrown when the service does not confirm the integrity of the request and response, or reports that another key
    /// version made the signature.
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
        ThrowIfNotCryptoKeyVersionName(keyId, nameof(request));

        var data = request.Data;
        var checksum = GoogleCloudKmsChecksum.Compute(data.Span);

        // The call only reads the caller's buffer and it outlives the call, so it is wrapped without a copy. An ML-DSA
        // row's data is the message representative μ, which Cloud KMS takes as the external μ digest (ADR-1604
        // decision 4).
        var signRequest = new AsymmetricSignRequest { Name = keyId };
        var isDigest =
            request.Algorithm.DigestAlgorithm is not null || request.Algorithm.IsExternalMu;
        if (request.Algorithm.IsExternalMu)
        {
            var muBytes = UnsafeByteOperations.UnsafeWrap(data);
            signRequest.Digest = new Digest { ExternalMu = muBytes };
            signRequest.DigestCrc32C = checksum;
        }
        else if (request.Algorithm.DigestAlgorithm is { } digestAlgorithm)
        {
            var digestBytes = UnsafeByteOperations.UnsafeWrap(data);
            signRequest.Digest = CreateDigest(digestAlgorithm, digestBytes);
            signRequest.DigestCrc32C = checksum;
        }
        else
        {
            signRequest.Data = UnsafeByteOperations.UnsafeWrap(data);
            signRequest.DataCrc32C = checksum;
        }

        var callSettings = CreateCallSettings(
            GoogleCloudKmsCallSettings.Retrying,
            cancellationToken
        );

        var response = await ClientFactory
            .ExecuteAsync(
                (client, _) =>
                {
                    var signTask = client.AsymmetricSignAsync(signRequest, callSettings);
                    return new ValueTask<AsymmetricSignResponse>(signTask);
                },
                cancellationToken
            )
            .ConfigureAwait(false);

        var isRequestVerified = isDigest
            ? response.VerifiedDigestCrc32C
            : response.VerifiedDataCrc32C;

        if (
            !isRequestVerified
            || response.SignatureCrc32C != GoogleCloudKmsChecksum.Compute(response.Signature.Span)
        )
        {
            throw new IOException(
                $"Google Cloud KMS did not confirm the integrity of the sign request and response for '{keyId}'; the call can be retried."
            );
        }

        if (!string.Equals(response.Name, keyId, StringComparison.Ordinal))
        {
            throw new IOException(
                $"Google Cloud KMS key version '{keyId}' was asked to sign, but the service reports that '{response.Name}' made the signature; the call can be retried."
            );
        }

        var bytes = response.Signature.Span;
        if (bytes.Length > signature.Length)
        {
            throw new CryptographicException(
                $"The signature of Google Cloud KMS key version '{keyId}' does not fit in the buffer."
            );
        }

        bytes.CopyTo(signature.Span);
        return bytes.Length;
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentException">
    /// Thrown when the key identifier of <paramref name="request"/> is not a Cloud KMS crypto key version name.
    /// </exception>
    /// <exception cref="IOException">
    /// Thrown when the service does not confirm the integrity of the request and response.
    /// </exception>
    /// <exception cref="CryptographicException">
    /// Thrown when the service refuses the ciphertext or the content key does not fit in the buffer.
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
        ThrowIfNotCryptoKeyVersionName(keyId, nameof(request));

        var ciphertext = ByteString.CopyFrom(request.Ciphertext.Span);
        var decryptRequest = new AsymmetricDecryptRequest
        {
            Name = keyId,
            Ciphertext = ciphertext,
            CiphertextCrc32C = GoogleCloudKmsChecksum.Compute(request.Ciphertext.Span),
        };

        var callSettings = CreateCallSettings(
            GoogleCloudKmsCallSettings.Retrying,
            cancellationToken
        );

        AsymmetricDecryptResponse response;
        try
        {
            response = await ClientFactory
                .ExecuteAsync(
                    (client, _) =>
                    {
                        var decryptTask = client.AsymmetricDecryptAsync(
                            decryptRequest,
                            callSettings
                        );
                        return new ValueTask<AsymmetricDecryptResponse>(decryptTask);
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (RpcException exception) when (exception.StatusCode == StatusCode.InvalidArgument)
        {
            throw new CryptographicException(
                $"Google Cloud KMS key version '{keyId}' refused the ciphertext.",
                exception
            );
        }

        var content = response.Plaintext;
        try
        {
            return CopyPlaintext(keyId, response, plaintext);
        }
        finally
        {
            // The response's copy of the content key does not outlive the call.
            var contentMemory = MemoryMarshal.AsMemory(content.Memory);
            CryptographicOperations.ZeroMemory(contentMemory.Span);
        }
    }

    /// <inheritdoc />
    /// <exception cref="NotSupportedException">
    /// Always thrown, because Google Cloud KMS agrees no keys.
    /// </exception>
    public ValueTask<int> DeriveSharedSecretAsync(
        RemoteKeyAgreementRequest request,
        Memory<byte> sharedSecret,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException("Google Cloud KMS agrees no keys.");

    /// <inheritdoc />
    /// <exception cref="ArgumentException">
    /// Thrown when the key identifier of <paramref name="request"/> is not a Cloud KMS crypto key version name.
    /// </exception>
    /// <exception cref="IOException">
    /// Thrown when the service does not confirm the integrity of the request and response, or reports that another key
    /// version decapsulated the ciphertext.
    /// </exception>
    /// <exception cref="CryptographicException">
    /// Thrown when the service refuses the ciphertext or the shared secret does not fit in the buffer.
    /// </exception>
    // See ADR-1655 decision 4.
    public async ValueTask<int> DecapsulateAsync(
        RemoteDecapsulationRequest request,
        Memory<byte> sharedSecret,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        ThrowIfAccess(request.Access, nameof(request));

        var keyId = request.KeyId;
        ThrowIfNotCryptoKeyVersionName(keyId, nameof(request));

        var ciphertext = ByteString.CopyFrom(request.Ciphertext.Span);
        var decapsulateRequest = new DecapsulateRequest
        {
            Name = keyId,
            Ciphertext = ciphertext,
            CiphertextCrc32C = GoogleCloudKmsChecksum.Compute(request.Ciphertext.Span),
        };

        var callSettings = CreateCallSettings(
            GoogleCloudKmsCallSettings.Retrying,
            cancellationToken
        );

        DecapsulateResponse response;
        try
        {
            response = await ClientFactory
                .ExecuteAsync(
                    (client, _) =>
                    {
                        var decapsulateTask = client.DecapsulateAsync(
                            decapsulateRequest,
                            callSettings
                        );
                        return new ValueTask<DecapsulateResponse>(decapsulateTask);
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (RpcException exception) when (exception.StatusCode == StatusCode.InvalidArgument)
        {
            throw new CryptographicException(
                $"Google Cloud KMS key version '{keyId}' refused the ciphertext.",
                exception
            );
        }

        var secret = response.SharedSecret;
        try
        {
            return CopySharedSecret(keyId, response, sharedSecret);
        }
        finally
        {
            // The response's copy of the shared secret does not outlive the call.
            var secretMemory = MemoryMarshal.AsMemory(secret.Memory);
            CryptographicOperations.ZeroMemory(secretMemory.Span);
        }
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentException">
    /// Thrown when <paramref name="keyId"/> is not a Cloud KMS crypto key version name.
    /// </exception>
    public async ValueTask DestroyKeyAsync(string keyId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(keyId);

        ThrowIfNotCryptoKeyVersionName(keyId, nameof(keyId));

        var destroyRequest = new DestroyCryptoKeyVersionRequest { Name = keyId };
        var callSettings = CreateCallSettings(
            GoogleCloudKmsCallSettings.Retrying,
            cancellationToken
        );

        try
        {
            await ClientFactory
                .ExecuteAsync(
                    (client, _) =>
                    {
                        var destroyTask = client.DestroyCryptoKeyVersionAsync(
                            destroyRequest,
                            callSettings
                        );
                        return new ValueTask<CryptoKeyVersion>(destroyTask);
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (RpcException exception)
            when (exception.StatusCode is StatusCode.NotFound or StatusCode.FailedPrecondition)
        {
            // The version is already missing, or it is not in a state that can be destroyed because it is already
            // scheduled for destruction or destroyed.
        }
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentException">
    /// Thrown when <paramref name="keyId"/> is not a Cloud KMS crypto key version name.
    /// </exception>
    /// <exception cref="InvalidOperationException">
    /// Thrown when the configured label prefix is not set.
    /// </exception>
    public async ValueTask RetagKeyAsync(
        string keyId,
        string deployment,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(keyId);
        ArgumentNullException.ThrowIfNull(deployment);

        ThrowIfNotCryptoKeyVersionName(keyId, nameof(keyId));

        var cryptoKeyName = GoogleCloudKmsKeyName.GetCryptoKeyName(keyId);
        var labelPrefix = GetLabelPrefix();
        var deploymentLabelKey = GetLabelKey(labelPrefix, DeploymentLabelName);
        var callSettings = CreateCallSettings(
            GoogleCloudKmsCallSettings.Retrying,
            cancellationToken
        );

        try
        {
            await ClientFactory
                .ExecuteAsync(
                    async (client, _) =>
                    {
                        // An update with the field mask 'labels' replaces the whole label map, so the other labels are read
                        // first and written back.
                        var getRequest = new GetCryptoKeyRequest { Name = cryptoKeyName };
                        var cryptoKey = await client
                            .GetCryptoKeyAsync(getRequest, callSettings)
                            .ConfigureAwait(false);

                        cryptoKey.Labels[deploymentLabelKey] = deployment;

                        var updateRequest = new UpdateCryptoKeyRequest
                        {
                            CryptoKey = cryptoKey,
                            UpdateMask = new FieldMask { Paths = { "labels" } },
                        };
                        return await client
                            .UpdateCryptoKeyAsync(updateRequest, callSettings)
                            .ConfigureAwait(false);
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (RpcException exception) when (exception.StatusCode is StatusCode.NotFound)
        {
            // The crypto key is already missing.
        }
    }

    /// <inheritdoc />
    public bool TryValidateKeyId(string keyId, [NotNullWhen(false)] out string? failure)
    {
        ArgumentNullException.ThrowIfNull(keyId);

        if (GoogleCloudKmsKeyName.IsCryptoKeyVersionName(keyId))
        {
            failure = null;
            return true;
        }

        failure = NotCryptoKeyVersionNameMessage;
        return false;
    }

    /// <inheritdoc />
    public bool TryValidateIdentity(string identity, [NotNullWhen(false)] out string? failure)
    {
        ArgumentNullException.ThrowIfNull(identity);

        if (ServiceAccountPattern().IsMatch(identity))
        {
            failure = null;
            return true;
        }

        failure = NotServiceAccountMessage;
        return false;
    }

    /// <inheritdoc />
    public bool TryGetLocation(string keyId, [NotNullWhen(true)] out string? location)
    {
        ArgumentNullException.ThrowIfNull(keyId);

        if (GoogleCloudKmsKeyName.IsCryptoKeyVersionName(keyId))
        {
            location = GoogleCloudKmsKeyName.GetLocation(keyId);
            return true;
        }

        location = null;
        return false;
    }

    /// <inheritdoc />
    public bool IsInLocation(string keyId)
    {
        ArgumentNullException.ThrowIfNull(keyId);

        var keyRing = ProviderOptions.Value.KeyRing;
        return GoogleCloudKmsKeyName.IsKeyRingName(keyRing)
            && GoogleCloudKmsKeyName.IsCryptoKeyVersionName(keyId)
            && GoogleCloudKmsKeyName
                .GetCryptoKeyName(keyId)
                .StartsWith(keyRing + "/cryptoKeys/", StringComparison.Ordinal);
    }

    /// <inheritdoc />
    /// <exception cref="InvalidOperationException">
    /// Thrown when the configured key ring is not a Cloud KMS key ring name, or the label prefix is not set.
    /// </exception>
    public async IAsyncEnumerable<RemoteKeyListing> ListKeysAsync(
        RemoteKeyListRequest request,
        [EnumeratorCancellation] CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);

        var keyRing = GetKeyRing();
        var labelPrefix = GetLabelPrefix();
        var deploymentLabelKey = GetLabelKey(labelPrefix, DeploymentLabelName);
        var groupLabelKey = GetLabelKey(labelPrefix, GroupLabelName);
        var callSettings = CreateCallSettings(
            GoogleCloudKmsCallSettings.Retrying,
            cancellationToken
        );

        var cryptoKeys = await ClientFactory
            .ExecuteAsync(
                async (client, _) =>
                {
                    var result = new List<CryptoKey>();
                    var listCryptoKeysRequest = new ListCryptoKeysRequest { Parent = keyRing };
                    await foreach (
                        var cryptoKey in client
                            .ListCryptoKeysAsync(listCryptoKeysRequest, callSettings)
                            .ConfigureAwait(false)
                    )
                    {
                        if (
                            cryptoKey.Labels.TryGetValue(deploymentLabelKey, out var deployment)
                            && string.Equals(
                                deployment,
                                request.Deployment,
                                StringComparison.Ordinal
                            )
                            && cryptoKey.Labels.TryGetValue(groupLabelKey, out var group)
                            && !string.IsNullOrEmpty(group)
                        )
                        {
                            result.Add(cryptoKey);
                        }
                    }

                    return result;
                },
                cancellationToken
            )
            .ConfigureAwait(false);

        foreach (var cryptoKey in cryptoKeys)
        {
            var versions = await ClientFactory
                .ExecuteAsync(
                    async (client, _) =>
                    {
                        var result = new List<CryptoKeyVersion>();
                        var listVersionsRequest = new ListCryptoKeyVersionsRequest
                        {
                            Parent = cryptoKey.Name,
                            Filter = "state=ENABLED",
                        };
                        await foreach (
                            var version in client
                                .ListCryptoKeyVersionsAsync(listVersionsRequest, callSettings)
                                .ConfigureAwait(false)
                        )
                        {
                            if (
                                version.State
                                    == CryptoKeyVersion.Types.CryptoKeyVersionState.Enabled
                                && version.CreateTime is not null
                            )
                            {
                                result.Add(version);
                            }
                        }

                        return result;
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);

            foreach (var version in versions)
            {
                yield return new RemoteKeyListing
                {
                    KeyId = version.Name,
                    GroupName = cryptoKey.Labels[groupLabelKey],
                    CreatedWhen = version.CreateTime.ToDateTimeOffset(),
                };
            }
        }
    }

    /// <summary>
    /// Gets the configured key ring.
    /// </summary>
    /// <returns>The resource name of the configured key ring.</returns>
    /// <exception cref="InvalidOperationException">
    /// Thrown when the configured key ring is not a Cloud KMS key ring name.
    /// </exception>
    private string GetKeyRing()
    {
        var keyRing = ProviderOptions.Value.KeyRing;
        if (!GoogleCloudKmsKeyName.IsKeyRingName(keyRing))
        {
            throw new InvalidOperationException(
                "SecretProtection:RemoteKeyProviders:GoogleCloudKms:KeyRing is not a Cloud KMS key ring name."
            );
        }

        return keyRing;
    }

    /// <summary>
    /// Gets the configured label prefix, which the key of every label that the provider writes or reads begins with.
    /// </summary>
    /// <returns>The configured label prefix.</returns>
    /// <exception cref="InvalidOperationException">
    /// Thrown when the configured label prefix is not set.
    /// </exception>
    private string GetLabelPrefix()
    {
        var labelPrefix = ProviderOptions.Value.LabelPrefix;
        if (string.IsNullOrEmpty(labelPrefix))
        {
            throw new InvalidOperationException(
                "SecretProtection:RemoteKeyProviders:GoogleCloudKms:LabelPrefix is not set."
            );
        }

        return labelPrefix;
    }

    /// <summary>
    /// Gets the identifier of the crypto key that holds the keys of a group: the name of the group and a suffix for the
    /// configured protection level.
    /// </summary>
    /// <param name="request">The key to create.</param>
    /// <returns>The identifier of the crypto key within the key ring.</returns>
    // The suffix separates the crypto keys of the two protection levels, so a change of the option never adds a version
    // of another protection level to an existing crypto key.
    private string GetCryptoKeyId(RemoteKeyCreationRequest request) =>
        $"{request.GroupName}-{(ProviderOptions.Value.HardwareProtected ? 'h' : 's')}";

    /// <summary>
    /// Creates a version of a crypto key, and creates the crypto key first when it does not exist.
    /// </summary>
    /// <param name="cryptoKeyName">The resource name of the crypto key.</param>
    /// <param name="request">The key to create.</param>
    /// <param name="labelPrefix">The configured label prefix, for the labels of a crypto key it creates.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>
    /// The crypto key version that the service creates.
    /// </returns>
    private async ValueTask<CryptoKeyVersion> CreateVersionAsync(
        string cryptoKeyName,
        RemoteKeyCreationRequest request,
        string labelPrefix,
        CancellationToken cancellationToken
    )
    {
        try
        {
            return await TryCreateVersionAsync(cryptoKeyName, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (RpcException exception) when (exception.StatusCode == StatusCode.NotFound)
        {
            // The first key of the group creates its crypto key, which holds the algorithm and protection level of
            // every version that follows.
        }

        await CreateCryptoKeyAsync(request, labelPrefix, cancellationToken).ConfigureAwait(false);

        return await TryCreateVersionAsync(cryptoKeyName, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Creates a version of a crypto key in one call that is never retried.
    /// </summary>
    /// <param name="cryptoKeyName">The resource name of the crypto key.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>
    /// The crypto key version that the service creates.
    /// </returns>
    /// <exception cref="RpcException">
    /// Thrown when the service refuses the call, such as with <see cref="StatusCode.NotFound"/> when the crypto key
    /// does not exist.
    /// </exception>
    private async ValueTask<CryptoKeyVersion> TryCreateVersionAsync(
        string cryptoKeyName,
        CancellationToken cancellationToken
    )
    {
        var versionRequest = new CreateCryptoKeyVersionRequest
        {
            Parent = cryptoKeyName,
            CryptoKeyVersion = new CryptoKeyVersion(),
        };
        var callSettings = CreateCallSettings(
            GoogleCloudKmsCallSettings.Creating,
            cancellationToken
        );

        return await ClientFactory
            .ExecuteAsync(
                (client, _) =>
                {
                    var createVersionTask = client.CreateCryptoKeyVersionAsync(
                        versionRequest,
                        callSettings
                    );
                    return new ValueTask<CryptoKeyVersion>(createVersionTask);
                },
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    /// <summary>
    /// Creates the crypto key of the request's group without a version, with the algorithm of the request's row, the
    /// configured protection level and the labels under the label prefix that name its group, algorithm and
    /// deployment.
    /// </summary>
    /// <param name="request">The key to create.</param>
    /// <param name="labelPrefix">The configured label prefix.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>
    /// A task that completes when the crypto key exists.
    /// </returns>
    /// <exception cref="ArgumentException">
    /// Thrown when the algorithm of <paramref name="request"/> is not a signing, decryption or key encapsulation row.
    /// </exception>
    private async ValueTask CreateCryptoKeyAsync(
        RemoteKeyCreationRequest request,
        string labelPrefix,
        CancellationToken cancellationToken
    )
    {
        var purpose = request.Algorithm switch
        {
            RemoteSigningAlgorithm => CryptoKey.Types.CryptoKeyPurpose.AsymmetricSign,
            RemoteDecryptionAlgorithm => CryptoKey.Types.CryptoKeyPurpose.AsymmetricDecrypt,
            RemoteKeyEncapsulationAlgorithm => CryptoKey.Types.CryptoKeyPurpose.KeyEncapsulation,
            _ => throw new ArgumentException(
                $"The row '{request.Algorithm.Algorithm}' is not a kind of key that Google Cloud KMS holds.",
                nameof(request)
            ),
        };

        var cryptoKey = new CryptoKey
        {
            Purpose = purpose,
            VersionTemplate = new CryptoKeyVersionTemplate
            {
                Algorithm = KeySpecs[request.Algorithm.KeySpec],
                ProtectionLevel = ProviderOptions.Value.HardwareProtected
                    ? ProtectionLevel.Hsm
                    : ProtectionLevel.Software,
            },
            Labels =
            {
                { GetLabelKey(labelPrefix, GroupLabelName), request.GroupName },
                {
                    GetLabelKey(labelPrefix, AlgorithmLabelName),
                    request.Algorithm.Algorithm.ToLowerInvariant()
                },
                { GetLabelKey(labelPrefix, DeploymentLabelName), request.Deployment },
            },
        };

        var cryptoKeyRequest = new CreateCryptoKeyRequest
        {
            Parent = ProviderOptions.Value.KeyRing,
            CryptoKeyId = GetCryptoKeyId(request),
            CryptoKey = cryptoKey,
            SkipInitialVersionCreation = true,
        };
        var callSettings = CreateCallSettings(
            GoogleCloudKmsCallSettings.Creating,
            cancellationToken
        );

        try
        {
            await ClientFactory
                .ExecuteAsync(
                    (client, _) =>
                    {
                        var createCryptoKeyTask = client.CreateCryptoKeyAsync(
                            cryptoKeyRequest,
                            callSettings
                        );
                        return new ValueTask<CryptoKey>(createCryptoKeyTask);
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (RpcException exception) when (exception.StatusCode == StatusCode.AlreadyExists)
        {
            // Another creation of a key of the group made the crypto key first.
        }
    }

    /// <summary>
    /// Polls a key version until the service reports it enabled, with a delay that doubles from the initial delay to
    /// the longest delay.
    /// </summary>
    /// <param name="versionName">The resource name of the crypto key version.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>
    /// A task that completes when the key version is enabled.
    /// </returns>
    /// <exception cref="InvalidOperationException">
    /// Thrown when the service fails to generate the key version, or does not enable it within the poll timeout.
    /// </exception>
    private async ValueTask WaitUntilEnabledAsync(
        string versionName,
        CancellationToken cancellationToken
    )
    {
        var versionRequest = new GetCryptoKeyVersionRequest { Name = versionName };
        var callSettings = CreateCallSettings(
            GoogleCloudKmsCallSettings.Retrying,
            cancellationToken
        );

        var waited = TimeSpan.Zero;
        var nextDelay = InitialPollDelay;

        while (true)
        {
            var version = await ClientFactory
                .ExecuteAsync(
                    (client, _) =>
                    {
                        var versionTask = client.GetCryptoKeyVersionAsync(
                            versionRequest,
                            callSettings
                        );
                        return new ValueTask<CryptoKeyVersion>(versionTask);
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);

            switch (version.State)
            {
                case CryptoKeyVersion.Types.CryptoKeyVersionState.Enabled:
                    return;

                case CryptoKeyVersion.Types.CryptoKeyVersionState.GenerationFailed:
                    throw new InvalidOperationException(
                        $"Google Cloud KMS failed to generate the key version '{versionName}'."
                    );
            }

            if (waited >= PollTimeout)
            {
                throw new InvalidOperationException(
                    $"Google Cloud KMS did not enable the key version '{versionName}' within {PollTimeout.TotalSeconds:0} seconds."
                );
            }

            var delayTicks = Math.Min(nextDelay.Ticks, (PollTimeout - waited).Ticks);
            var delay = TimeSpan.FromTicks(delayTicks);
            await Task.Delay(delay, TimeProvider, cancellationToken).ConfigureAwait(false);

            waited += delay;
            var nextDelayTicks = Math.Min(nextDelay.Ticks * 2, MaxPollDelay.Ticks);
            nextDelay = TimeSpan.FromTicks(nextDelayTicks);
        }
    }

    /// <summary>
    /// Reads the public key of a key version, checks it against the integrity checksum, the name of the version and the
    /// expected algorithm, and writes its <c>SubjectPublicKeyInfo</c> to a writer.
    /// </summary>
    /// <param name="versionName">The resource name of the crypto key version.</param>
    /// <param name="algorithm">The algorithm that the key version must have.</param>
    /// <param name="subjectPublicKeyInfo">The writer that receives the DER-encoded <c>SubjectPublicKeyInfo</c>.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>
    /// A task that completes when the public key is written.
    /// </returns>
    /// <exception cref="IOException">
    /// Thrown when the service does not confirm the integrity of the public key.
    /// </exception>
    /// <exception cref="CryptographicException">
    /// Thrown when the key version has another algorithm, or the service reports a public key that is not a
    /// PEM-encoded <c>SubjectPublicKeyInfo</c>.
    /// </exception>
    private async ValueTask ReadPublicKeyAsync(
        string versionName,
        CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm algorithm,
        IBufferWriter<byte> subjectPublicKeyInfo,
        CancellationToken cancellationToken
    )
    {
        var publicKeyRequest = new GetPublicKeyRequest { Name = versionName };
        var callSettings = CreateCallSettings(
            GoogleCloudKmsCallSettings.Retrying,
            cancellationToken
        );

        var publicKey = await ClientFactory
            .ExecuteAsync(
                (client, _) =>
                {
                    var publicKeyTask = client.GetPublicKeyAsync(publicKeyRequest, callSettings);
                    return new ValueTask<PublicKey>(publicKeyTask);
                },
                cancellationToken
            )
            .ConfigureAwait(false);

        var pem = publicKey.Pem;
        var isPublicKeyVerified = false;
        if (string.Equals(publicKey.Name, versionName, StringComparison.Ordinal))
        {
            using var _ = SecureEncoding.UTF8.RentBytes(
                pem,
                isSensitive: false,
                out Span<byte> pemBytes
            );
            isPublicKeyVerified = publicKey.PemCrc32C == GoogleCloudKmsChecksum.Compute(pemBytes);
        }

        if (!isPublicKeyVerified)
        {
            throw new IOException(
                $"Google Cloud KMS did not confirm the integrity of the public key of '{versionName}'; the call can be retried."
            );
        }

        if (publicKey.Algorithm != algorithm)
        {
            throw new CryptographicException(
                $"Google Cloud KMS key version '{versionName}' does not have the algorithm '{algorithm}'."
            );
        }

        var writer = subjectPublicKeyInfo;
        try
        {
            PublicKeyPem.ReadSubjectPublicKeyInfo(pem, ref writer);
        }
        catch (ArgumentException exception)
        {
            throw new CryptographicException(
                $"Google Cloud KMS key version '{versionName}' reported a public key that is not a PEM-encoded SubjectPublicKeyInfo.",
                exception
            );
        }
    }

    /// <summary>
    /// Reads the raw public key of a post-quantum key version in the format <c>NIST_PQC</c>, checks it against the
    /// integrity checksum, the name of the version and the expected algorithm, and writes the
    /// <c>SubjectPublicKeyInfo</c> that RFC 9881, RFC 9909 or RFC 9935 gives it.
    /// </summary>
    /// <param name="versionName">The resource name of the crypto key version.</param>
    /// <param name="algorithm">The algorithm that the key version must have.</param>
    /// <param name="oid">The algorithm identifier of the key's parameter set.</param>
    /// <param name="subjectPublicKeyInfo">The writer that receives the DER-encoded <c>SubjectPublicKeyInfo</c>.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>A task that completes when the public key is written.</returns>
    /// <exception cref="IOException">The service does not confirm the integrity of the public key.</exception>
    /// <exception cref="CryptographicException">The key version has another algorithm, or the service reports the
    /// public key in another format.</exception>
    // See ADR-1604 decision 9.
    private async ValueTask ReadPostQuantumPublicKeyAsync(
        string versionName,
        CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm algorithm,
        string oid,
        IBufferWriter<byte> subjectPublicKeyInfo,
        CancellationToken cancellationToken
    )
    {
        var publicKeyRequest = new GetPublicKeyRequest
        {
            Name = versionName,
            PublicKeyFormat = PublicKey.Types.PublicKeyFormat.NistPqc,
        };
        var callSettings = CreateCallSettings(
            GoogleCloudKmsCallSettings.Retrying,
            cancellationToken
        );

        var publicKey = await ClientFactory
            .ExecuteAsync(
                (client, _) =>
                {
                    var publicKeyTask = client.GetPublicKeyAsync(publicKeyRequest, callSettings);
                    return new ValueTask<PublicKey>(publicKeyTask);
                },
                cancellationToken
            )
            .ConfigureAwait(false);

        var rawPublicKey = publicKey.PublicKey_;
        if (
            rawPublicKey is null
            || !string.Equals(publicKey.Name, versionName, StringComparison.Ordinal)
            || rawPublicKey.Crc32CChecksum != GoogleCloudKmsChecksum.Compute(rawPublicKey.Data.Span)
        )
        {
            throw new IOException(
                $"Google Cloud KMS did not confirm the integrity of the public key of '{versionName}'; the call can be retried."
            );
        }

        if (publicKey.Algorithm != algorithm)
        {
            throw new CryptographicException(
                $"Google Cloud KMS key version '{versionName}' does not have the algorithm '{algorithm}'."
            );
        }

        if (publicKey.PublicKeyFormat != PublicKey.Types.PublicKeyFormat.NistPqc)
        {
            throw new CryptographicException(
                $"Google Cloud KMS key version '{versionName}' reported a public key that is not in the NIST_PQC format."
            );
        }

        // RFC 9881, RFC 9909 and RFC 9935 give the key's algorithm identifier no parameters and its raw public key as
        // the BIT STRING.
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
                writer.WriteObjectIdentifier(oid);

            writer.WriteBitString(rawPublicKey.Data.Span);
        }

        var length = writer.GetEncodedLength();
        var span = subjectPublicKeyInfo.GetSpan(length);
        writer.Encode(span);
        subjectPublicKeyInfo.Advance(length);
    }

    /// <summary>
    /// Gets the algorithm identifier that RFC 9881, RFC 9909 or RFC 9935 gives the public key of a post-quantum Cloud
    /// KMS algorithm.
    /// </summary>
    /// <param name="algorithm">The Cloud KMS algorithm.</param>
    /// <returns>The algorithm identifier, or <see langword="null"/> for an algorithm that is not post-quantum.</returns>
    // See ADR-1604 decision 9.
    private static string? GetPostQuantumOid(
        CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm algorithm
    ) =>
        algorithm switch
        {
            CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm.PqSignMlDsa44ExternalMu =>
                "2.16.840.1.101.3.4.3.17",
            CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm.PqSignMlDsa65ExternalMu =>
                "2.16.840.1.101.3.4.3.18",
            CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm.PqSignMlDsa87ExternalMu =>
                "2.16.840.1.101.3.4.3.19",
            CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm.PqSignSlhDsaSha2128S =>
                "2.16.840.1.101.3.4.3.20",
            CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm.MlKem768 => "2.16.840.1.101.3.4.4.2",
            CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm.MlKem1024 => "2.16.840.1.101.3.4.4.3",
            _ => null,
        };

    /// <summary>
    /// Checks a decryption's response against its integrity checksums, and copies its plaintext into the caller's
    /// buffer.
    /// </summary>
    /// <param name="keyId">The resource name of the key version that was asked to decrypt.</param>
    /// <param name="response">The service's response.</param>
    /// <param name="plaintext">The buffer that receives the plaintext.</param>
    /// <returns>The number of bytes written to <paramref name="plaintext"/>.</returns>
    /// <exception cref="IOException">The service does not confirm the integrity of the request and
    /// response.</exception>
    /// <exception cref="CryptographicException">The content key does not fit in the buffer.</exception>
    private static int CopyPlaintext(
        string keyId,
        AsymmetricDecryptResponse response,
        Memory<byte> plaintext
    )
    {
        var bytes = response.Plaintext.Span;
        if (
            !response.VerifiedCiphertextCrc32C
            || response.PlaintextCrc32C != GoogleCloudKmsChecksum.Compute(bytes)
        )
        {
            throw new IOException(
                $"Google Cloud KMS did not confirm the integrity of the decryption for '{keyId}'; the call can be retried."
            );
        }

        if (bytes.Length > plaintext.Length)
        {
            throw new CryptographicException(
                $"The content key of Google Cloud KMS key version '{keyId}' does not fit in the buffer."
            );
        }

        bytes.CopyTo(plaintext.Span);
        return bytes.Length;
    }

    /// <summary>
    /// Checks a decapsulation's response against its integrity checksums and the name of the key version, and copies
    /// its shared secret into the caller's buffer.
    /// </summary>
    /// <param name="keyId">The resource name of the key version that was asked to decapsulate.</param>
    /// <param name="response">The service's response.</param>
    /// <param name="sharedSecret">The buffer that receives the shared secret.</param>
    /// <returns>The number of bytes written to <paramref name="sharedSecret"/>.</returns>
    /// <exception cref="IOException">The service does not confirm the integrity of the request and response, or
    /// reports that another key version decapsulated the ciphertext.</exception>
    /// <exception cref="CryptographicException">The shared secret does not fit in the buffer.</exception>
    private static int CopySharedSecret(
        string keyId,
        DecapsulateResponse response,
        Memory<byte> sharedSecret
    )
    {
        var bytes = response.SharedSecret.Span;
        if (
            !response.VerifiedCiphertextCrc32C
            || !response.HasSharedSecretCrc32C
            || response.SharedSecretCrc32C != GoogleCloudKmsChecksum.Compute(bytes)
        )
        {
            throw new IOException(
                $"Google Cloud KMS did not confirm the integrity of the decapsulation for '{keyId}'; the call can be retried."
            );
        }

        if (!string.Equals(response.Name, keyId, StringComparison.Ordinal))
        {
            throw new IOException(
                $"Google Cloud KMS key version '{keyId}' was asked to decapsulate, but the service reports that '{response.Name}' decapsulated the ciphertext; the call can be retried."
            );
        }

        if (bytes.Length > sharedSecret.Length)
        {
            throw new CryptographicException(
                $"The shared secret of Google Cloud KMS key version '{keyId}' does not fit in the buffer."
            );
        }

        bytes.CopyTo(sharedSecret.Span);
        return bytes.Length;
    }

    /// <summary>
    /// Throws when a key identifier is not the name of a Cloud KMS crypto key version.
    /// </summary>
    /// <param name="keyId">The key identifier.</param>
    /// <param name="paramName">The name of the parameter that carries the key identifier, which the exception
    /// names.</param>
    /// <exception cref="ArgumentException">The key identifier is not the name of a crypto key version.</exception>
    private static void ThrowIfNotCryptoKeyVersionName(string keyId, string paramName)
    {
        if (!GoogleCloudKmsKeyName.IsCryptoKeyVersionName(keyId))
        {
            throw new ArgumentException(NotCryptoKeyVersionNameMessage, paramName);
        }
    }

    /// <summary>
    /// Wraps a digest in the field of a Cloud KMS <see cref="Digest"/> that matches its hash algorithm.
    /// </summary>
    /// <param name="digestAlgorithm">The hash algorithm that made the digest.</param>
    /// <param name="digest">The digest.</param>
    /// <returns>The Cloud KMS digest.</returns>
    /// <exception cref="ArgumentException">
    /// Thrown when <paramref name="digestAlgorithm"/> is not SHA-256, SHA-384 or SHA-512.
    /// </exception>
    private static Digest CreateDigest(HashAlgorithmName digestAlgorithm, ByteString digest)
    {
        // Cloud KMS accepts a digest in one of three fields, one for each hash algorithm that its signing algorithms
        // use, so the switch is closed over them.
        if (digestAlgorithm == HashAlgorithmName.SHA256)
        {
            return new Digest { Sha256 = digest };
        }

        if (digestAlgorithm == HashAlgorithmName.SHA384)
        {
            return new Digest { Sha384 = digest };
        }

        if (digestAlgorithm == HashAlgorithmName.SHA512)
        {
            return new Digest { Sha512 = digest };
        }

        throw new ArgumentException(
            $"Cloud KMS does not sign a digest made with '{digestAlgorithm}'.",
            nameof(digestAlgorithm)
        );
    }

    /// <summary>
    /// Merges the settings of a call with a cancellation token.
    /// </summary>
    /// <param name="settings">The settings of the call, such as <see cref="GoogleCloudKmsCallSettings.Retrying"/>.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The settings with the cancellation token.</returns>
    private static CallSettings CreateCallSettings(
        CallSettings settings,
        CancellationToken cancellationToken
    )
    {
        var tokenSettings = CallSettings.FromCancellationToken(cancellationToken);
        return settings.MergedWith(tokenSettings);
    }

    /// <summary>
    /// Creates the map from the wire name of each Cloud KMS algorithm to the member of the client library's enumeration
    /// that has it.
    /// </summary>
    /// <returns>The map, by ordinal wire name.</returns>
    private static FrozenDictionary<
        string,
        CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm
    > CreateKeySpecs()
    {
        var keySpecs = new Dictionary<string, CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm>(
            StringComparer.Ordinal
        );

        foreach (
            var algorithm in Enum.GetValues<CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm>()
        )
        {
            var algorithmName = algorithm.ToString();
            var originalName = typeof(CryptoKeyVersion.Types.CryptoKeyVersionAlgorithm)
                .GetField(algorithmName)
                ?.GetCustomAttribute<OriginalNameAttribute>()
                ?.Name;

            if (originalName is not null)
            {
                keySpecs[originalName] = algorithm;
            }
        }

        return keySpecs.ToFrozenDictionary(StringComparer.Ordinal);
    }
}
