// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Azure;
using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;
using Microsoft.Extensions.Options;
using NCode.Buffers;
using NCode.Secrets.AzureKeyVault.Facades;
using NCode.Secrets.AzureKeyVault.Options;
using NCode.Secrets.RemoteKeys;
using KvSignatureAlgorithm = Azure.Security.KeyVault.Keys.Cryptography.SignatureAlgorithm;

namespace NCode.Secrets.AzureKeyVault;

/// <summary>
/// Provides an implementation of <see cref="IRemoteKeyProvider"/> that creates signing and decryption keys in Azure Key
/// Vault or Managed HSM, signs and unwraps content keys with them, and disables them, so the private half of a key
/// never leaves the service. The provider reaches the service with the credentials of the deployment.
/// </summary>
/// <remarks>
/// <para>
/// Every key the provider creates is a version of the Key Vault key that is named after its group, with the suffix
/// <c>-h</c> for a hardware-protected key and <c>-s</c> for a software-protected one, so an owner's successive keys for
/// one algorithm are the versions of one key. Once that key holds <c>MaxKeyVersions</c> versions, or is deleted, the
/// next key is a version of the key whose name adds <c>-2</c>, <c>-3</c> and so on. The identifier of a key is the
/// identifier of its version, and a result without a version is refused. Key Vault deletes whole keys only, so
/// destroying a key disables its version, and deletes the key, recoverably under the vault's soft delete, once none of
/// its versions is enabled.
/// </para>
/// <para>
/// A signing key is created for signing and verifying only and a decryption key for unwrapping a content key only,
/// tagged under the configured tag prefix with its owner, secret, algorithm, group and deployment, and lists the
/// enabled key versions of its deployment. Key Vault signs a digest, so the provider refuses a row that names no digest
/// algorithm. Key Vault agrees no keys, so the provider holds no key agreement key. The provider refuses a public key
/// that is missing or is not an RSA or an ECC key with a <see cref="CryptographicException"/>, and a response that
/// names another key version or another algorithm than requested with an <see cref="IOException"/>, because the call
/// can be retried. Logs and messages carry identifiers only, never a digest, a signature or a content key.
/// </para>
/// </remarks>
// See ADR-1576.
internal partial class AzureKeyVaultRemoteKeyProvider(
    IAzureKeyVaultClientFactory clientFactory,
    IOptions<AzureKeyVaultRemoteKeyProviderOptions> options
)
    : IRemoteKeyProvider,
        IRemotePublicKeyReader,
        IRemoteKeySigner,
        IRemoteKeyDecryptor,
        IRemoteKeyManager
{
    /// <summary>
    /// The most characters a domain name has.
    /// </summary>
    private const int MaxDomainNameLength = 253;

    /// <summary>
    /// Gets the regular expression that a domain name must match: at least two labels of ASCII letters, digits and
    /// inner hyphens.
    /// </summary>
    /// <returns>The generated <see cref="Regex"/> for a domain name.</returns>
    [GeneratedRegex(
        @"^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+\z"
    )]
    private static partial Regex DomainNamePattern();

    /// <summary>
    /// The message of the <see cref="ArgumentException"/> for a request that carries an access, which the service
    /// can't take on yet.
    /// </summary>
    private const string NoAccessMessage = "The Azure Key Vault service takes on no access yet.";

    /// <summary>
    /// The message that says an identity is not that of a Microsoft Entra directory.
    /// </summary>
    private const string NotDirectoryMessage =
        "The identity is not the identifier or domain name of a Microsoft Entra directory.";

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
    /// The suffix of the name of a hardware-protected key.
    /// </summary>
    internal const string HardwareSuffix = "-h";

    /// <summary>
    /// The suffix of the name of a software-protected key.
    /// </summary>
    internal const string SoftwareSuffix = "-s";

    /// <summary>
    /// The number of names that the provider tries for a group's next key before it gives up: the group's key and the
    /// keys that follow it once each holds the most versions or is deleted.
    /// </summary>
    private const int MaxKeyGenerations = 100;

    /// <summary>
    /// The name of the tag that carries the identifier of the owner of a key.
    /// </summary>
    internal const string OwnerTagName = "owner";

    /// <summary>
    /// The name of the tag that carries the identifier of the secret of a key.
    /// </summary>
    internal const string SecretTagName = "secret";

    /// <summary>
    /// The name of the tag that carries the JOSE algorithm of a key.
    /// </summary>
    internal const string AlgorithmTagName = "algorithm";

    /// <summary>
    /// The name of the tag that carries the group of a key, the name of the stable key whose versions are one owner's
    /// successive keys.
    /// </summary>
    internal const string GroupTagName = "group";

    /// <summary>
    /// The name of the tag that carries the deployment that created a key.
    /// </summary>
    internal const string DeploymentTagName = "deployment";

    /// <summary>
    /// The message of the <see cref="ArgumentException"/> for a key identifier that is not that of a Key Vault key
    /// version.
    /// </summary>
    private const string NotKeyVersionIdMessage =
        "The key identifier is not that of a Key Vault key version.";

    /// <summary>
    /// The number of bytes a <c>SubjectPublicKeyInfo</c> export first asks the writer for before it doubles the request.
    /// </summary>
    // The key model's keys start their SubjectPublicKeyInfo export at the same size (AsymmetricSecretKey).
    private const int SubjectPublicKeyInfoInitialSizeHint = 512;

    /// <summary>
    /// Gets the name of a tag: the configured tag prefix, a hyphen and the tag's own name, such as <c>my-app-owner</c>.
    /// </summary>
    /// <param name="tagPrefix">The configured tag prefix.</param>
    /// <param name="name">The tag's own name, such as <see cref="OwnerTagName"/>.</param>
    /// <returns>The name of the tag.</returns>
    internal static string GetTagKey(string tagPrefix, string name) => $"{tagPrefix}-{name}";

    /// <summary>
    /// Gets the factory whose clients reach Azure Key Vault or Managed HSM with the deployment's own identity.
    /// </summary>
    private IAzureKeyVaultClientFactory ClientFactory { get; } = clientFactory;

    /// <summary>
    /// Gets the options that name the vault, the tag prefix and whether the keys the provider creates are
    /// hardware-protected.
    /// </summary>
    private IOptions<AzureKeyVaultRemoteKeyProviderOptions> ProviderOptions { get; } = options;

    /// <inheritdoc />
    public string Name => RemoteKeyProviderNames.AzureKeyVault;

    /// <inheritdoc />
    public bool TryValidateKeyId(string keyId, [NotNullWhen(false)] out string? failure)
    {
        ArgumentNullException.ThrowIfNull(keyId);

        if (AzureKeyVaultKeyId.IsKeyVersionId(keyId))
        {
            failure = null;
            return true;
        }

        failure = NotKeyVersionIdMessage;
        return false;
    }

    /// <inheritdoc />
    public bool TryValidateIdentity(string identity, [NotNullWhen(false)] out string? failure)
    {
        ArgumentNullException.ThrowIfNull(identity);

        if (
            Guid.TryParseExact(identity, "D", out _)
            || (identity.Length <= MaxDomainNameLength && DomainNamePattern().IsMatch(identity))
        )
        {
            failure = null;
            return true;
        }

        failure = NotDirectoryMessage;
        return false;
    }

    /// <inheritdoc />
    public bool TryGetLocation(string keyId, [NotNullWhen(true)] out string? location)
    {
        ArgumentNullException.ThrowIfNull(keyId);

        // A Key Vault identifier names a vault, not a region.
        location = null;
        return false;
    }

    /// <inheritdoc />
    /// <exception cref="InvalidOperationException">
    /// Thrown when the configured vault URI or tag prefix is not set.
    /// </exception>
    /// <exception cref="ArgumentException">
    /// Thrown when the algorithm of <paramref name="request"/> is not for an RSA or an ECC key, or an ECC key without a
    /// curve.
    /// </exception>
    /// <exception cref="CryptographicException">
    /// Thrown when the service creates a key whose identifier is not that of a key version.
    /// </exception>
    public async ValueTask<RemoteKeyCreationResult> CreateKeyAsync(
        RemoteKeyCreationRequest request,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);

        var providerOptions = ProviderOptions.Value;
        if (string.IsNullOrEmpty(providerOptions.VaultUri))
        {
            throw new InvalidOperationException(
                "SecretProtection:RemoteKeyProviders:AzureKeyVault:VaultUri is not set."
            );
        }

        var tagPrefix = GetTagPrefix();

        var vaultUri = new Uri(providerOptions.VaultUri);
        var hardwareProtected = providerOptions.HardwareProtected;
        var baseName = request.GroupName + (hardwareProtected ? HardwareSuffix : SoftwareSuffix);
        var maxKeyVersions = providerOptions.MaxKeyVersions;

        // Refuse a secret type that Key Vault does not hold before any call.
        _ = BuildKeyOptions(request, baseName, hardwareProtected, tagPrefix);

        // See ADR-1733 decision 2.
        KeyVaultKey? key = null;
        for (var generation = 1; key is null; generation++)
        {
            if (generation > MaxKeyGenerations)
            {
                throw new InvalidOperationException(
                    $"Azure Key Vault holds no free key name for the group '{request.GroupName}' among its first {MaxKeyGenerations} names."
                );
            }

            var name = GetKeyName(baseName, generation);
            var count = await CountKeyVersionsAsync(
                    vaultUri,
                    name,
                    maxKeyVersions,
                    cancellationToken
                )
                .ConfigureAwait(false);
            if (count >= maxKeyVersions)
            {
                continue;
            }

            var createOptions = BuildKeyOptions(request, name, hardwareProtected, tagPrefix);
            try
            {
                key = await CreateKeyVersionAsync(vaultUri, createOptions, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (RequestFailedException exception)
                when (exception.Status == (int)HttpStatusCode.Conflict)
            {
                // A deleted key that the vault still keeps holds the name.
            }
        }

        var keyId = key.Id?.AbsoluteUri;
        if (!AzureKeyVaultKeyId.IsKeyVersionId(keyId))
        {
            throw new CryptographicException(
                "Azure Key Vault created a key whose identifier is not that of a key version."
            );
        }

        return new RemoteKeyCreationResult { KeyId = keyId };
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentException">
    /// Thrown when the key identifier of <paramref name="request"/> is not that of a Key Vault key version.
    /// </exception>
    /// <exception cref="IOException">
    /// Thrown when the service reports a key of another identifier than requested.
    /// </exception>
    /// <exception cref="CryptographicException">
    /// Thrown when the service reports a key that holds no public key or is not an RSA or an ECC key.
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
        if (!AzureKeyVaultKeyId.IsKeyVersionId(keyId))
        {
            throw new ArgumentException(NotKeyVersionIdMessage, nameof(request));
        }

        var keyUri = new Uri(keyId);
        var identifier = new KeyVaultKeyIdentifier(keyUri);

        var response = await ClientFactory
            .ExecuteKeyClientAsync(
                identifier.VaultUri,
                (client, token) =>
                {
                    var getKeyTask = client.GetKeyAsync(identifier.Name, identifier.Version, token);
                    return new ValueTask<Response<KeyVaultKey>>(getKeyTask);
                },
                cancellationToken
            )
            .ConfigureAwait(false);

        var key = response.Value;
        if (!string.Equals(key.Id?.AbsoluteUri, keyId, StringComparison.Ordinal))
        {
            throw new IOException(
                $"Azure Key Vault key '{keyId}' was asked for its public key, but the service reports the public key of another key."
            );
        }

        if (key.Key is null)
        {
            throw new CryptographicException($"Azure Key Vault key '{keyId}' holds no public key.");
        }

        var requiredOperation = GetRequiredOperation(request.Algorithm);
        if (!key.KeyOperations.Contains(requiredOperation))
        {
            throw new CryptographicException(
                $"Azure Key Vault key '{keyId}' does not allow the '{requiredOperation}' operation."
            );
        }

        WriteSubjectPublicKeyInfo(key, keyId, subjectPublicKeyInfo);
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentException">
    /// Thrown when the key identifier of <paramref name="request"/> is not that of a Key Vault key version, or the
    /// algorithm of the request names no digest algorithm.
    /// </exception>
    /// <exception cref="IOException">
    /// Thrown when the service reports that another key version or another algorithm made the signature.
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
        if (!AzureKeyVaultKeyId.IsKeyVersionId(keyId))
        {
            throw new ArgumentException(NotKeyVersionIdMessage, nameof(request));
        }

        var row = request.Algorithm;
        if (row.DigestAlgorithm is null)
        {
            throw new ArgumentException(
                $"Azure Key Vault signs a digest, but the algorithm '{row.Algorithm}' names no digest algorithm.",
                nameof(request)
            );
        }

        var algorithm = new KvSignatureAlgorithm(row.SigningAlgorithm);

        // The SDK takes an array of exactly the digest's length, so the digest is copied.
        var digest = request.Data.ToArray();

        var result = await ClientFactory
            .ExecuteAsync(
                keyId,
                (client, token) =>
                {
                    var signTask = client.SignAsync(algorithm, digest, token);
                    return new ValueTask<SignResult>(signTask);
                },
                cancellationToken
            )
            .ConfigureAwait(false);

        if (
            result.KeyId is not { } resultKeyId
            || !AzureKeyVaultKeyId.IsVersionOf(resultKeyId, keyId)
        )
        {
            throw new IOException(
                $"Azure Key Vault key '{keyId}' was asked to sign, but the service reports another key made the signature."
            );
        }

        if (result.Algorithm != algorithm)
        {
            throw new IOException(
                $"Azure Key Vault key '{keyId}' was asked to sign with '{row.SigningAlgorithm}', but the service reports another algorithm made the signature."
            );
        }

        var length = result.Signature.Length;
        if (length > signature.Length)
        {
            throw new CryptographicException(
                $"The signature of Azure Key Vault key '{keyId}' does not fit in the buffer."
            );
        }

        result.Signature.CopyTo(signature);
        return length;
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentException">
    /// Thrown when the key identifier of <paramref name="request"/> is not that of a Key Vault key version.
    /// </exception>
    /// <exception cref="IOException">
    /// Thrown when the service reports that another key version or another algorithm unwrapped the content key.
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
        if (!AzureKeyVaultKeyId.IsKeyVersionId(keyId))
        {
            throw new ArgumentException(NotKeyVersionIdMessage, nameof(request));
        }

        var row = request.Algorithm;
        var algorithm = new KeyWrapAlgorithm(row.EncryptionAlgorithm);

        // The SDK takes an array, so the ciphertext is copied.
        var encryptedKey = request.Ciphertext.ToArray();

        UnwrapResult result;
        try
        {
            result = await ClientFactory
                .ExecuteAsync(
                    keyId,
                    (client, token) =>
                    {
                        var unwrapTask = client.UnwrapKeyAsync(algorithm, encryptedKey, token);
                        return new ValueTask<UnwrapResult>(unwrapTask);
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (RequestFailedException exception)
            when (exception.Status == (int)HttpStatusCode.BadRequest)
        {
            throw new CryptographicException(
                $"Azure Key Vault key '{keyId}' refused the ciphertext.",
                exception
            );
        }

        // The SDK hands over an array that nothing else references and leaves the unwrapped key in it, so it is
        // zeroed once copied.
        var key = result.Key;
        try
        {
            if (
                result.KeyId is not { } resultKeyId
                || !AzureKeyVaultKeyId.IsVersionOf(resultKeyId, keyId)
            )
            {
                throw new IOException(
                    $"Azure Key Vault key '{keyId}' was asked to unwrap a key, but the service reports another key unwrapped it."
                );
            }

            if (result.Algorithm != algorithm)
            {
                throw new IOException(
                    $"Azure Key Vault key '{keyId}' was asked to unwrap with '{row.EncryptionAlgorithm}', but the service reports another algorithm unwrapped it."
                );
            }

            var length = key.Length;
            if (length > plaintext.Length)
            {
                throw new CryptographicException(
                    $"The content key of Azure Key Vault key '{keyId}' does not fit in the buffer."
                );
            }

            key.CopyTo(plaintext);
            return length;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <inheritdoc />
    /// <exception cref="NotSupportedException">
    /// Always thrown, because Azure Key Vault agrees no keys.
    /// </exception>
    public ValueTask<int> DeriveSharedSecretAsync(
        RemoteKeyAgreementRequest request,
        Memory<byte> sharedSecret,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException("Azure Key Vault agrees no keys.");

    /// <inheritdoc />
    /// <exception cref="NotSupportedException">
    /// Always thrown, because Azure Key Vault holds no key encapsulation key.
    /// </exception>
    // See ADR-1604 decision 6.
    public ValueTask<int> DecapsulateAsync(
        RemoteDecapsulationRequest request,
        Memory<byte> sharedSecret,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException("Azure Key Vault holds no key encapsulation key.");

    /// <inheritdoc />
    /// <exception cref="ArgumentException">
    /// Thrown when <paramref name="keyId"/> is not that of a Key Vault key version.
    /// </exception>
    public async ValueTask DestroyKeyAsync(string keyId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(keyId);

        if (!AzureKeyVaultKeyId.IsKeyVersionId(keyId))
        {
            throw new ArgumentException(NotKeyVersionIdMessage, nameof(keyId));
        }

        // The key lives in the vault that its identifier names, which stays right when the configured vault changes.
        var keyUri = new Uri(keyId);
        var authority = keyUri.GetLeftPart(UriPartial.Authority);
        var vaultUri = new Uri(authority);
        var properties = new KeyProperties(keyUri) { Enabled = false };

        try
        {
            await ClientFactory
                .ExecuteKeyClientAsync(
                    vaultUri,
                    (client, token) =>
                    {
                        var updateTask = client.UpdateKeyPropertiesAsync(
                            properties,
                            keyOperations: null,
                            token
                        );
                        return new ValueTask<Response<KeyVaultKey>>(updateTask);
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (RequestFailedException exception)
            when (exception.Status == (int)HttpStatusCode.NotFound)
        {
            // The key version is already deleted.
            return;
        }

        var name = new KeyVaultKeyIdentifier(keyUri).Name;
        await DeleteKeyWithoutEnabledVersionAsync(vaultUri, name, cancellationToken)
            .ConfigureAwait(false);
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentException">
    /// Thrown when <paramref name="keyId"/> is not that of a Key Vault key version.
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

        if (!AzureKeyVaultKeyId.IsKeyVersionId(keyId))
        {
            throw new ArgumentException(NotKeyVersionIdMessage, nameof(keyId));
        }

        // The key lives in the vault that its identifier names, which stays right when the configured vault changes.
        var keyUri = new Uri(keyId);
        var identifier = new KeyVaultKeyIdentifier(keyUri);
        var tagPrefix = GetTagPrefix();
        var deploymentTagKey = GetTagKey(tagPrefix, DeploymentTagName);

        try
        {
            await ClientFactory
                .ExecuteKeyClientAsync(
                    identifier.VaultUri,
                    async (client, token) =>
                    {
                        // An update replaces the whole tag map, so the other tags are read first and written back.
                        var current = await client
                            .GetKeyAsync(identifier.Name, identifier.Version, token)
                            .ConfigureAwait(false);

                        var properties = current.Value.Properties;
                        properties.Tags[deploymentTagKey] = deployment;

                        return await client
                            .UpdateKeyPropertiesAsync(properties, keyOperations: null, token)
                            .ConfigureAwait(false);
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (RequestFailedException exception)
            when (exception.Status == (int)HttpStatusCode.NotFound)
        {
            // The key version is already deleted.
        }
    }

    /// <inheritdoc />
    public bool IsInLocation(string keyId)
    {
        ArgumentNullException.ThrowIfNull(keyId);

        var vaultUri = ProviderOptions.Value.VaultUri;
        if (!Uri.TryCreate(vaultUri, UriKind.Absolute, out var vault))
        {
            return false;
        }

        if (!AzureKeyVaultKeyId.IsKeyVersionId(keyId))
        {
            return false;
        }

        var keyUri = new Uri(keyId);
        return Uri.Compare(
                keyUri,
                vault,
                UriComponents.SchemeAndServer,
                UriFormat.SafeUnescaped,
                StringComparison.OrdinalIgnoreCase
            ) == 0;
    }

    /// <inheritdoc />
    /// <exception cref="InvalidOperationException">
    /// Thrown when the configured vault URI or tag prefix is not set.
    /// </exception>
    public async IAsyncEnumerable<RemoteKeyListing> ListKeysAsync(
        RemoteKeyListRequest request,
        [EnumeratorCancellation] CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);

        var providerOptions = ProviderOptions.Value;
        if (string.IsNullOrEmpty(providerOptions.VaultUri))
        {
            throw new InvalidOperationException(
                "SecretProtection:RemoteKeyProviders:AzureKeyVault:VaultUri is not set."
            );
        }

        var tagPrefix = GetTagPrefix();
        var groupTagKey = GetTagKey(tagPrefix, GroupTagName);

        var vaultUri = new Uri(providerOptions.VaultUri);

        var names = await ClientFactory
            .ExecuteKeyClientAsync(
                vaultUri,
                async (client, token) =>
                {
                    var result = new List<string>();
                    await foreach (
                        var properties in client
                            .GetPropertiesOfKeysAsync(token)
                            .ConfigureAwait(false)
                    )
                    {
                        if (properties.Tags.ContainsKey(groupTagKey))
                        {
                            result.Add(properties.Name);
                        }
                    }

                    return result;
                },
                cancellationToken
            )
            .ConfigureAwait(false);

        foreach (var name in names)
        {
            var versions = await ClientFactory
                .ExecuteKeyClientAsync(
                    vaultUri,
                    async (client, token) =>
                    {
                        var result = new List<KeyProperties>();
                        await foreach (
                            var properties in client
                                .GetPropertiesOfKeyVersionsAsync(name, token)
                                .ConfigureAwait(false)
                        )
                        {
                            result.Add(properties);
                        }

                        return result;
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);

            foreach (var properties in versions)
            {
                var listing = CreateListing(properties, request.Deployment, tagPrefix);
                if (listing is not null)
                {
                    yield return listing;
                }
            }
        }
    }

    /// <summary>
    /// Gets the configured tag prefix, which the name of every tag that the provider writes or reads begins with.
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
                "SecretProtection:RemoteKeyProviders:AzureKeyVault:TagPrefix is not set."
            );
        }

        return tagPrefix;
    }

    /// <summary>
    /// Creates the listing of a key version when it is enabled, its group tag under the tag prefix is set and its
    /// deployment tag equals the requested deployment.
    /// </summary>
    /// <param name="properties">The properties of the key version.</param>
    /// <param name="deployment">The deployment whose keys are listed.</param>
    /// <param name="tagPrefix">The configured tag prefix, which the names of the tags read begin with.</param>
    /// <returns>
    /// The listing of the key version, or <see langword="null"/> when it is not one of the deployment's enabled keys.
    /// </returns>
    private static RemoteKeyListing? CreateListing(
        KeyProperties properties,
        string deployment,
        string tagPrefix
    )
    {
        if (properties.Enabled != true)
        {
            return null;
        }

        var tags = properties.Tags;
        var deploymentTagKey = GetTagKey(tagPrefix, DeploymentTagName);
        if (
            !tags.TryGetValue(deploymentTagKey, out var tagDeployment)
            || !string.Equals(tagDeployment, deployment, StringComparison.Ordinal)
        )
        {
            return null;
        }

        var groupTagKey = GetTagKey(tagPrefix, GroupTagName);
        if (!tags.TryGetValue(groupTagKey, out var groupName) || string.IsNullOrEmpty(groupName))
        {
            return null;
        }

        if (properties.Id is not { } id || properties.CreatedOn is not { } createdOn)
        {
            return null;
        }

        var ownerTagKey = GetTagKey(tagPrefix, OwnerTagName);
        var secretTagKey = GetTagKey(tagPrefix, SecretTagName);
        return new RemoteKeyListing
        {
            KeyId = id.AbsoluteUri,
            GroupName = groupName,
            CreatedWhen = createdOn,
            OwnerId = tags.TryGetValue(ownerTagKey, out var ownerId) ? ownerId : null,
            SecretId = tags.TryGetValue(secretTagKey, out var secretId) ? secretId : null,
        };
    }

    /// <summary>
    /// Creates the options of an RSA key of the request's key size, with the operations of the request's row and the
    /// tags under the tag prefix.
    /// </summary>
    /// <param name="request">The key to create.</param>
    /// <param name="name">The name of the Key Vault key.</param>
    /// <param name="hardwareProtected">Whether the key is protected by a hardware security module.</param>
    /// <param name="tagPrefix">The configured tag prefix.</param>
    /// <returns>
    /// The options of the key.
    /// </returns>
    private static CreateRsaKeyOptions CreateRsaOptions(
        RemoteKeyCreationRequest request,
        string name,
        bool hardwareProtected,
        string tagPrefix
    )
    {
        var options = new CreateRsaKeyOptions(name, hardwareProtected)
        {
            KeySize = request.Algorithm.KeySizeBits,
        };

        AddOperationsAndTags(options, request, tagPrefix);
        return options;
    }

    /// <summary>
    /// Creates the options of an ECC key on the request's curve, with the operations of the request's row and the tags
    /// under the tag prefix.
    /// </summary>
    /// <param name="request">The key to create.</param>
    /// <param name="name">The name of the Key Vault key.</param>
    /// <param name="hardwareProtected">Whether the key is protected by a hardware security module.</param>
    /// <param name="tagPrefix">The configured tag prefix.</param>
    /// <returns>
    /// The options of the key.
    /// </returns>
    /// <exception cref="ArgumentException">
    /// Thrown when the algorithm of <paramref name="request"/> names no curve.
    /// </exception>
    private static CreateEcKeyOptions CreateEcOptions(
        RemoteKeyCreationRequest request,
        string name,
        bool hardwareProtected,
        string tagPrefix
    )
    {
        var curve = request.Algorithm.Curve;
        if (string.IsNullOrEmpty(curve))
        {
            throw new ArgumentException(
                $"The algorithm '{request.Algorithm.Algorithm}' of an ECC key names no curve.",
                nameof(request)
            );
        }

        var options = new CreateEcKeyOptions(name, hardwareProtected)
        {
            CurveName = new KeyCurveName(curve),
        };

        AddOperationsAndTags(options, request, tagPrefix);
        return options;
    }

    /// <summary>
    /// Gets the key operation that a key must allow to serve a row: signing for a signing row and unwrapping a key for
    /// a decryption row.
    /// </summary>
    /// <param name="row">The algorithm row that the key serves.</param>
    /// <returns>The <see cref="KeyOperation"/> that the key must allow.</returns>
    /// <exception cref="ArgumentException">
    /// Thrown when <paramref name="row"/> is not a signing or decryption row.
    /// </exception>
    private static KeyOperation GetRequiredOperation(RemoteKeyAlgorithm row) =>
        row switch
        {
            RemoteSigningAlgorithm => KeyOperation.Sign,
            RemoteDecryptionAlgorithm => KeyOperation.UnwrapKey,
            _ => throw new ArgumentException(
                $"The algorithm '{row.Algorithm}' is not a signing or decryption row.",
                nameof(row)
            ),
        };

    /// <summary>
    /// Adds the operations of the request's row, and the tags under the tag prefix that name the key's owner, secret,
    /// algorithm, group and deployment, to the options of a key.
    /// </summary>
    /// <param name="options">The options of the key to create.</param>
    /// <param name="request">The key to create.</param>
    /// <param name="tagPrefix">The configured tag prefix.</param>
    /// <exception cref="ArgumentException">
    /// Thrown when the algorithm of <paramref name="request"/> is not a signing or decryption row.
    /// </exception>
    private static void AddOperationsAndTags(
        CreateKeyOptions options,
        RemoteKeyCreationRequest request,
        string tagPrefix
    )
    {
        switch (request.Algorithm)
        {
            case RemoteSigningAlgorithm:
                options.KeyOperations.Add(KeyOperation.Sign);
                options.KeyOperations.Add(KeyOperation.Verify);
                break;
            case RemoteDecryptionAlgorithm:
                options.KeyOperations.Add(KeyOperation.UnwrapKey);
                break;
            default:
                throw new ArgumentException(
                    $"The algorithm '{request.Algorithm.Algorithm}' is not a signing or decryption row.",
                    nameof(request)
                );
        }

        options.Tags[GetTagKey(tagPrefix, OwnerTagName)] = request.OwnerId;
        options.Tags[GetTagKey(tagPrefix, SecretTagName)] = request.SecretId;
        options.Tags[GetTagKey(tagPrefix, AlgorithmTagName)] = request.Algorithm.Algorithm;
        options.Tags[GetTagKey(tagPrefix, GroupTagName)] = request.GroupName;
        options.Tags[GetTagKey(tagPrefix, DeploymentTagName)] = request.Deployment;
    }

    /// <summary>
    /// Gets the name of a group's key of a generation: <paramref name="baseName"/> for the first, then such as
    /// <c>group-1-h-2</c>.
    /// </summary>
    /// <param name="baseName">The name of the group's first key.</param>
    /// <param name="generation">The generation of the key, from 1.</param>
    /// <returns>The name of the key of the generation.</returns>
    private static string GetKeyName(string baseName, int generation) =>
        generation == 1
            ? baseName
            : string.Create(CultureInfo.InvariantCulture, $"{baseName}-{generation}");

    /// <summary>
    /// Counts a key's versions up to <paramref name="bound"/>; a key that is missing or can't be listed counts none.
    /// </summary>
    /// <param name="vaultUri">The URI of the vault.</param>
    /// <param name="name">The name of the key.</param>
    /// <param name="bound">The count at which to stop listing.</param>
    /// <param name="cancellationToken">The token that cancels the call.</param>
    /// <returns>
    /// The number of versions, which stops at <paramref name="bound"/>; a 403 or a 404 from the vault counts 0.
    /// </returns>
    private async ValueTask<int> CountKeyVersionsAsync(
        Uri vaultUri,
        string name,
        int bound,
        CancellationToken cancellationToken
    )
    {
        try
        {
            return await ClientFactory
                .ExecuteKeyClientAsync(
                    vaultUri,
                    async (client, token) =>
                    {
                        var count = 0;
                        await foreach (
                            var _ in client
                                .GetPropertiesOfKeyVersionsAsync(name, token)
                                .ConfigureAwait(false)
                        )
                        {
                            if (++count >= bound)
                            {
                                break;
                            }
                        }

                        return count;
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (RequestFailedException exception)
            when (exception.Status is (int)HttpStatusCode.NotFound or (int)HttpStatusCode.Forbidden)
        {
            // The key does not exist, or the identity may not list its versions.
            return 0;
        }
    }

    /// <summary>
    /// Creates the options of a key of the request's secret type under a name.
    /// </summary>
    /// <param name="request">The key to create.</param>
    /// <param name="name">The name of the key.</param>
    /// <param name="hardwareProtected">Whether the key is hardware protected.</param>
    /// <param name="tagPrefix">The configured tag prefix.</param>
    /// <returns>The options of an RSA or an ECC key under <paramref name="name"/>.</returns>
    /// <exception cref="ArgumentException">Thrown when Key Vault holds no key of the request's secret type.</exception>
    private static CreateKeyOptions BuildKeyOptions(
        RemoteKeyCreationRequest request,
        string name,
        bool hardwareProtected,
        string tagPrefix
    ) =>
        request.Algorithm.SecretType switch
        {
            SecretKeyTypes.Rsa => CreateRsaOptions(request, name, hardwareProtected, tagPrefix),
            SecretKeyTypes.Ecc => CreateEcOptions(request, name, hardwareProtected, tagPrefix),
            _ => throw new ArgumentException(
                $"The secret type '{request.Algorithm.SecretType}' is not one that Azure Key Vault holds.",
                nameof(request)
            ),
        };

    /// <summary>
    /// Creates an RSA or an ECC key, or a new version of one, from the options <see cref="BuildKeyOptions"/> built.
    /// </summary>
    /// <param name="vaultUri">The URI of the vault.</param>
    /// <param name="createOptions">The options <see cref="BuildKeyOptions"/> built.</param>
    /// <param name="cancellationToken">The token that cancels the call.</param>
    /// <returns>The created key.</returns>
    private ValueTask<KeyVaultKey> CreateKeyVersionAsync(
        Uri vaultUri,
        CreateKeyOptions createOptions,
        CancellationToken cancellationToken
    ) =>
        createOptions switch
        {
            CreateRsaKeyOptions rsaOptions => CreateRsaKeyAsync(
                vaultUri,
                rsaOptions,
                cancellationToken
            ),
            CreateEcKeyOptions ecOptions => CreateEcKeyAsync(
                vaultUri,
                ecOptions,
                cancellationToken
            ),
            _ => throw new ArgumentException(
                "The options are not those of an RSA or an ECC key.",
                nameof(createOptions)
            ),
        };

    /// <summary>
    /// Deletes a Key Vault key, recoverably under the vault's soft delete, when it has versions, none of them is
    /// enabled, and each one's recovery level is recoverable. A key the identity may not list or delete is left as it is.
    /// </summary>
    /// <param name="vaultUri">The URI of the vault.</param>
    /// <param name="name">The name of the key.</param>
    /// <param name="cancellationToken">The token that cancels the call.</param>
    // See ADR-1733 decision 1.
    private async ValueTask DeleteKeyWithoutEnabledVersionAsync(
        Uri vaultUri,
        string name,
        CancellationToken cancellationToken
    )
    {
        bool deletable;
        try
        {
            deletable = await ClientFactory
                .ExecuteKeyClientAsync(
                    vaultUri,
                    async (client, token) =>
                    {
                        var any = false;
                        await foreach (
                            var properties in client
                                .GetPropertiesOfKeyVersionsAsync(name, token)
                                .ConfigureAwait(false)
                        )
                        {
                            // A version whose state is unknown counts as enabled, and a vault without soft delete
                            // would delete the key for good.
                            if (
                                properties.Enabled != false
                                || !IsRecoverable(properties.RecoveryLevel)
                            )
                            {
                                return false;
                            }

                            any = true;
                        }

                        return any;
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (RequestFailedException exception)
            when (exception.Status is (int)HttpStatusCode.NotFound or (int)HttpStatusCode.Forbidden)
        {
            // The key is already deleted, or the identity may not list its versions.
            return;
        }

        if (!deletable)
        {
            return;
        }

        try
        {
            await ClientFactory
                .ExecuteKeyClientAsync(
                    vaultUri,
                    (client, token) =>
                    {
                        var deleteTask = client.StartDeleteKeyAsync(name, token);
                        return new ValueTask<DeleteKeyOperation>(deleteTask);
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        catch (RequestFailedException exception)
            when (exception.Status
                    is (int)HttpStatusCode.NotFound
                        or (int)HttpStatusCode.Forbidden
                        or (int)HttpStatusCode.Conflict
            )
        {
            // The key is already deleted, the identity may not delete it, or another call is deleting it.
        }
    }

    /// <summary>
    /// Gets whether a recovery level, such as <c>Recoverable+Purgeable</c> but not <c>Purgeable</c>, is recoverable.
    /// </summary>
    /// <param name="recoveryLevel">The recovery level of a key version, or <see langword="null"/>.</param>
    /// <returns><see langword="true"/> when the key may be deleted, and <see langword="false"/> otherwise.</returns>
    private static bool IsRecoverable(string? recoveryLevel) =>
        recoveryLevel is not null
        && recoveryLevel.Contains("Recoverable", StringComparison.Ordinal);

    /// <summary>
    /// Creates an RSA key, or a new version of one, in the vault with the client that never retries, because a retried
    /// creation could leave an extra key version behind.
    /// </summary>
    /// <param name="vaultUri">The URI of the vault that holds the key.</param>
    /// <param name="createOptions">The name, size, operations and tags of the key to create.</param>
    /// <param name="cancellationToken">The token that cancels the call.</param>
    /// <returns>The key that the service created.</returns>
    private async ValueTask<KeyVaultKey> CreateRsaKeyAsync(
        Uri vaultUri,
        CreateRsaKeyOptions createOptions,
        CancellationToken cancellationToken
    )
    {
        var response = await ClientFactory
            .ExecuteKeyClientWithoutRetryAsync(
                vaultUri,
                (client, token) =>
                {
                    var createTask = client.CreateRsaKeyAsync(createOptions, token);
                    return new ValueTask<Response<KeyVaultKey>>(createTask);
                },
                cancellationToken
            )
            .ConfigureAwait(false);

        return response.Value;
    }

    /// <summary>
    /// Creates an ECC key, or a new version of one, in the vault with the client that never retries, because a retried
    /// creation could leave an extra key version behind.
    /// </summary>
    /// <param name="vaultUri">The URI of the vault that holds the key.</param>
    /// <param name="createOptions">The name, curve, operations and tags of the key to create.</param>
    /// <param name="cancellationToken">The token that cancels the call.</param>
    /// <returns>The key that the service created.</returns>
    private async ValueTask<KeyVaultKey> CreateEcKeyAsync(
        Uri vaultUri,
        CreateEcKeyOptions createOptions,
        CancellationToken cancellationToken
    )
    {
        var response = await ClientFactory
            .ExecuteKeyClientWithoutRetryAsync(
                vaultUri,
                (client, token) =>
                {
                    var createTask = client.CreateEcKeyAsync(createOptions, token);
                    return new ValueTask<Response<KeyVaultKey>>(createTask);
                },
                cancellationToken
            )
            .ConfigureAwait(false);

        return response.Value;
    }

    /// <summary>
    /// Writes the <c>SubjectPublicKeyInfo</c> of the public key of a Key Vault key to the destination.
    /// </summary>
    /// <param name="key">The key whose public half is written.</param>
    /// <param name="keyId">The identifier of the key, which the failure messages carry.</param>
    /// <param name="destination">The writer that receives the <c>SubjectPublicKeyInfo</c> DER.</param>
    /// <exception cref="CryptographicException">
    /// Thrown when the key holds no public key, the public key cannot be read, or the key is not an RSA or an ECC key.
    /// </exception>
    private static void WriteSubjectPublicKeyInfo(
        KeyVaultKey key,
        string keyId,
        IBufferWriter<byte> destination
    )
    {
        if (key.Key is not { } webKey)
        {
            throw new CryptographicException($"Azure Key Vault key '{keyId}' holds no public key.");
        }

        try
        {
            if (webKey.KeyType == KeyType.Rsa || webKey.KeyType == KeyType.RsaHsm)
            {
                using var rsa = webKey.ToRSA();
                WriteSubjectPublicKeyInfo(rsa, destination);
                return;
            }

            if (webKey.KeyType == KeyType.Ec || webKey.KeyType == KeyType.EcHsm)
            {
                using var ecdsa = webKey.ToECDsa();
                WriteSubjectPublicKeyInfo(ecdsa, destination);
                return;
            }
        }
        // The SDK's conversions refuse a malformed public key with these types; the platform's import throws CryptographicException.
        catch (Exception exception)
            when (exception
                    is InvalidOperationException
                        or ArgumentException
                        or NotSupportedException
            )
        {
            throw new CryptographicException(
                $"The key '{keyId}' holds a public key that cannot be read.",
                exception
            );
        }

        throw new CryptographicException(
            $"Azure Key Vault key '{keyId}' is not an RSA or an ECC key."
        );
    }

    /// <summary>
    /// Writes the <c>SubjectPublicKeyInfo</c> of the specified key to the destination, asking the writer for a larger
    /// span until the export succeeds.
    /// </summary>
    /// <param name="algorithm">The key whose public half is written.</param>
    /// <param name="destination">The writer that receives the <c>SubjectPublicKeyInfo</c> DER.</param>
    private static void WriteSubjectPublicKeyInfo(
        AsymmetricAlgorithm algorithm,
        IBufferWriter<byte> destination
    )
    {
        BufferWriter.WriteWithGrowth(
            destination,
            algorithm,
            static (source, span, out written) =>
                source.TryExportSubjectPublicKeyInfo(span, out written),
            SubjectPublicKeyInfoInitialSizeHint
        );
    }
}
