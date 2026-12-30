// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Azure.Security.KeyVault.Keys.Cryptography;
using Microsoft.Extensions.Options;
using NCode.Secrets.AzureKeyVault.Facades;
using NCode.Secrets.AzureKeyVault.Options;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.AzureKeyVault;

/// <summary>
/// Provides an implementation of <see cref="IRemoteKeyWrapper"/> that wraps and unwraps keys with an RSA key held in
/// Azure Key Vault or Managed HSM, through <c>wrapKey</c> and <c>unwrapKey</c>, so the private half of the key never
/// leaves the service.
/// </summary>
/// <remarks>
/// <para>
/// Keys are wrapped with RSA-OAEP using SHA-256 (<c>RSA-OAEP-256</c>), which takes no associated data, so the wrapper
/// binds no context and ignores the request's label and context. The identifier that a wrap returns is the identifier
/// of the key version that the service reports, so a key named without a version wraps with its current version and
/// unwraps with the version that wrapped it after the key is rotated. An unwrap names a key version.
/// </para>
/// <para>
/// The wrapper refuses a key whose host doesn't end with a suffix of
/// <see cref="AzureKeyVaultRemoteKeyProviderOptions.AllowedHostSuffixes"/>, and an RSA key under 3072 bits, whose
/// wrapped key is shorter than <see cref="MinimumWrappedKeySizeBytes"/> bytes: a wrap once the service answers, before
/// it writes anything, and an unwrap before any call. For a request with an access, it requests tokens for the
/// Microsoft Entra directory that the identity names.
/// </para>
/// </remarks>
// See ADR-1745 decisions 2 to 6.
internal class AzureKeyVaultRemoteKeyWrapper(
    IAzureKeyVaultClientFactory clientFactory,
    IOptions<AzureKeyVaultRemoteKeyProviderOptions> options
) : IRemoteKeyWrapper
{
    /// <summary>
    /// The minimum size, in bytes, of a wrapped key, which is the size of an RSA modulus of 3072 bits.
    /// </summary>
    internal const int MinimumWrappedKeySizeBytes = 384;

    /// <summary>
    /// The name of the algorithm that wraps and unwraps keys.
    /// </summary>
    private const string AlgorithmName = "RSA-OAEP-256";

    /// <summary>
    /// The message of the <see cref="ArgumentException"/> for a key identifier that is not that of a Key Vault key.
    /// </summary>
    internal const string NotKeyIdMessage = "The key identifier is not that of a Key Vault key.";

    /// <summary>
    /// The message of the <see cref="ArgumentException"/> for an unwrap whose key identifier names no key version.
    /// </summary>
    internal const string NotKeyVersionIdMessage =
        "The key identifier of an unwrap is not that of a Key Vault key version.";

    /// <summary>
    /// Gets the hosts that the wrapper reaches when no suffix is configured: those of Key Vault and Managed HSM in the
    /// public, China and US government clouds.
    /// </summary>
    // This list is internal, so the documentation of AzureKeyVaultRemoteKeyProviderOptions.AllowedHostSuffixes names
    // its suffixes for the hosts that configure it; a change to one changes the other.
    internal static IReadOnlyList<string> DefaultAllowedHostSuffixes { get; } =
    [
        ".vault.azure.net",
        ".managedhsm.azure.net",
        ".vault.azure.cn",
        ".managedhsm.azure.cn",
        ".vault.usgovcloudapi.net",
        ".managedhsm.usgovcloudapi.net",
    ];

    /// <summary>
    /// Gets the factory whose clients reach Azure Key Vault or Managed HSM.
    /// </summary>
    private IAzureKeyVaultClientFactory ClientFactory { get; } = clientFactory;

    /// <summary>
    /// Gets the options that list the allowed host suffixes.
    /// </summary>
    private IOptions<AzureKeyVaultRemoteKeyProviderOptions> WrapperOptions { get; } = options;

    /// <inheritdoc />
    public string Name => RemoteKeyProviderNames.AzureKeyVault;

    /// <inheritdoc />
    // RSA-OAEP takes no associated data.
    public bool BindsContext => false;

    /// <inheritdoc />
    public bool TryValidateKeyId(string keyId, [NotNullWhen(false)] out string? failure)
    {
        ArgumentNullException.ThrowIfNull(keyId);

        if (!AzureKeyVaultKeyId.IsKeyId(keyId))
        {
            failure = NotKeyIdMessage;
            return false;
        }

        // A key must stay on a Key Vault or Managed HSM host, however it was named, so that the deployment's identity
        // is never presented to another endpoint.
        var suffixes = GetAllowedHostSuffixes();
        if (!IsOnHostEndingWith(keyId, suffixes))
        {
            failure =
                "The key identifier names a host that doesn't end with an allowed suffix: "
                + string.Join(", ", suffixes)
                + ".";
            return false;
        }

        failure = null;
        return true;
    }

    /// <inheritdoc />
    public bool TryValidateIdentity(string identity, [NotNullWhen(false)] out string? failure) =>
        AzureKeyVaultCalls.TryValidateIdentity(identity, out failure);

    /// <inheritdoc />
    public bool TryGetLocation(string keyId, [NotNullWhen(true)] out string? location)
    {
        ArgumentNullException.ThrowIfNull(keyId);

        // A Key Vault identifier names a vault, not a region.
        location = null;
        return false;
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentException">
    /// Thrown when the key identifier of <paramref name="request"/> is not that of a Key Vault key on an allowed host,
    /// or names an RSA key under 3072 bits, or its access names no Microsoft Entra directory.
    /// </exception>
    /// <exception cref="IOException">
    /// Thrown when the service reports that another key or another algorithm wrapped the key.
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

        var algorithm = new KeyWrapAlgorithm(AlgorithmName);

        // The SDK demands an array of exactly the key's length, which a sensitive rental isn't, since the secure pool
        // hands out longer arrays, and the pinned array of BufferFactory.CreatePinnedArray is a ref struct that can't
        // live across the await. So the key is copied into a pinned array of its own, zeroed once the call returns.
        var plaintext = GC.AllocateArray<byte>(key.Length, pinned: true);
        WrapResult result;
        try
        {
            key.CopyTo(plaintext);
            result = await AzureKeyVaultCalls
                .ExecuteAsync(
                    ClientFactory,
                    keyId,
                    request.Access,
                    (client, token) =>
                    {
                        var wrapTask = client.WrapKeyAsync(algorithm, plaintext, token);
                        return new ValueTask<WrapResult>(wrapTask);
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }

        if (
            result.KeyId is not { } resultKeyId
            || !AzureKeyVaultKeyId.IsKeyVersionId(resultKeyId)
            || !AzureKeyVaultKeyId.IsVersionOf(resultKeyId, keyId)
        )
        {
            throw new IOException(
                $"Azure Key Vault key '{keyId}' was asked to wrap a key, but the service reports another key wrapped it."
            );
        }

        if (result.Algorithm != algorithm)
        {
            throw new IOException(
                $"Azure Key Vault key '{keyId}' was asked to wrap with '{AlgorithmName}', but the service reports another algorithm wrapped it."
            );
        }

        var wrapped = result.EncryptedKey;
        if (wrapped.Length < MinimumWrappedKeySizeBytes)
        {
            throw new ArgumentException(
                $"Azure Key Vault key '{resultKeyId}' is shorter than 3072 bits; a key that wraps must be an RSA key of 3072 bits or more.",
                nameof(request)
            );
        }

        ciphertext.Write(wrapped);
        return new RemoteKeyWrapResult { KeyId = resultKeyId };
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentException">
    /// Thrown when the key identifier of <paramref name="request"/> is not that of a Key Vault key version on an allowed
    /// host, or its access names no Microsoft Entra directory.
    /// </exception>
    /// <exception cref="CryptographicException">
    /// Thrown when the wrapped key is shorter than an RSA key of 3072 bits writes, or the service refuses it.
    /// </exception>
    /// <exception cref="IOException">
    /// Thrown when the service reports that another key version or another algorithm unwrapped the key.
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
        if (!AzureKeyVaultKeyId.IsKeyVersionId(keyId))
        {
            throw new ArgumentException(NotKeyVersionIdMessage, nameof(request));
        }

        // A wrapped key is as long as the modulus of the RSA key that wrapped it, so one shorter than a key of 3072
        // bits writes is refused before the call, as a wrap refuses the key itself.
        if (ciphertext.Length < MinimumWrappedKeySizeBytes)
        {
            throw new CryptographicException(
                $"Azure Key Vault key '{keyId}' can't unwrap a wrapped key shorter than an RSA key of 3072 bits writes."
            );
        }

        // The SDK takes an array and only reads it, so the wrapped key is copied only when it doesn't fill an array of
        // its own. A key that RSA-OAEP unwraps is shorter than its wrapped key, so a buffer of that length holds it.
        var encryptedKey =
            MemoryMarshal.TryGetArray(ciphertext, out var segment)
            && segment.Array is { } array
            && segment.Offset == 0
            && segment.Count == array.Length
                ? array
                : ciphertext.ToArray();
        var destination = key.GetMemory(encryptedKey.Length);

        var length = await AzureKeyVaultCalls
            .UnwrapKeyAsync(
                ClientFactory,
                keyId,
                request.Access,
                AlgorithmName,
                encryptedKey,
                destination,
                cancellationToken
            )
            .ConfigureAwait(false);

        key.Advance(length);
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

        AzureKeyVaultCalls.ThrowIfAccessIsNotValid(request.Access, nameof(request));
        return keyId;
    }

    /// <summary>
    /// Gets the configured host suffixes, or the default ones when none is configured.
    /// </summary>
    /// <returns>The host suffixes that a key's host must end with.</returns>
    private IReadOnlyList<string> GetAllowedHostSuffixes()
    {
        var configured = WrapperOptions.Value.AllowedHostSuffixes;
        return configured is { Count: > 0 } ? configured : DefaultAllowedHostSuffixes;
    }

    /// <summary>
    /// Determines whether the host of a key identifier ends with one of the suffixes, compared without regard to case.
    /// </summary>
    /// <param name="keyId">The identifier of a key, with or without a version.</param>
    /// <param name="hostSuffixes">The host suffixes, each starting with a dot.</param>
    /// <returns><see langword="true"/> when the identifier's host ends with a suffix.</returns>
    private static bool IsOnHostEndingWith(string keyId, IReadOnlyList<string> hostSuffixes)
    {
        // The caller has matched IsKeyId, which requires an https scheme, an ASCII host and no whitespace, so
        // Uri.TryCreate only splits out the host here.
        if (!Uri.TryCreate(keyId, UriKind.Absolute, out var uri))
        {
            return false;
        }

        var host = uri.Host;
        return hostSuffixes.Any(suffix =>
            host.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)
        );
    }
}
