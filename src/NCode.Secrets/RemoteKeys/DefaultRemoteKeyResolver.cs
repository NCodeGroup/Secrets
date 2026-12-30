// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Buffers;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Provides the default implementation of <see cref="IRemoteKeyResolver"/>. It finds the descriptor of a secret type
/// that a key management service can hold, the registered service and the service's row without calling the service,
/// reads the public half of a key through <see cref="IRemotePublicKeyReader.GetPublicKeyAsync"/>, and creates the
/// <see cref="IRemoteSecretKey"/> through the secret type's <see cref="IRemoteSecretKeyTypeDescriptor"/>.
/// </summary>
/// <param name="secretKeyTypeCatalog">The catalog of secret key-type descriptors.</param>
/// <param name="remoteKeyServiceCatalog">The catalog of registered remote key services.</param>
/// <param name="remoteKeyDescriptorCatalog">The catalog of the rows of the mapping vocabulary.</param>
// See ADR-1578 decisions 1 and 2.
internal sealed class DefaultRemoteKeyResolver(
    ISecretKeyTypeCatalog secretKeyTypeCatalog,
    IRemoteKeyServiceCatalog remoteKeyServiceCatalog,
    IRemoteKeyDescriptorCatalog remoteKeyDescriptorCatalog
) : IRemoteKeyResolver
{
    /// <summary>
    /// Gets the catalog of secret key-type descriptors, which finds the descriptor of a secret type.
    /// </summary>
    private ISecretKeyTypeCatalog SecretKeyTypeCatalog { get; } = secretKeyTypeCatalog;

    /// <summary>
    /// Gets the catalog of registered remote key services, which finds the services that a selector names.
    /// </summary>
    private IRemoteKeyServiceCatalog RemoteKeyServiceCatalog { get; } = remoteKeyServiceCatalog;

    /// <summary>
    /// Gets the catalog of the rows of the mapping vocabulary, which finds the row that a selector names.
    /// </summary>
    private IRemoteKeyDescriptorCatalog RemoteKeyDescriptorCatalog { get; } =
        remoteKeyDescriptorCatalog;

    /// <inheritdoc />
    public RemoteKeyResolution Resolve(RemoteKeyAlgorithmSelector selector)
    {
        _ = GetDescriptor(selector.SecretType);

        if (!RemoteKeyServiceCatalog.TryGetServices(selector.Provider, out var services))
        {
            throw new RemoteKeyRefusedException(
                $"The remote key provider '{selector.Provider}' is not registered."
            );
        }

        // A service no descriptor source describes, such as a wrap-only one, resolves no keys (ADR-1750 decision 1).
        if (!services.IsDescribed)
        {
            throw new RemoteKeyRefusedException(
                $"The remote key provider '{selector.Provider}' is not described, so it resolves no keys."
            );
        }

        if (!RemoteKeyDescriptorCatalog.TryGetAlgorithm(selector, out var algorithm))
        {
            throw new RemoteKeyRefusedException(
                $"The remote key provider '{selector.Provider}' has no algorithm '{selector.Algorithm}' "
                    + $"for the '{selector.SecretType}' secret type, key size {selector.KeySizeBits} and curve '{selector.Curve}'."
            );
        }

        return new RemoteKeyResolution { Services = services, Algorithm = algorithm };
    }

    /// <inheritdoc />
    public async ValueTask<SecretKey> ReadKeyAsync(
        RemoteKeyBinding binding,
        KeyMetadata metadata,
        CancellationToken cancellationToken
    )
    {
        // Each call to the service is traced and measured, and a public half the resolver refuses records the
        // refusal (ADR-1599).
        return await RemoteKeyOperation
            .RunAsync(
                RemoteKeyTelemetry.GetPublicKeyOperation,
                binding,
                token => ReadPublicKeyAsync(binding, metadata, token),
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    /// <summary>
    /// Reads the key's public half through its service and creates the key from it.
    /// </summary>
    /// <param name="binding">The remote key, its services and its row.</param>
    /// <param name="metadata">The key's metadata.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The remote key.</returns>
    private async ValueTask<SecretKey> ReadPublicKeyAsync(
        RemoteKeyBinding binding,
        KeyMetadata metadata,
        CancellationToken cancellationToken
    )
    {
        using var publicKeyBuffer = BufferFactory.CreateContiguousBufferWriter(
            isSensitive: false,
            binding.Algorithm.KeySizeBits >> 3
        );

        var publicKeyRequest = new RemotePublicKeyRequest
        {
            KeyId = binding.Reference.KeyId,
            Algorithm = binding.Algorithm,
            Access = binding.Access,
        };
        await binding
            .Services.GetRequired<IRemotePublicKeyReader>()
            .GetPublicKeyAsync(publicKeyRequest, publicKeyBuffer, cancellationToken)
            .ConfigureAwait(false);

        // The written span is read after the last await.
        return CreateKey(binding, metadata, publicKeyBuffer.WrittenSpan);
    }

    /// <inheritdoc />
    public SecretKey CreateKey(
        RemoteKeyBinding binding,
        KeyMetadata metadata,
        ReadOnlySpan<byte> subjectPublicKeyInfo
    )
    {
        var descriptor = GetDescriptor(binding.Algorithm.SecretType);
        var keyMetadata = metadata with
        {
            Use = binding.Algorithm.Use,
            Algorithm = binding.Algorithm.Algorithm,
        };

        try
        {
            return descriptor.CreateRemoteKey(keyMetadata, subjectPublicKeyInfo, binding);
        }
        catch (Exception exception) when (exception is CryptographicException or FormatException)
        {
            throw new RemoteKeyRefusedException(
                $"The remote key provider '{binding.Reference.Provider}' returned a public key for the key '{binding.Reference.KeyId}' that cannot be read as a "
                    + $"'{binding.Algorithm.SecretType}' key.",
                exception
            );
        }
        catch (ArgumentException exception)
        {
            throw new RemoteKeyRefusedException(
                $"The key '{binding.Reference.KeyId}' of the remote key provider '{binding.Reference.Provider}' does not have the key size "
                    + $"{binding.Algorithm.KeySizeBits} and curve '{binding.Algorithm.Curve}' of its row '{binding.Algorithm.Algorithm}'.",
                exception
            );
        }
    }

    /// <summary>
    /// Finds the descriptor of a secret type that a key management service can hold, without calling the service.
    /// </summary>
    /// <param name="secretType">The secret type to find the descriptor of.</param>
    /// <returns>The descriptor of <paramref name="secretType"/>.</returns>
    /// <exception cref="RemoteKeyRefusedException">
    /// The secret type has no descriptor, or its descriptor does not implement
    /// <see cref="IRemoteSecretKeyTypeDescriptor"/>.
    /// </exception>
    private IRemoteSecretKeyTypeDescriptor GetDescriptor(string secretType)
    {
        if (
            !SecretKeyTypeCatalog.TryGet(secretType, out var descriptor)
            || descriptor is not IRemoteSecretKeyTypeDescriptor remoteDescriptor
        )
        {
            throw new RemoteKeyRefusedException(
                $"The '{secretType}' secret type cannot be held in a key management service."
            );
        }

        return remoteDescriptor;
    }
}
