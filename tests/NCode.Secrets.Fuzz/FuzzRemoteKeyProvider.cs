// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Fuzz;

/// <summary>
/// The provider that the remote target's bindings name, which reaches no key management service: a remote key import
/// reads its binding's mapping row and never calls its provider.
/// </summary>
// See ADR-1667 decision 2.
internal sealed class FuzzRemoteKeyProvider : IRemotePublicKeyReader
{
    /// <summary>
    /// The provider's name, which the remote target's mapping rows and references name.
    /// </summary>
    public const string ProviderName = "fuzz";

    /// <summary>
    /// The message of each operation the provider refuses.
    /// </summary>
    private const string NoService = "The fuzz harness reaches no key management service.";

    /// <inheritdoc />
    public string Name => ProviderName;

    /// <inheritdoc />
    public bool TryValidateKeyId(string keyId, [NotNullWhen(false)] out string? failure)
    {
        ArgumentNullException.ThrowIfNull(keyId);
        if (keyId.Length > 0)
        {
            failure = null;
            return true;
        }

        failure = "The key identifier is empty.";
        return false;
    }

    /// <inheritdoc />
    public bool TryValidateIdentity(string identity, [NotNullWhen(false)] out string? failure)
    {
        ArgumentNullException.ThrowIfNull(identity);
        failure = "The fuzz service takes on no identity.";
        return false;
    }

    /// <inheritdoc />
    public bool TryGetLocation(string keyId, [NotNullWhen(true)] out string? location)
    {
        ArgumentNullException.ThrowIfNull(keyId);
        location = null;
        return false;
    }

    /// <inheritdoc />
    /// <exception cref="InvalidOperationException">Always; the fuzz harness never reads a public key.</exception>
    public ValueTask GetPublicKeyAsync(
        RemotePublicKeyRequest request,
        IBufferWriter<byte> subjectPublicKeyInfo,
        CancellationToken cancellationToken
    ) => throw new InvalidOperationException(NoService);
}
