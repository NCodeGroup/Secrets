// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics.CodeAnalysis;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Forwards every member to a registered <see cref="IRemoteKeyWrapper"/> and records each wrap and unwrap as a span, a
/// count and a duration tagged with the service's name, the operation and the outcome.
/// </summary>
/// <param name="inner">The registered wrapper that every member forwards to.</param>
// See ADR-1745 decision 8: no tag carries a key identifier, a label, a context or an algorithm.
internal sealed class RecordingRemoteKeyWrapper(IRemoteKeyWrapper inner) : IRemoteKeyWrapper
{
    /// <summary>
    /// Gets the registered wrapper that every member forwards to.
    /// </summary>
    public IRemoteKeyWrapper Inner { get; } = inner;

    /// <inheritdoc />
    public string Name => Inner.Name;

    /// <inheritdoc />
    public bool BindsContext => Inner.BindsContext;

    /// <inheritdoc />
    public bool TryValidateKeyId(string keyId, [NotNullWhen(false)] out string? failure) =>
        Inner.TryValidateKeyId(keyId, out failure);

    /// <inheritdoc />
    public bool TryValidateIdentity(string identity, [NotNullWhen(false)] out string? failure) =>
        Inner.TryValidateIdentity(identity, out failure);

    /// <inheritdoc />
    public bool TryGetLocation(string keyId, [NotNullWhen(true)] out string? location) =>
        Inner.TryGetLocation(keyId, out location);

    /// <inheritdoc />
    public ValueTask<RemoteKeyWrapResult> WrapAsync(
        RemoteKeyWrapRequest request,
        ReadOnlyMemory<byte> key,
        IBufferWriter<byte> ciphertext,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(ciphertext);

        return RemoteKeyOperation.RunAsync(
            RemoteKeyTelemetry.WrapKeyOperation,
            Inner.Name,
            algorithm: null,
            token => Inner.WrapAsync(request, key, ciphertext, token),
            cancellationToken
        );
    }

    /// <inheritdoc />
    public ValueTask UnwrapAsync(
        RemoteKeyWrapRequest request,
        ReadOnlyMemory<byte> ciphertext,
        IBufferWriter<byte> key,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(key);

        return RemoteKeyOperation.RunAsync(
            RemoteKeyTelemetry.UnwrapKeyOperation,
            Inner.Name,
            algorithm: null,
            token => Inner.UnwrapAsync(request, ciphertext, key, token),
            cancellationToken
        );
    }
}
