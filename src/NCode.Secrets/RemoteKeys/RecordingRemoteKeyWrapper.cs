// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics.CodeAnalysis;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Forwards every member to a registered <see cref="IRemoteKeyWrapper"/> and records each wrap and unwrap as a span, a
/// count and a duration through the recorder the catalog gives the wrapper's contract.
/// </summary>
/// <param name="inner">The registered wrapper that every member forwards to.</param>
/// <param name="recorder">The recorder bound to the service's name and the wrapper's operations.</param>
// See ADR-1745 decision 8: no tag carries a key identifier, a label, a context or an algorithm.
internal sealed class RecordingRemoteKeyWrapper(
    IRemoteKeyWrapper inner,
    IRemoteKeyCallRecorder recorder
) : IRemoteKeyWrapper
{
    /// <summary>
    /// Gets the registered wrapper that every member forwards to.
    /// </summary>
    public IRemoteKeyWrapper Inner { get; } = inner;

    /// <summary>
    /// Gets the recorder bound to the service's name and the wrapper's operations.
    /// </summary>
    public IRemoteKeyCallRecorder Recorder { get; } = recorder;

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

        return Recorder.RecordAsync(
            RemoteKeyTelemetry.WrapKeyOperation,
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

        return Recorder.RecordAsync(
            RemoteKeyTelemetry.UnwrapKeyOperation,
            algorithm: null,
            token => Inner.UnwrapAsync(request, ciphertext, key, token),
            cancellationToken
        );
    }
}
