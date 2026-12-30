// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Forwards every member to a registered <see cref="IRemoteKeyManager"/> and records each call that creates, destroys
/// or retags a key, and each listing of keys, through the recorder the catalog gives the manager's contract.
/// </summary>
/// <param name="inner">The registered manager that every member forwards to.</param>
/// <param name="recorder">The recorder bound to the service's name and the manager's operations.</param>
// See ADR-1656: no tag carries a key identifier, a deployment, a group, an owner or a secret identifier.
// See ADR-1669: a listing is one call, from its first request to its end, and carries no algorithm tag.
internal sealed class RecordingRemoteKeyManager(
    IRemoteKeyManager inner,
    IRemoteKeyCallRecorder recorder
) : IRemoteKeyManager
{
    /// <summary>
    /// Gets the registered manager that every member forwards to.
    /// </summary>
    public IRemoteKeyManager Inner { get; } = inner;

    /// <summary>
    /// Gets the recorder bound to the service's name and the manager's operations.
    /// </summary>
    public IRemoteKeyCallRecorder Recorder { get; } = recorder;

    /// <inheritdoc />
    public string Name => Inner.Name;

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
    public ValueTask<RemoteKeyCreationResult> CreateKeyAsync(
        RemoteKeyCreationRequest request,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);

        return Recorder.RecordAsync(
            RemoteKeyTelemetry.CreateKeyOperation,
            request.Algorithm.Algorithm,
            token => Inner.CreateKeyAsync(request, token),
            cancellationToken
        );
    }

    /// <inheritdoc />
    public ValueTask DestroyKeyAsync(string keyId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(keyId);

        return Recorder.RecordAsync(
            RemoteKeyTelemetry.DestroyKeyOperation,
            algorithm: null,
            token => Inner.DestroyKeyAsync(keyId, token),
            cancellationToken
        );
    }

    /// <inheritdoc />
    public ValueTask RetagKeyAsync(
        string keyId,
        string deployment,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(keyId);
        ArgumentNullException.ThrowIfNull(deployment);

        return Recorder.RecordAsync(
            RemoteKeyTelemetry.RetagKeyOperation,
            algorithm: null,
            token => Inner.RetagKeyAsync(keyId, deployment, token),
            cancellationToken
        );
    }

    /// <inheritdoc />
    public bool IsInLocation(string keyId) => Inner.IsInLocation(keyId);

    /// <inheritdoc />
    public IAsyncEnumerable<RemoteKeyListing> ListKeysAsync(
        RemoteKeyListRequest request,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);

        return Recorder.RecordStreamAsync(
            RemoteKeyTelemetry.ListKeysOperation,
            algorithm: null,
            token => Inner.ListKeysAsync(request, token),
            cancellationToken
        );
    }
}
