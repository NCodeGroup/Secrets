// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Describes one wrap or unwrap for a <see cref="IRemoteKeyWrapper"/> to perform. An unwrap names the same key, access,
/// label and context as its wrap.
/// </summary>
/// <seealso href="/guides/wrap-a-key/"/>
// See ADR-1745 decision 1.
[PublicAPI]
public sealed class RemoteKeyWrapRequest
{
    /// <summary>
    /// Gets the key management service's identifier for the key to wrap under, or for an unwrap the identifier that
    /// <see cref="RemoteKeyWrapResult.KeyId"/> returned.
    /// </summary>
    public required string KeyId { get; init; }

    /// <summary>
    /// Gets the access through which the service reaches the key, or <see langword="null"/> for the host's own
    /// credentials.
    /// </summary>
    public RemoteKeyAccess? Access { get; init; }

    /// <summary>
    /// Gets the name under which the service binds <see cref="Context"/>, such as the key of an encryption context
    /// entry. A service whose <see cref="IRemoteKeyWrapper.BindsContext"/> is <see langword="false"/> ignores it.
    /// </summary>
    public required string Label { get; init; }

    /// <summary>
    /// Gets the context that the service binds to the wrapped key, which holds identifiers only, never key material. A
    /// service whose <see cref="IRemoteKeyWrapper.BindsContext"/> is <see langword="false"/> ignores it.
    /// </summary>
    public ReadOnlyMemory<byte> Context { get; init; }
}
