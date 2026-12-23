// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Describes the keys for a <see cref="IRemoteKeyProvider"/> to list.
/// </summary>
/// <seealso href="/guides/write-a-remote-key-provider/"/>
// See ADR-1577.
[PublicAPI]
public sealed class RemoteKeyListRequest
{
    /// <summary>
    /// Gets the name of the deployment whose keys to list.
    /// </summary>
    public required string Deployment { get; init; }
}
