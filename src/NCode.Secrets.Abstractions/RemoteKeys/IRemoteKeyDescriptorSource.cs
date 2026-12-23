// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Contributes descriptors of remote key providers and rows to the open mapping from JOSE algorithms, or for a
/// post-quantum key its parameter sets, to key management service operations. A package registers a source, so anyone
/// adds rows by registering one.
/// </summary>
/// <seealso href="/guides/write-a-remote-key-provider/"/>
// See ADR-1568.
[PublicAPI]
public interface IRemoteKeyDescriptorSource
{
    /// <summary>
    /// Gets the remote key providers that the source describes. A source that only adds rows describes none.
    /// </summary>
    IEnumerable<RemoteKeyProviderDescriptor> Providers { get; }

    /// <summary>
    /// Gets the rows of every kind that the source contributes.
    /// </summary>
    IEnumerable<RemoteKeyAlgorithm> Algorithms { get; }
}
