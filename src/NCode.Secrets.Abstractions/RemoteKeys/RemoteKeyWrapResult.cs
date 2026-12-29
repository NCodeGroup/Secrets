// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Holds what a <see cref="IRemoteKeyWrapper"/> returns once it wrapped a key.
/// </summary>
/// <seealso href="/guides/wrap-a-key/"/>
// See ADR-1745 decision 2.
[PublicAPI]
public sealed class RemoteKeyWrapResult
{
    /// <summary>
    /// Gets the identifier that unwraps the wrapped key without any configuration: the key's ARN for AWS KMS, the key
    /// version's identifier for Azure Key Vault, and the crypto key version's name for Google Cloud KMS. The caller
    /// stores it with the wrapped key and names it in the <see cref="RemoteKeyWrapRequest"/> of the unwrap.
    /// </summary>
    public required string KeyId { get; init; }
}
