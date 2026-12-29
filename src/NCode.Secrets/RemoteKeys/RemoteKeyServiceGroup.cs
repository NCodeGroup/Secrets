// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Collects the contracts that the registered services of one name implement, while
/// <see cref="DefaultRemoteKeyServiceCatalog"/> builds the <see cref="RemoteKeyServices"/> of that name.
/// </summary>
internal sealed class RemoteKeyServiceGroup
{
    /// <summary>
    /// Gets or sets the service that reads the public half of a key, or <see langword="null"/> when no service of the
    /// name reads one yet.
    /// </summary>
    public IRemotePublicKeyReader? PublicKeyReader { get; set; }

    /// <summary>
    /// Gets or sets the service that signs with a key, or <see langword="null"/> when no service of the name signs yet.
    /// </summary>
    public IRemoteKeySigner? Signer { get; set; }

    /// <summary>
    /// Gets or sets the service that decrypts with a key, or <see langword="null"/> when no service of the name decrypts
    /// yet.
    /// </summary>
    public IRemoteKeyDecryptor? Decryptor { get; set; }

    /// <summary>
    /// Gets or sets the service that agrees a shared secret with a key, or <see langword="null"/> when no service of the
    /// name agrees one yet.
    /// </summary>
    public IRemoteKeyAgreement? KeyAgreement { get; set; }

    /// <summary>
    /// Gets or sets the service that decapsulates with a key, or <see langword="null"/> when no service of the name
    /// decapsulates yet.
    /// </summary>
    public IRemoteKeyDecapsulator? Decapsulator { get; set; }

    /// <summary>
    /// Gets or sets the service that creates, destroys, retags and lists keys, or <see langword="null"/> when no service
    /// of the name manages keys yet.
    /// </summary>
    public IRemoteKeyManager? Manager { get; set; }
}
