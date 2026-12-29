// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// The contracts that one key management service implements, as <see cref="IRemoteKeyServiceCatalog"/> finds them by
/// the service's name: a public-key reader always, and each other contract when the service has its operation.
/// </summary>
/// <seealso href="/concepts/remote-keys/"/>
// See ADR-1744 decision 2.
[PublicAPI]
public sealed class RemoteKeyServices
{
    /// <summary>
    /// Gets the name of the service, which each of its contracts has as its <see cref="IRemoteKeyService.Name"/>.
    /// </summary>
    public required string Name { get; init; }

    /// <summary>
    /// Gets the contract that reads the public half of a key.
    /// </summary>
    public required IRemotePublicKeyReader PublicKeyReader { get; init; }

    /// <summary>
    /// Gets the contract that signs, or <see langword="null"/> when the service has no signing operation.
    /// </summary>
    public IRemoteKeySigner? Signer { get; init; }

    /// <summary>
    /// Gets the contract that decrypts, or <see langword="null"/> when the service has no decryption operation.
    /// </summary>
    public IRemoteKeyDecryptor? Decryptor { get; init; }

    /// <summary>
    /// Gets the contract that agrees a shared secret, or <see langword="null"/> when the service has no key
    /// agreement operation.
    /// </summary>
    public IRemoteKeyAgreement? KeyAgreement { get; init; }

    /// <summary>
    /// Gets the contract that decapsulates, or <see langword="null"/> when the service has no decapsulation
    /// operation.
    /// </summary>
    public IRemoteKeyDecapsulator? Decapsulator { get; init; }

    /// <summary>
    /// Gets the contract that creates, lists, retags and destroys keys, or <see langword="null"/> when the service
    /// manages no keys, as the key ring doesn't.
    /// </summary>
    public IRemoteKeyManager? Manager { get; init; }
}
