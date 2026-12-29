// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Names one key management service and checks its key identifiers and identities without calling it. Each
/// operation the service has is a contract that extends this one, such as <see cref="IRemoteKeySigner"/>; a service
/// implements the contracts of the operations it has, and a caller finds them through
/// <see cref="IRemoteKeyServiceCatalog"/>.
/// </summary>
/// <remarks>
/// A constructor does no I/O, reads no options value and creates no client, so constructing a service is cheap and
/// code that reaches it through the catalog does not touch the key management service.
/// <para>
/// A response that fails an integrity check, such as a checksum mismatch or a response that names another key, key
/// version or algorithm than requested, throws <see cref="IOException"/> because the call can be retried. A key that
/// the service refuses, such as a key with the wrong usage, specification, algorithms or key type or a missing or
/// malformed public key or created identifier, throws <see cref="CryptographicException"/>. A service that refuses a
/// ciphertext or a peer public key throws <see cref="CryptographicException"/>. A request whose access the service
/// can't take on throws <see cref="ArgumentException"/> before any call.
/// </para>
/// </remarks>
/// <seealso href="/guides/write-a-remote-key-provider/"/>
// See ADR-1744 decisions 1 and 5.
[PublicAPI]
public interface IRemoteKeyService
{
    /// <summary>
    /// Gets the name of the service, from <see cref="RemoteKeyProviderNames"/> or a service's own name. One name
    /// selects one key management service.
    /// </summary>
    string Name { get; }

    /// <summary>
    /// Checks the syntax of a key identifier, without calling the key management service.
    /// </summary>
    /// <param name="keyId">The key identifier to check.</param>
    /// <param name="failure">When this method returns <see langword="false"/>, a message that says what is wrong with
    /// the identifier and holds neither the identifier nor a secret.</param>
    /// <returns><see langword="true"/> when the service's key operations accept the identifier; otherwise
    /// <see langword="false"/>.</returns>
    bool TryValidateKeyId(string keyId, [NotNullWhen(false)] out string? failure);

    /// <summary>
    /// Checks the syntax of the identity of a <see cref="RemoteKeyAccess"/>, without calling the key management
    /// service.
    /// </summary>
    /// <param name="identity">The identity to check.</param>
    /// <param name="failure">When this method returns <see langword="false"/>, a message that says what is wrong with
    /// the identity and holds neither the identity nor a secret.</param>
    /// <returns><see langword="true"/> when the service can take on an identity written this way; otherwise
    /// <see langword="false"/>.</returns>
    bool TryValidateIdentity(string identity, [NotNullWhen(false)] out string? failure);

    /// <summary>
    /// Gets the location that a key identifier names, such as the region of an AWS KMS key's ARN or the location of
    /// a Google Cloud KMS key's name, without calling the key management service.
    /// </summary>
    /// <param name="keyId">The key identifier.</param>
    /// <param name="location">When this method returns <see langword="true"/>, the location the identifier
    /// names.</param>
    /// <returns><see langword="true"/> when the identifier names a location; <see langword="false"/> when the
    /// service's identifiers name none or the identifier is not one the service reads.</returns>
    bool TryGetLocation(string keyId, [NotNullWhen(true)] out string? location);
}
