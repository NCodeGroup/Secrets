// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Creates, lists, retags and destroys the keys that a key management service holds for the host. A service whose
/// keys an operator provisions, such as the key ring, doesn't implement it.
/// </summary>
/// <seealso href="/guides/write-a-remote-key-provider/"/>
// See ADR-1744 decision 3.
[PublicAPI]
public interface IRemoteKeyManager : IRemoteKeyService
{
    /// <summary>
    /// Creates a key in the key management service, as a new version of the key for the request's
    /// <see cref="RemoteKeyCreationRequest.GroupName"/>. The call to the key management service is made once and is
    /// never retried.
    /// </summary>
    /// <param name="request">The key to create.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>
    /// The key management service's identifier for the key, as soon as the service names it and before any other
    /// operation can fail.
    /// </returns>
    /// <exception cref="InvalidOperationException">The service has no key-creation location, as its descriptor's
    /// <see cref="RemoteKeyProviderDescriptor.CreatesKeys"/> says, or its options name no prefix for the tags or
    /// labels it writes on its keys.</exception>
    ValueTask<RemoteKeyCreationResult> CreateKeyAsync(
        RemoteKeyCreationRequest request,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Destroys the key in the key management service. Completes without error for a key that is already destroyed,
    /// disabled, scheduled for deletion or missing.
    /// </summary>
    /// <param name="keyId">The key management service's identifier for the key.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>A task that completes when the key is destroyed.</returns>
    ValueTask DestroyKeyAsync(string keyId, CancellationToken cancellationToken);

    /// <summary>
    /// Sets the deployment tag or label of the key in the key management service, the one that
    /// <see cref="ListKeysAsync"/> reads, so the key belongs to another deployment. That deployment's service lists
    /// the key only while it lies in the location that service is configured for, which <see cref="IsInLocation"/>
    /// tells, and the host's job that destroys keys destroys only the keys a listing returns, so it never reaches a
    /// key outside every configured location. The key's other tags and labels are kept. Completes without error for
    /// a key that is missing.
    /// </summary>
    /// <param name="keyId">The key management service's identifier for the key.</param>
    /// <param name="deployment">The deployment to tag the key with.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>A task that completes when the key carries the deployment.</returns>
    /// <exception cref="InvalidOperationException">The service's options name no prefix for the tags or labels it
    /// writes on its keys.</exception>
    // See ADR-1577.
    ValueTask RetagKeyAsync(string keyId, string deployment, CancellationToken cancellationToken);

    /// <summary>
    /// Determines whether a key lies in the location that the service is configured for, such as a region, a vault
    /// or a key ring: the location whose keys <see cref="ListKeysAsync"/> lists for the host's job that destroys
    /// keys. It reads the key's identifier and the service's options and never calls the key management service.
    /// </summary>
    /// <param name="keyId">The key management service's identifier for the key.</param>
    /// <returns>
    /// <see langword="true"/> when the key lies in the configured location; <see langword="false"/> when it lies
    /// elsewhere, when the identifier is not one the service reads, or when the service has no configured location.
    /// </returns>
    // See ADR-1577.
    bool IsInLocation(string keyId);

    /// <summary>
    /// Lists the enabled keys in the service's configured location that the host created for the deployment: each
    /// carries a group and the request's deployment in tags or labels under the prefix the service's options name
    /// for the host. A key that is disabled, scheduled for deletion or destroyed, or whose tags cannot be read, is
    /// not listed.
    /// </summary>
    /// <param name="request">The deployment whose keys to list.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The keys, streamed as the service returns them.</returns>
    /// <exception cref="InvalidOperationException">The service has no key-creation location, as its descriptor's
    /// <see cref="RemoteKeyProviderDescriptor.CreatesKeys"/> says, or its options name no prefix for the tags or
    /// labels it writes on its keys.</exception>
    // See ADR-1577.
    IAsyncEnumerable<RemoteKeyListing> ListKeysAsync(
        RemoteKeyListRequest request,
        CancellationToken cancellationToken
    );
}
