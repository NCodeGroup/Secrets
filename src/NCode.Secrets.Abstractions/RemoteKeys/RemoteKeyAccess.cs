// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Names the identity through which a key management service reaches a key that another owner grants, such as a
/// role the host assumes or a service account it impersonates. A request without an access uses the host's own
/// credentials.
/// </summary>
/// <remarks>
/// The host derives <see cref="Binding"/> on the server from the owner it acts for, such as a tenant, and never takes
/// it from a request's input, so no owner names the binding of another. No identity, binding or session name reaches
/// telemetry.
/// </remarks>
/// <seealso href="/concepts/remote-keys/"/>
// See ADR-1744 decision 4.
[PublicAPI]
public sealed class RemoteKeyAccess
{
    /// <summary>
    /// Gets the identity that the service takes on, in the form its
    /// <see cref="IRemoteKeyService.TryValidateIdentity"/> accepts.
    /// </summary>
    public required string Identity { get; init; }

    /// <summary>
    /// Gets the value that ties the identity to the owner the host acts for, such as an external ID, or
    /// <see langword="null"/> for none.
    /// </summary>
    public string? Binding { get; init; }

    /// <summary>
    /// Gets the name of the session in which the service takes on the identity, which the service's audit log shows.
    /// </summary>
    public required string SessionName { get; init; }
}
