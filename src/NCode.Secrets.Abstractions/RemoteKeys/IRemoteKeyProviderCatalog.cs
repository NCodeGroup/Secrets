// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Provides lookup over the registered <see cref="IRemoteKeyProvider"/> instances. A provider that it returns is not
/// the registered instance: it forwards every member to that instance, and records each call that creates, destroys
/// or retags a key as a span, a count and a duration. Code that only needs to know which providers and rows exist
/// reads <see cref="IRemoteKeyDescriptorCatalog"/> instead.
/// </summary>
// See ADR-1568.
[PublicAPI]
public interface IRemoteKeyProviderCatalog
{
    /// <summary>
    /// Looks up the provider with the specified name.
    /// </summary>
    /// <param name="name">The provider name, compared ordinally. See <see cref="RemoteKeyProviderNames"/>.</param>
    /// <param name="provider">When this method returns <c>true</c>, the provider with that name, which forwards every
    /// member to the registered instance.</param>
    /// <returns><c>true</c> when a provider is registered with the name; otherwise <c>false</c>.</returns>
    bool TryGetProvider(string name, [NotNullWhen(true)] out IRemoteKeyProvider? provider);
}
