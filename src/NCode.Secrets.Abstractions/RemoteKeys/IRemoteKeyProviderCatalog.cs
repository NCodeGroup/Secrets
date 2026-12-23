// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using JetBrains.Annotations;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Provides lookup over the registered <see cref="IRemoteKeyProvider"/> instances. The catalog that the library
/// registers returns each instance behind a provider that forwards every member to it and records each call that
/// creates, destroys or retags a key, and each listing of keys, as a span, a count and a duration; a catalog that a
/// host registers in its place records them only if it does so itself. Code that only needs to know which providers
/// and rows exist reads <see cref="IRemoteKeyDescriptorCatalog"/> instead.
/// </summary>
/// <seealso href="/concepts/remote-keys/"/>
// See ADR-1568.
[PublicAPI]
public interface IRemoteKeyProviderCatalog
{
    /// <summary>
    /// Looks up the provider with the specified name.
    /// </summary>
    /// <param name="name">The provider name, compared ordinally. See <see cref="RemoteKeyProviderNames"/>.</param>
    /// <param name="provider">When this method returns <c>true</c>, the provider with that name: the registered
    /// instance or, from the library's catalog, a provider that forwards every member to it.</param>
    /// <returns><c>true</c> when a provider is registered with the name; otherwise <c>false</c>.</returns>
    bool TryGetProvider(string name, [NotNullWhen(true)] out IRemoteKeyProvider? provider);
}
