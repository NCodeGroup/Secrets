// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using JetBrains.Annotations;
using NCode.LiveCollections;
using NCode.Secrets.Keys;

namespace NCode.Secrets.Collections;

/// <summary>
/// Provides the composition root (i.e. top-level collection) of <see cref="SecretKey"/> instances by aggregating
/// multiple data sources and providing change notifications.
/// </summary>
/// <seealso href="/concepts/collections/"/>
[PublicAPI]
public interface ISecretKeyCollectionProvider : ICollectionProvider<SecretKey, ISecretKeyCollection>
{
    // nothing
}
