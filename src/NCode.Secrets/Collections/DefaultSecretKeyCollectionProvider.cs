// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.LiveCollections;
using NCode.Secrets.Keys;

namespace NCode.Secrets.Collections;

/// <summary>
/// Provides a default implementation for the <see cref="ISecretKeyCollectionProvider"/> abstraction.
/// </summary>
internal class DefaultSecretKeyCollectionProvider
    : BaseCollectionProvider<SecretKey, ISecretKeyCollection>,
        ISecretKeyCollectionProvider
{
    /// <summary>
    /// Gets the factory that creates the <see cref="ISecretKeyCollection"/> from the keys of the data sources.
    /// </summary>
    private ISecretKeyCollectionFactory Factory { get; }

    /// <summary>
    /// Factory method to create a new instance of the <see cref="DefaultSecretKeyCollectionProvider"/> class. This
    /// variant will own the data source and dispose of it when the provider itself is disposed.
    /// </summary>
    /// <param name="factory">The factory that creates the <see cref="ISecretKeyCollection"/> instances.</param>
    /// <param name="dataSource">The <see cref="SecretKey"/> data source instance.</param>
    /// <param name="owns">Indicates whether the provider will own the data source and dispose of it when the provider
    /// itself is disposed.</param>
    /// <returns>The new <see cref="DefaultSecretKeyCollectionProvider"/> instance.</returns>
    public static DefaultSecretKeyCollectionProvider Create(
        ISecretKeyCollectionFactory factory,
        ICollectionDataSource<SecretKey> dataSource,
        bool owns
    ) => new(factory, dataSource, owns);

    /// <summary>
    /// Factory method to create a new instance of the <see cref="DefaultSecretKeyCollectionProvider"/> class.
    /// </summary>
    /// <param name="factory">The factory that creates the <see cref="ISecretKeyCollection"/> instances.</param>
    /// <param name="dataSources">The collection of <see cref="SecretKey"/> data source instances.</param>
    /// <param name="owns">Indicates whether the provider will own the individual data sources and dispose of them when
    /// the provider itself is disposed.</param>
    /// <returns>The new <see cref="DefaultSecretKeyCollectionProvider"/> instance.</returns>
    public static DefaultSecretKeyCollectionProvider Create(
        ISecretKeyCollectionFactory factory,
        IEnumerable<ICollectionDataSource<SecretKey>> dataSources,
        bool owns
    ) => new(factory, dataSources, owns);

    /// <summary>
    /// Initializes a new instance of the <see cref="DefaultSecretKeyCollectionProvider"/> class for a single data
    /// source.
    /// </summary>
    /// <param name="factory">The factory that creates the <see cref="ISecretKeyCollection"/> instances.</param>
    /// <param name="dataSource">The <see cref="SecretKey"/> data source instance.</param>
    /// <param name="owns">Indicates whether the provider will own the data source and dispose of it when the provider
    /// itself is disposed.</param>
    // private so that the other ctor is used for DI
    private DefaultSecretKeyCollectionProvider(
        ISecretKeyCollectionFactory factory,
        ICollectionDataSource<SecretKey> dataSource,
        bool owns
    )
        : base(dataSource, owns)
    {
        Factory = factory;
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="DefaultSecretKeyCollectionProvider"/> class for a collection of
    /// data sources.
    /// </summary>
    /// <param name="factory">The factory that creates the <see cref="ISecretKeyCollection"/> instances.</param>
    /// <param name="dataSources">The collection of <see cref="SecretKey"/> data source instances.</param>
    /// <param name="owns">Indicates whether the provider will own the individual data sources and dispose of them when
    /// the provider itself is disposed.</param>
    // private so that the other ctor is used for DI
    private DefaultSecretKeyCollectionProvider(
        ISecretKeyCollectionFactory factory,
        IEnumerable<ICollectionDataSource<SecretKey>> dataSources,
        bool owns
    )
        : base(dataSources, owns)
    {
        Factory = factory;
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="DefaultSecretKeyCollectionProvider"/> class. This variant will not
    /// own the individual data sources and therefore not dispose of them when the provider itself is disposed because
    /// the data sources are resolved from the DI container which will manage their lifetimes.
    /// </summary>
    /// <param name="factory">The factory that creates the <see cref="ISecretKeyCollection"/> instances.</param>
    /// <param name="dataSources">The collection of <see cref="SecretKey"/> data source instances.</param>
    public DefaultSecretKeyCollectionProvider(
        ISecretKeyCollectionFactory factory,
        IEnumerable<ICollectionDataSource<SecretKey>> dataSources
    )
        : base(dataSources)
    {
        Factory = factory;
    }

    /// <inheritdoc />
    protected override ISecretKeyCollection CreateCollection(IEnumerable<SecretKey> items) =>
        Factory.Create(items);
}
