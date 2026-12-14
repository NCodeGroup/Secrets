// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using BenchmarkDotNet.Attributes;
using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.Collections;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Secrets.Benchmarks;

/// <summary>
/// Measures resolving a key from a key collection of 10, 100 and 1,000 symmetric keys: by its key id, and as the
/// current key at an instant, the active key that activated last.
/// </summary>
// See ADR-1668.
[MemoryDiagnoser]
public class KeyLookupBenchmarks
{
    /// <summary>
    /// Gets the instant the first key activates; each next key activates one day later.
    /// </summary>
    private static DateTimeOffset FirstActivation { get; } =
        new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    /// <summary>
    /// Gets or sets the number of keys in the collection.
    /// </summary>
    [Params(10, 100, 1000)]
    public int Count { get; set; } = 10;

    /// <summary>
    /// Gets or sets the collection the benchmarks resolve keys from.
    /// </summary>
    private ISecretKeyCollection Collection { get; set; } =
        BenchmarkKeys.Services.GetRequiredService<ISecretKeyCollectionFactory>().Create([]);

    /// <summary>
    /// Gets or sets the key id of the key in the middle of the collection.
    /// </summary>
    private string KeyId { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets the instant at which the key in the middle of the collection is the current key.
    /// </summary>
    private DateTimeOffset Now { get; set; }

    /// <summary>
    /// Gets the criteria the current key matches: any symmetric key.
    /// </summary>
    private SecretKeyCriteria Criteria { get; } = new() { KeyType = SecretKeyTypes.Symmetric };

    /// <summary>
    /// Creates the collection: <see cref="Count"/> 256-bit symmetric keys, each activating a day after the one before.
    /// </summary>
    [GlobalSetup]
    public void Setup()
    {
        var factory = BenchmarkKeys.Services.GetRequiredService<ISecretKeyFactory>();
        var collectionFactory =
            BenchmarkKeys.Services.GetRequiredService<ISecretKeyCollectionFactory>();
        var material = new byte[32];
        var keys = new List<SecretKey>(Count);
        for (var index = 0; index < Count; ++index)
        {
            var metadata = new KeyMetadata
            {
                KeyId = $"key-{index}",
                ActivatesWhen = FirstActivation.AddDays(index),
            };
            var key = factory.CreateSymmetric(metadata, material);
            keys.Add(key);
        }

        Collection = collectionFactory.Create(keys);
        var middle = Count / 2;
        KeyId = $"key-{middle}";
        Now = FirstActivation.AddDays(middle).AddHours(12);
    }

    /// <summary>
    /// Resolves the key in the middle of the collection by its key id.
    /// </summary>
    /// <returns>Whether the key was found.</returns>
    [Benchmark]
    public bool ByKeyId() => Collection.TryGetByKeyId(KeyId, out _);

    /// <summary>
    /// Resolves the current key at an instant at which the key in the middle of the collection is the current one.
    /// </summary>
    /// <returns>Whether a current key was found.</returns>
    [Benchmark]
    public bool ByDate() => Collection.TryGetCurrent(Criteria, Now, out _);
}
