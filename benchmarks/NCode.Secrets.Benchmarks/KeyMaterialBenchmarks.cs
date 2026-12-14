// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using BenchmarkDotNet.Attributes;
using NCode.Buffers;
using NCode.Secrets.Keys;

namespace NCode.Secrets.Benchmarks;

/// <summary>
/// Measures renting a key's unprotected material and returning it, for each key kind: a symmetric key's material
/// exported into a sensitive buffer, and an asymmetric key's .NET algorithm, each disposed at once.
/// </summary>
// See ADR-1668.
[MemoryDiagnoser]
public class KeyMaterialBenchmarks
{
    /// <summary>
    /// Gets the key kinds this platform supports.
    /// </summary>
    public static IEnumerable<string> Kinds => BenchmarkKeys.SupportedKinds;

    /// <summary>
    /// Gets or sets the key type of the key kind to measure.
    /// </summary>
    [ParamsSource(nameof(Kinds))]
    public string Kind { get; set; } = SecretKeyTypes.Rsa;

    /// <summary>
    /// Gets or sets the key whose material the benchmark rents.
    /// </summary>
    private SecretKey Key { get; set; } = BenchmarkKeys.Empty;

    /// <summary>
    /// Generates the key of the measured kind.
    /// </summary>
    [GlobalSetup]
    public void Setup() => Key = BenchmarkKeys.Generate(Kind, "material-1");

    /// <summary>
    /// Rents the key's unprotected material and returns it.
    /// </summary>
    [Benchmark]
    public void RentAndReturn()
    {
        if (Key is SymmetricSecretKey symmetricKey)
        {
            using var material = BufferFactory.CreateContiguousBufferWriter(isSensitive: true);
            IBufferWriter<byte> writer = material;
            symmetricKey.ExportPrivateKey(ref writer);
            return;
        }

        using var algorithm = ExportAlgorithm(Key);
    }

    // .NET 10's SLH-DSA and composite ML-DSA types are [Experimental] (SYSLIB5006); this exports keys through them.
    // See ADR-1597 and ADR-1605.
#pragma warning disable SYSLIB5006
    /// <summary>
    /// Exports an asymmetric key's private material as its .NET algorithm.
    /// </summary>
    /// <param name="key">The asymmetric key.</param>
    /// <returns>The algorithm, which the caller disposes.</returns>
    private static IDisposable ExportAlgorithm(SecretKey key) =>
        key switch
        {
            RsaSecretKey rsa => rsa.ExportRSA(),
            EccSecretKey ecc => ecc.ExportECDsa(),
            AkpSecretKey akp => akp.ExportMLDsa(),
            SlhDsaSecretKey slhDsa => slhDsa.ExportSlhDsa(),
            MlKemSecretKey mlKem => mlKem.ExportMLKem(),
            CompositeMlDsaSecretKey composite => composite.ExportCompositeMLDsa(),
            _ => throw new InvalidOperationException($"No export of a '{key.KeyType}' key."),
        };
#pragma warning restore SYSLIB5006
}
