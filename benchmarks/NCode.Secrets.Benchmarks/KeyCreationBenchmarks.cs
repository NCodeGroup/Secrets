// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using BenchmarkDotNet.Attributes;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Secrets.Benchmarks;

/// <summary>
/// Measures generating a key of each kind, and importing one: an asymmetric key from its PKCS#8 private key, and a
/// symmetric key from its material.
/// </summary>
// See ADR-1668.
[MemoryDiagnoser]
public class KeyCreationBenchmarks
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
    /// Gets the key factory of <c>AddSecretsLibrary()</c>.
    /// </summary>
    private ISecretKeyFactory Factory { get; } =
        BenchmarkKeys.Services.GetRequiredService<ISecretKeyFactory>();

    /// <summary>
    /// Gets the metadata of each key the benchmarks import.
    /// </summary>
    private KeyMetadata Metadata { get; } = new() { KeyId = "created-1" };

    /// <summary>
    /// Gets or sets the material that <see cref="Import"/> imports: a PKCS#8 private key, or symmetric material.
    /// </summary>
    private byte[] Material { get; set; } = [];

    /// <summary>
    /// Generates a key of the measured kind and exports the material that <see cref="Import"/> imports.
    /// </summary>
    [GlobalSetup]
    public void Setup()
    {
        var key = BenchmarkKeys.Generate(Kind, "created-0");
        Material = ExportMaterial(key);
    }

    /// <summary>
    /// Generates a key of the measured kind.
    /// </summary>
    /// <returns>The generated key.</returns>
    [Benchmark]
    public SecretKey Generate() => BenchmarkKeys.Generate(Kind, "created-1");

    /// <summary>
    /// Imports a key of the measured kind.
    /// </summary>
    /// <returns>The imported key.</returns>
    [Benchmark]
    public SecretKey Import() =>
        Kind == SecretKeyTypes.Symmetric
            ? Factory.CreateSymmetric(Metadata, Material)
            : Factory.CreatePkcs8(Metadata, Material);

    // .NET 10's SLH-DSA and composite ML-DSA types are [Experimental] (SYSLIB5006); this exports keys through them.
    // See ADR-1597 and ADR-1605.
#pragma warning disable SYSLIB5006
    /// <summary>
    /// Exports a generated key's material: a symmetric key's bytes, or an asymmetric key's PKCS#8 private key.
    /// </summary>
    /// <param name="key">The generated key.</param>
    /// <returns>The material.</returns>
    private static byte[] ExportMaterial(SecretKey key)
    {
        switch (key)
        {
            case SymmetricSecretKey symmetricKey:
                using (var material = BufferFactory.CreateContiguousBufferWriter(isSensitive: true))
                {
                    IBufferWriter<byte> writer = material;
                    symmetricKey.ExportPrivateKey(ref writer);
                    return material.WrittenSpan.ToArray();
                }
            case RsaSecretKey rsaKey:
                using (var rsa = rsaKey.ExportRSA())
                    return rsa.ExportPkcs8PrivateKey();
            case EccSecretKey eccKey:
                using (var ecdsa = eccKey.ExportECDsa())
                    return ecdsa.ExportPkcs8PrivateKey();
            case AkpSecretKey akpKey:
                using (var mlDsa = akpKey.ExportMLDsa())
                    return mlDsa.ExportPkcs8PrivateKey();
            case SlhDsaSecretKey slhDsaKey:
                using (var slhDsa = slhDsaKey.ExportSlhDsa())
                    return slhDsa.ExportPkcs8PrivateKey();
            case MlKemSecretKey mlKemKey:
                using (var mlKem = mlKemKey.ExportMLKem())
                    return mlKem.ExportPkcs8PrivateKey();
            case CompositeMlDsaSecretKey compositeKey:
                using (var composite = compositeKey.ExportCompositeMLDsa())
                    return composite.ExportPkcs8PrivateKey();
            default:
                throw new InvalidOperationException($"No export of a '{key.KeyType}' key.");
        }
    }
#pragma warning restore SYSLIB5006
}
