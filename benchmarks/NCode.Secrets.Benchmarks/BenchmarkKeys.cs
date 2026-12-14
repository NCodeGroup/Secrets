// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Frozen;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Benchmarks;

/// <summary>
/// Provides the services of <c>AddSecretsLibrary()</c> and the key kinds the benchmarks measure: the kinds this platform
/// supports, each with the parameters its key is generated with.
/// </summary>
// See ADR-1668 decision 2.
internal static class BenchmarkKeys
{
    /// <summary>
    /// Gets the generation parameters of each key kind, by its key type.
    /// </summary>
    private static FrozenDictionary<string, SecretKeyGenerationParameters> Parameters { get; } =
        new Dictionary<string, SecretKeyGenerationParameters>(StringComparer.Ordinal)
        {
            [SecretKeyTypes.Rsa] = new() { KeySizeBits = 2048 },
            [SecretKeyTypes.Ecc] = new() { KeySizeBits = 256, Curve = "P-256" },
            [SecretKeyTypes.Symmetric] = new() { KeySizeBits = 256 },
            [SecretKeyTypes.Akp] = new() { KeySizeBits = 15616, Curve = "ML-DSA-65" },
            [SecretKeyTypes.SlhDsa] = new() { KeySizeBits = 256, Curve = "SLH-DSA-SHA2-128f" },
            [SecretKeyTypes.MlKem] = new() { KeySizeBits = 9472, Curve = "ML-KEM-768" },
            [SecretKeyTypes.CompositeMlDsa] = new()
            {
                KeySizeBits = 15616,
                Curve = "MLDSA65-ECDSA-P256-SHA512",
            },
        }.ToFrozenDictionary(StringComparer.Ordinal);

    /// <summary>
    /// Gets the services of <c>AddSecretsLibrary()</c>.
    /// </summary>
    public static IServiceProvider Services { get; } = CreateServices();

    /// <summary>
    /// Gets the empty key, which a benchmark holds until its setup creates the key it measures.
    /// </summary>
    public static SecretKey Empty { get; } = Services.GetRequiredService<ISecretKeyFactory>().Empty;

    /// <summary>
    /// Gets the key types of the key kinds this platform supports, in a fixed order.
    /// </summary>
    public static IReadOnlyList<string> SupportedKinds { get; } = GetSupportedKinds();

    /// <summary>
    /// Gets the key types of the asymmetric key kinds this platform supports, in a fixed order.
    /// </summary>
    public static IReadOnlyList<string> SupportedAsymmetricKinds { get; } =
    [.. SupportedKinds.Where(kind => kind != SecretKeyTypes.Symmetric)];

    /// <summary>
    /// Generates a key of a kind with its generation parameters.
    /// </summary>
    /// <param name="kind">The key type of the key kind.</param>
    /// <param name="keyId">The key's id.</param>
    /// <returns>The generated key.</returns>
    public static SecretKey Generate(string kind, string keyId)
    {
        var catalog = Services.GetRequiredService<ISecretKeyTypeCatalog>();
        var metadata = new KeyMetadata { KeyId = keyId };
        var parameters = Parameters[kind];
        return catalog.GenerateKey(kind, metadata, parameters);
    }

    /// <summary>
    /// Creates the services of <c>AddSecretsLibrary()</c>.
    /// </summary>
    /// <returns>The service provider.</returns>
    private static ServiceProvider CreateServices()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary();
        return services.BuildServiceProvider();
    }

    // .NET 10's SLH-DSA and composite ML-DSA types are [Experimental] (SYSLIB5006); this only asks whether the platform
    // supports them.
    // See ADR-1597 and ADR-1605.
#pragma warning disable SYSLIB5006
    /// <summary>
    /// Lists the key types of the key kinds this platform supports.
    /// </summary>
    /// <returns>The key types, in a fixed order.</returns>
    private static List<string> GetSupportedKinds()
    {
        List<string> kinds = [SecretKeyTypes.Rsa, SecretKeyTypes.Ecc, SecretKeyTypes.Symmetric];
        if (MLDsa.IsSupported)
            kinds.Add(SecretKeyTypes.Akp);
        if (SlhDsa.IsSupported)
            kinds.Add(SecretKeyTypes.SlhDsa);
        if (MLKem.IsSupported)
            kinds.Add(SecretKeyTypes.MlKem);
        if (CompositeMLDsa.IsAlgorithmSupported(CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256))
            kinds.Add(SecretKeyTypes.CompositeMlDsa);
        return kinds;
    }
#pragma warning restore SYSLIB5006
}
