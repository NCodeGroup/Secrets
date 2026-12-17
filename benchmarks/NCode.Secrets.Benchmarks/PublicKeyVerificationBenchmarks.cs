// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Secrets.Benchmarks;

/// <summary>
/// Measures verifying a signature with a key that holds only its public half, for the elliptic-curve and ML-DSA kinds
/// the platform supports: through a .NET object the key exports for the one verification and disposes, and through the
/// key's own <c>VerifyData</c>, which reuses the object it verifies with.
/// </summary>
// See ADR-1668 and ADR-1701.
[MemoryDiagnoser]
public class PublicKeyVerificationBenchmarks
{
    /// <summary>
    /// Gets the key kinds this platform verifies with.
    /// </summary>
    public static IEnumerable<string> Kinds { get; } = GetKinds();

    /// <summary>
    /// Gets the data that was signed, shaped like the signing input of a JSON Web Signature.
    /// </summary>
    private static byte[] Data { get; } =
        "eyJhbGciOiJFUzI1NiIsImtpZCI6InZlcmlmeS0xIn0.eyJpc3MiOiJiZW5jaG1hcmsiLCJzdWIiOiJ2ZXJpZnkifQ"u8.ToArray();

    /// <summary>
    /// Gets or sets the key type of the key kind to measure.
    /// </summary>
    [ParamsSource(nameof(Kinds))]
    public string Kind { get; set; } = SecretKeyTypes.Ecc;

    /// <summary>
    /// Gets or sets the public key the benchmark verifies with.
    /// </summary>
    private SecretKey Key { get; set; } = BenchmarkKeys.Empty;

    /// <summary>
    /// Gets or sets the signature of <see cref="Data"/>.
    /// </summary>
    private byte[] Signature { get; set; } = [];

    /// <summary>
    /// Signs the data with a new key of the measured kind and creates the key's public half.
    /// </summary>
    [GlobalSetup]
    public void Setup()
    {
        var factory = BenchmarkKeys.Services.GetRequiredService<ISecretKeyFactory>();
        var metadata = new KeyMetadata { KeyId = "verify-1" };
        if (Kind == SecretKeyTypes.Akp)
        {
            using var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
            Signature = mlDsa.SignData(Data);
            Key = factory.CreateAkpPublicKey(metadata, mlDsa);
            return;
        }

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Signature = ecdsa.SignData(Data, HashAlgorithmName.SHA256);
        Key = factory.CreateEccPublicKey(metadata, ecdsa);
    }

    /// <summary>
    /// Exports the key as a .NET object, verifies the signature with it and disposes it.
    /// </summary>
    /// <returns>Whether the signature is valid.</returns>
    [Benchmark(Baseline = true)]
    public bool ExportAndVerify()
    {
        if (Key is AkpSecretKey akpKey)
        {
            using var mlDsa = akpKey.ExportMLDsa();
            return mlDsa.VerifyData(Data, Signature);
        }

        var eccKey = (EccSecretKey)Key;
        using var ecdsa = eccKey.ExportECDsa();
        return ecdsa.VerifyData(Data, Signature, HashAlgorithmName.SHA256);
    }

    /// <summary>
    /// Verifies the signature through the key itself, which reuses the .NET object it verifies with.
    /// </summary>
    /// <returns>Whether the signature is valid.</returns>
    [Benchmark]
    public bool Verify()
    {
        if (Key is AkpSecretKey akpKey)
            return akpKey.VerifyData(Data, Signature);

        var eccKey = (EccSecretKey)Key;
        return eccKey.VerifyData(Data, Signature, HashAlgorithmName.SHA256);
    }

    /// <summary>
    /// Lists the key types of the key kinds this platform verifies with.
    /// </summary>
    /// <returns>The key types, in a fixed order.</returns>
    private static List<string> GetKinds()
    {
        List<string> kinds = [SecretKeyTypes.Ecc];
        if (MLDsa.IsSupported)
            kinds.Add(SecretKeyTypes.Akp);
        return kinds;
    }
}
