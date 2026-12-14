// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using BenchmarkDotNet.Attributes;
using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.KeyMaterial;

namespace NCode.Secrets.Benchmarks;

/// <summary>
/// Measures protecting key material in memory and unprotecting it, through the protector of <c>AddSecretsLibrary()</c>,
/// for 32 bytes, a 256-bit symmetric key, and for 1 KiB and 4 KiB, about the PKCS#8 of an RSA and a post-quantum key.
/// </summary>
// See ADR-1668.
[MemoryDiagnoser]
public class ProtectionBenchmarks
{
    /// <summary>
    /// Gets or sets the size of the material, in bytes.
    /// </summary>
    [Params(32, 1024, 4096)]
    public int Size { get; set; } = 32;

    /// <summary>
    /// Gets the protector of <c>AddSecretsLibrary()</c>.
    /// </summary>
    private ISecretKeyMaterialProtector Protector { get; } =
        BenchmarkKeys.Services.GetRequiredService<ISecretKeyMaterialProtector>();

    /// <summary>
    /// Gets or sets the material that <see cref="Protect"/> protects.
    /// </summary>
    private byte[] Plaintext { get; set; } = [];

    /// <summary>
    /// Gets or sets the protected material that <see cref="Unprotect"/> unprotects.
    /// </summary>
    private ReadOnlyMemory<byte> Protected { get; set; }

    /// <summary>
    /// Fills the material with bytes from a fixed seed and protects it once.
    /// </summary>
    [GlobalSetup]
    public void Setup()
    {
        var random = new Random(1666);
        Plaintext = new byte[Size];
        random.NextBytes(Plaintext);
        Protected = Protector.Protect(Plaintext);
    }

    /// <summary>
    /// Protects the material.
    /// </summary>
    /// <returns>The protected material.</returns>
    [Benchmark]
    public ReadOnlyMemory<byte> Protect() => Protector.Protect(Plaintext);

    /// <summary>
    /// Rents the unprotected material and returns it.
    /// </summary>
    /// <returns>The length of the unprotected material.</returns>
    [Benchmark]
    public int Unprotect()
    {
        using var lease = Protector.RentUnprotected(Protected.Span, out var plaintext);
        return plaintext.Length;
    }
}
