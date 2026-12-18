// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using Microsoft.Extensions.DependencyInjection;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Secrets.Benchmarks;

/// <summary>
/// Measures encrypting a content encryption key with an RSA key that holds only its public half, as <c>RSA-OAEP-256</c>
/// does: through an <see cref="RSA"/> the key exports for the one encryption and disposes, and through the key's own
/// <c>Encrypt</c>, which reuses the object it encrypts with.
/// </summary>
// See ADR-1668 and ADR-1706.
[MemoryDiagnoser]
public class PublicKeyEncryptionBenchmarks
{
    /// <summary>
    /// Gets the content encryption key to encrypt, 32 bytes, as <c>A256GCM</c> takes.
    /// </summary>
    private static byte[] ContentKey { get; } = "a 32-byte content encryption key"u8.ToArray();

    /// <summary>
    /// Gets the buffer that receives the encrypted content key, as long as the key's modulus.
    /// </summary>
    private byte[] Ciphertext { get; } = new byte[256];

    /// <summary>
    /// Gets or sets the public key the benchmark encrypts with.
    /// </summary>
    private SecretKey Key { get; set; } = BenchmarkKeys.Empty;

    /// <summary>
    /// Creates the public half of a new RSA-2048 key.
    /// </summary>
    [GlobalSetup]
    public void Setup()
    {
        var factory = BenchmarkKeys.Services.GetRequiredService<ISecretKeyFactory>();
        var metadata = new KeyMetadata { KeyId = "encrypt-1" };
        using var rsa = RSA.Create(2048);
        Key = factory.CreateRsaPublicKey(metadata, rsa);
    }

    /// <summary>
    /// Exports the key as an <see cref="RSA"/>, encrypts the content key with it and disposes it.
    /// </summary>
    /// <returns>The number of bytes written.</returns>
    [Benchmark(Baseline = true)]
    public int ExportAndEncrypt()
    {
        var rsaKey = (RsaSecretKey)Key;
        using var rsa = rsaKey.ExportRSA();
        return rsa.Encrypt(ContentKey, Ciphertext, RSAEncryptionPadding.OaepSHA256);
    }

    /// <summary>
    /// Encrypts the content key through the key itself, which reuses the <see cref="RSA"/> it encrypts with.
    /// </summary>
    /// <returns>The number of bytes written.</returns>
    [Benchmark]
    public int Encrypt()
    {
        var rsaKey = (RsaSecretKey)Key;
        return rsaKey.Encrypt(ContentKey, Ciphertext, RSAEncryptionPadding.OaepSHA256);
    }
}
