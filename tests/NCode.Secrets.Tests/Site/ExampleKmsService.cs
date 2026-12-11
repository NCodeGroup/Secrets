// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;

namespace NCode.Secrets.Tests.Site;

// The stand-in for the key management service: one P-256 key whose private half stays in it.
public sealed class ExampleKmsService : IDisposable
{
    public const string KeyId = "example-key-1";

    private ECDsa Key { get; } = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public byte[] GetPublicKey(string keyId)
    {
        CheckKeyId(keyId);
        return Key.ExportSubjectPublicKeyInfo();
    }

    public int Sign(string keyId, ReadOnlySpan<byte> data, Span<byte> signature)
    {
        CheckKeyId(keyId);
        return Key.SignData(data, signature, HashAlgorithmName.SHA256);
    }

    public void Dispose() => Key.Dispose();

    private static void CheckKeyId(string keyId)
    {
        if (keyId != KeyId)
            throw new CryptographicException($"The service holds no key '{keyId}'.");
    }
}
