// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Secrets.KeyRing.Facades;
using NCode.Secrets.KeyRing.Options;

namespace NCode.Secrets.KeyRing.Tests;

/// <summary>
/// Opens one RSA key, one ECDSA key and one ECDH key that live in memory, so the provider's logic runs on every
/// platform without a key store. Each open returns a new object over the same key, and counts itself.
/// </summary>
/// <param name="curve">The curve of the ECDSA and ECDH keys.</param>
internal sealed class InMemoryKeyOpener(ECCurve curve) : IKeyRingKeyOpener, IDisposable
{
    private const string MissingKeyName = "missing";

    private int _opens;

    private int _publicKeyOpens;

    public InMemoryKeyOpener()
        : this(ECCurve.NamedCurves.nistP256) { }

    public RSA Rsa { get; } = RSA.Create(2048);

    public ECDsa Ecdsa { get; } = ECDsa.Create(curve);

    public ECDiffieHellman Ecdh { get; } = ECDiffieHellman.Create(curve);

    public int Opens => Volatile.Read(ref _opens);

    public int PublicKeyOpens => Volatile.Read(ref _publicKeyOpens);

    public RSA OpenRsa(KeyRingStoreOptions store, string keyName) =>
        OpenRsa(keyName, publicKeyOnly: false);

    public RSA OpenRsaPublicKey(KeyRingStoreOptions store, string keyName) =>
        OpenRsa(keyName, publicKeyOnly: true);

    public ECDsa OpenEcdsa(KeyRingStoreOptions store, string keyName) =>
        OpenEcdsa(keyName, publicKeyOnly: false);

    public ECDsa OpenEcdsaPublicKey(KeyRingStoreOptions store, string keyName) =>
        OpenEcdsa(keyName, publicKeyOnly: true);

    public ECDiffieHellman OpenEcdh(KeyRingStoreOptions store, string keyName) =>
        OpenEcdh(keyName, publicKeyOnly: false);

    public ECDiffieHellman OpenEcdhPublicKey(KeyRingStoreOptions store, string keyName) =>
        OpenEcdh(keyName, publicKeyOnly: true);

    public RSA OpenRsa(string keyName, bool publicKeyOnly)
    {
        CountOpen(keyName, publicKeyOnly);
        var parameters = Rsa.ExportParameters(includePrivateParameters: true);
        return RSA.Create(parameters);
    }

    public ECDsa OpenEcdsa(string keyName, bool publicKeyOnly)
    {
        CountOpen(keyName, publicKeyOnly);
        var parameters = Ecdsa.ExportParameters(includePrivateParameters: true);
        return ECDsa.Create(parameters);
    }

    public ECDiffieHellman OpenEcdh(string keyName, bool publicKeyOnly)
    {
        CountOpen(keyName, publicKeyOnly);
        var parameters = Ecdh.ExportParameters(includePrivateParameters: true);
        return ECDiffieHellman.Create(parameters);
    }

    public void Dispose()
    {
        Rsa.Dispose();
        Ecdsa.Dispose();
        Ecdh.Dispose();
    }

    private void CountOpen(string keyName, bool publicKeyOnly)
    {
        if (string.Equals(keyName, MissingKeyName, StringComparison.Ordinal))
        {
            throw new CryptographicException("The store holds no such key.");
        }

        Interlocked.Increment(ref _opens);
        if (publicKeyOnly)
        {
            Interlocked.Increment(ref _publicKeyOpens);
        }
    }
}
