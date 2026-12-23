// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using JetBrains.Annotations;
using NCode.Secrets.KeyRing.Options;

namespace NCode.Secrets.KeyRing.Facades;

/// <summary>
/// Opens a key that a key store of the operating system holds, as the .NET object that signs, decrypts or agrees keys
/// with it. The key-ring provider opens every key through it, a host can replace it to supply a PIN its own way, and a
/// test can replace it so that no key store is needed.
/// </summary>
/// <remarks>
/// <para>
/// The caller disposes each object that a method returns. The object holds a handle to the key and never the key's
/// private half, which stays in the device.
/// </para>
/// <para>
/// A method throws <see cref="CryptographicException"/> when the store refuses the key, when the key doesn't exist,
/// and when the key is of another kind than the method opens, such as an elliptic-curve key opened as an RSA key. The
/// key-ring provider keeps each object for its own life and uses it one call at a time.
/// </para>
/// </remarks>
/// <seealso href="/guides/use-a-key-ring/"/>
// See ADR-1710 decisions 6 and 7.
[PublicAPI]
public interface IKeyRingKeyOpener
{
    /// <summary>
    /// Opens an RSA key.
    /// </summary>
    /// <param name="store">The options of the key store that holds the key.</param>
    /// <param name="keyName">The key's own name in the store.</param>
    /// <returns>The RSA key, which the caller disposes.</returns>
    /// <exception cref="CryptographicException">
    /// The store refuses the key, or the key is not an RSA key.
    /// </exception>
    RSA OpenRsa(KeyRingStoreOptions store, string keyName);

    /// <summary>
    /// Opens an elliptic-curve key that signs with ECDSA.
    /// </summary>
    /// <param name="store">The options of the key store that holds the key.</param>
    /// <param name="keyName">The key's own name in the store.</param>
    /// <returns>The ECDSA key, which the caller disposes.</returns>
    /// <exception cref="CryptographicException">
    /// The store refuses the key, or the key is not an elliptic-curve key for ECDSA.
    /// </exception>
    ECDsa OpenEcdsa(KeyRingStoreOptions store, string keyName);

    /// <summary>
    /// Opens an elliptic-curve key that agrees keys with ECDH.
    /// </summary>
    /// <param name="store">The options of the key store that holds the key.</param>
    /// <param name="keyName">The key's own name in the store.</param>
    /// <returns>The ECDH key, which the caller disposes.</returns>
    /// <exception cref="CryptographicException">
    /// The store refuses the key, or the key is not an elliptic-curve key for ECDH.
    /// </exception>
    ECDiffieHellman OpenEcdh(KeyRingStoreOptions store, string keyName);

    /// <summary>
    /// Opens an RSA key to read only its public half.
    /// </summary>
    /// <param name="store">The options of the key store that holds the key.</param>
    /// <param name="keyName">The key's own name in the store.</param>
    /// <returns>The RSA key, which the caller disposes and which may hold only its public half.</returns>
    /// <exception cref="CryptographicException">
    /// The store refuses the key, or the key is not an RSA key.
    /// </exception>
    RSA OpenRsaPublicKey(KeyRingStoreOptions store, string keyName);

    /// <summary>
    /// Opens an elliptic-curve key that signs with ECDSA to read only its public half.
    /// </summary>
    /// <param name="store">The options of the key store that holds the key.</param>
    /// <param name="keyName">The key's own name in the store.</param>
    /// <returns>The ECDSA key, which the caller disposes and which may hold only its public half.</returns>
    /// <exception cref="CryptographicException">
    /// The store refuses the key, or the key is not an elliptic-curve key for ECDSA.
    /// </exception>
    ECDsa OpenEcdsaPublicKey(KeyRingStoreOptions store, string keyName);

    /// <summary>
    /// Opens an elliptic-curve key that agrees keys with ECDH to read only its public half.
    /// </summary>
    /// <param name="store">The options of the key store that holds the key.</param>
    /// <param name="keyName">The key's own name in the store.</param>
    /// <returns>The ECDH key, which the caller disposes and which may hold only its public half.</returns>
    /// <exception cref="CryptographicException">
    /// The store refuses the key, or the key is not an elliptic-curve key for ECDH.
    /// </exception>
    ECDiffieHellman OpenEcdhPublicKey(KeyRingStoreOptions store, string keyName);
}
