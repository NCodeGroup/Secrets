// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Runtime.Versioning;
using System.Security.Cryptography;
using JetBrains.Annotations;
using NCode.Secrets.KeyRing.Options;

namespace NCode.Secrets.KeyRing.Facades;

/// <summary>
/// Provides the default implementation of <see cref="IKeyRingKeyOpener"/>: a key storage provider of Windows CNG on
/// Windows, and an OpenSSL provider on Linux.
/// </summary>
/// <remarks>
/// <para>
/// On Windows the key is the CNG key that has the name, in the key storage provider the store names and in the user's
/// key store or the machine's. The key opens silently, so a key that needs a PIN the process doesn't hold fails rather
/// than prompting.
/// </para>
/// <para>
/// On Linux the key is the one that the OpenSSL provider the store names returns for the store's URI template, with
/// the key's name percent-encoded into it. The public half comes from the store's public-key template when the store
/// has one.
/// </para>
/// <para>
/// On any other platform every method throws <see cref="PlatformNotSupportedException"/>.
/// </para>
/// </remarks>
// See ADR-1710 decisions 6, 7 and 9.
[PublicAPI]
public sealed class DefaultKeyRingKeyOpener : IKeyRingKeyOpener
{
    /// <summary>
    /// The message of the exception that each method throws on a platform other than Windows and Linux.
    /// </summary>
    private const string UnsupportedPlatformMessage =
        "The key-ring provider reaches the key stores of Windows and Linux only.";

    /// <inheritdoc />
    public RSA OpenRsa(KeyRingStoreOptions store, string keyName) =>
        OpenRsa(store, keyName, publicKeyOnly: false);

    /// <inheritdoc />
    public RSA OpenRsaPublicKey(KeyRingStoreOptions store, string keyName) =>
        OpenRsa(store, keyName, publicKeyOnly: true);

    /// <inheritdoc />
    public ECDsa OpenEcdsa(KeyRingStoreOptions store, string keyName) =>
        OpenEcdsa(store, keyName, publicKeyOnly: false);

    /// <inheritdoc />
    public ECDsa OpenEcdsaPublicKey(KeyRingStoreOptions store, string keyName) =>
        OpenEcdsa(store, keyName, publicKeyOnly: true);

    /// <inheritdoc />
    public ECDiffieHellman OpenEcdh(KeyRingStoreOptions store, string keyName) =>
        OpenEcdh(store, keyName, publicKeyOnly: false);

    /// <inheritdoc />
    public ECDiffieHellman OpenEcdhPublicKey(KeyRingStoreOptions store, string keyName) =>
        OpenEcdh(store, keyName, publicKeyOnly: true);

    /// <summary>
    /// Opens an RSA key through the key store of the platform, or only its public half when
    /// <paramref name="publicKeyOnly"/> is <see langword="true"/>.
    /// </summary>
    /// <param name="store">The options of the key store that holds the key.</param>
    /// <param name="keyName">The key's own name in the store.</param>
    /// <param name="publicKeyOnly">
    /// <see langword="true"/> to open only the key's public half, from the store's public-key template on Linux when
    /// the store has one; otherwise, <see langword="false"/>.
    /// </param>
    /// <returns>The RSA key, which the caller disposes.</returns>
    private static RSA OpenRsa(KeyRingStoreOptions store, string keyName, bool publicKeyOnly)
    {
        ValidateArguments(store, keyName);

        if (OperatingSystem.IsWindows())
        {
            using var key = OpenCngKey(store, keyName, CngAlgorithmGroup.Rsa);
            return new RSACng(key);
        }

        if (OperatingSystem.IsLinux())
        {
            using var handle = OpenHandle(store, keyName, publicKeyOnly);
            return new RSAOpenSsl(handle);
        }

        throw new PlatformNotSupportedException(UnsupportedPlatformMessage);
    }

    /// <summary>
    /// Opens an elliptic-curve key that signs with ECDSA through the key store of the platform, or only its public half
    /// when <paramref name="publicKeyOnly"/> is <see langword="true"/>.
    /// </summary>
    /// <param name="store">The options of the key store that holds the key.</param>
    /// <param name="keyName">The key's own name in the store.</param>
    /// <param name="publicKeyOnly">
    /// <see langword="true"/> to open only the key's public half, from the store's public-key template on Linux when
    /// the store has one; otherwise, <see langword="false"/>.
    /// </param>
    /// <returns>The ECDSA key, which the caller disposes.</returns>
    private static ECDsa OpenEcdsa(KeyRingStoreOptions store, string keyName, bool publicKeyOnly)
    {
        ValidateArguments(store, keyName);

        if (OperatingSystem.IsWindows())
        {
            using var key = OpenCngKey(store, keyName, CngAlgorithmGroup.ECDsa);
            return new ECDsaCng(key);
        }

        if (OperatingSystem.IsLinux())
        {
            using var handle = OpenHandle(store, keyName, publicKeyOnly);
            return new ECDsaOpenSsl(handle);
        }

        throw new PlatformNotSupportedException(UnsupportedPlatformMessage);
    }

    /// <summary>
    /// Opens an elliptic-curve key that agrees keys with ECDH through the key store of the platform, or only its public
    /// half when <paramref name="publicKeyOnly"/> is <see langword="true"/>.
    /// </summary>
    /// <param name="store">The options of the key store that holds the key.</param>
    /// <param name="keyName">The key's own name in the store.</param>
    /// <param name="publicKeyOnly">
    /// <see langword="true"/> to open only the key's public half, from the store's public-key template on Linux when
    /// the store has one; otherwise, <see langword="false"/>.
    /// </param>
    /// <returns>The ECDH key, which the caller disposes.</returns>
    private static ECDiffieHellman OpenEcdh(
        KeyRingStoreOptions store,
        string keyName,
        bool publicKeyOnly
    )
    {
        ValidateArguments(store, keyName);

        if (OperatingSystem.IsWindows())
        {
            using var key = OpenCngKey(store, keyName, CngAlgorithmGroup.ECDiffieHellman);
            return new ECDiffieHellmanCng(key);
        }

        if (OperatingSystem.IsLinux())
        {
            using var handle = OpenHandle(store, keyName, publicKeyOnly);
            return new ECDiffieHellmanOpenSsl(handle);
        }

        throw new PlatformNotSupportedException(UnsupportedPlatformMessage);
    }

    /// <summary>
    /// Checks the arguments that every method takes.
    /// </summary>
    /// <param name="store">The options of the key store that holds the key.</param>
    /// <param name="keyName">The key's own name in the store.</param>
    private static void ValidateArguments(KeyRingStoreOptions store, string keyName)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentException.ThrowIfNullOrEmpty(keyName);
    }

    /// <summary>
    /// Opens a CNG key and checks the group of its algorithm, since a CNG key is made for ECDSA or for ECDH and the
    /// other .NET object refuses it.
    /// </summary>
    /// <param name="store">The options of the key store that holds the key.</param>
    /// <param name="keyName">The key's CNG name.</param>
    /// <param name="group">The group of the algorithm that the key must be made for.</param>
    /// <returns>The key, which the caller disposes.</returns>
    /// <exception cref="ArgumentException">The store names no provider.</exception>
    /// <exception cref="CryptographicException">The key is made for an algorithm of another group.</exception>
    [SupportedOSPlatform("windows")]
    private static CngKey OpenCngKey(
        KeyRingStoreOptions store,
        string keyName,
        CngAlgorithmGroup group
    )
    {
        var scope = store.MachineKey ? CngKeyOpenOptions.MachineKey : CngKeyOpenOptions.UserKey;
        ArgumentException.ThrowIfNullOrEmpty(store.Provider, nameof(store));
        var provider = new CngProvider(store.Provider);
        var key = CngKey.Open(keyName, provider, scope | CngKeyOpenOptions.Silent);
        if (key.AlgorithmGroup == group)
        {
            return key;
        }

        var actual = key.AlgorithmGroup?.AlgorithmGroup;
        key.Dispose();
        throw new CryptographicException(
            $"The key is a {actual} key, not a {group.AlgorithmGroup} key."
        );
    }

    /// <summary>
    /// Opens a key through an OpenSSL provider, from the URI that the store's template gives for the key.
    /// </summary>
    /// <param name="store">The options of the key store that holds the key.</param>
    /// <param name="keyName">The key's own name, which becomes one percent-encoded component of the URI.</param>
    /// <param name="publicKeyOnly">
    /// <see langword="true"/> to use the store's public-key template when it has one; otherwise,
    /// <see langword="false"/> to use the key template.
    /// </param>
    /// <returns>The handle to the key, which the caller disposes.</returns>
    /// <exception cref="ArgumentException">The store names no provider, or no URI template for the key.</exception>
    [SupportedOSPlatform("linux")]
    private static SafeEvpPKeyHandle OpenHandle(
        KeyRingStoreOptions store,
        string keyName,
        bool publicKeyOnly
    )
    {
        ArgumentException.ThrowIfNullOrEmpty(store.Provider, nameof(store));
        var template =
            publicKeyOnly && !string.IsNullOrEmpty(store.PublicKeyUriTemplate)
                ? store.PublicKeyUriTemplate
                : store.KeyUriTemplate;
        ArgumentException.ThrowIfNullOrEmpty(template, nameof(store));

        var encodedName = Uri.EscapeDataString(keyName);
        var uri = template.Replace(
            KeyRingStoreOptions.KeyPlaceholder,
            encodedName,
            StringComparison.Ordinal
        );
        return SafeEvpPKeyHandle.OpenKeyFromProvider(store.Provider, uri);
    }
}
