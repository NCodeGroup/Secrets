// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using NCode.Secrets.KeyRing.Facades;
using NCode.Secrets.KeyRing.Options;
using NCode.Secrets.KeyTypes;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.KeyRing;

/// <summary>
/// Provides an implementation of <see cref="IRemoteKeyProvider"/> that signs, decrypts and agrees keys with RSA and
/// elliptic-curve keys that a key store of the operating system holds, a Windows CNG key storage provider or an
/// OpenSSL provider, so the private half of a key never leaves the device. An operator provisions every key: the
/// provider creates, lists, retags and destroys none.
/// </summary>
/// <remarks>
/// <para>
/// The identifier of a key is <c>&lt;store&gt;/&lt;key&gt;</c>: the name of a store in the options, then the key's own
/// name in it. The constructor does no I/O and a key is not opened before the first call that uses it. Each store has
/// a gate that bounds the calls it serves at once, and the provider keeps the objects that its calls open until it is
/// disposed, after which a call throws <see cref="ObjectDisposedException"/>.
/// </para>
/// <para>
/// A store that the options don't name, or an identifier that is not <c>&lt;store&gt;/&lt;key&gt;</c>, is an
/// <see cref="ArgumentException"/>. A key that the store refuses, a key of another size, curve or kind than the
/// request's row, and a buffer that is too small are each a <see cref="CryptographicException"/>. No message names a
/// key's name, a URI template or a PIN, and a shared secret that the key returns is zeroed after it is copied into the
/// caller's buffer.
/// </para>
/// </remarks>
/// <param name="options">The options that name the stores.</param>
/// <param name="opener">The opener that reaches a key in a store.</param>
// See ADR-1710 decisions 5, 6 and 10.
internal sealed class KeyRingRemoteKeyProvider(
    IOptions<KeyRingRemoteKeyProviderOptions> options,
    IKeyRingKeyOpener opener
)
    : IRemoteKeyProvider,
        IRemotePublicKeyReader,
        IRemoteKeySigner,
        IRemoteKeyDecryptor,
        IRemoteKeyAgreement,
        IDisposable
{
    /// <summary>
    /// The message of the <see cref="ArgumentException"/> for a request that carries an access, which the service
    /// takes on no access for.
    /// </summary>
    private const string NoAccessMessage = "The key-ring service takes on no access.";

    /// <summary>
    /// The message that says a key identifier is not <c>&lt;store&gt;/&lt;key&gt;</c>.
    /// </summary>
    private const string NotStoreAndKeyMessage = "The key identifier is not <store>/<key>.";

    /// <summary>
    /// The message that says the service takes on no identity.
    /// </summary>
    private const string NoIdentityMessage = "The key-ring service takes on no identity.";

    /// <summary>
    /// Throws when a request carries an access, which the service takes on none of.
    /// </summary>
    /// <param name="access">The access of the request.</param>
    /// <param name="paramName">The name of the request's parameter.</param>
    /// <exception cref="ArgumentException">Thrown when <paramref name="access"/> isn't <see langword="null"/>.</exception>
    private static void ThrowIfAccess(RemoteKeyAccess? access, string paramName)
    {
        if (access is not null)
        {
            throw new ArgumentException(NoAccessMessage, paramName);
        }
    }

    /// <summary>
    /// The JOSE algorithm of the OAEP decryption over SHA-256, whose rows use that digest where the other row uses
    /// SHA-1.
    /// </summary>
    private const string RsaOaep256Algorithm = "RSA-OAEP-256";

    /// <summary>
    /// The prefix of the JOSE signing algorithms that sign with PSS padding.
    /// </summary>
    private const string PssAlgorithmPrefix = "PS";

    /// <summary>
    /// The message of the exception that a signature too large for the caller's buffer throws.
    /// </summary>
    private const string SignatureDoesNotFitMessage = "The signature does not fit in the buffer.";

    /// <summary>
    /// The message of the exception that a peer's public key throws when it is not a key on the curve of the requested
    /// row.
    /// </summary>
    private const string PeerKeyRefusedMessage =
        "The peer's public key is not a key on the curve of the requested row.";

    /// <summary>
    /// The message of the exception that a key throws when it is not a key on the curve of the requested row.
    /// </summary>
    private const string KeyNotOnRowCurveMessage =
        "The key is not a key on the curve of the requested row.";

    /// <summary>
    /// The value of <see cref="KeyRingKeyPart.PublicKeyOnly"/> for a call that uses the key's private half.
    /// </summary>
    private const bool FullKey = false;

    /// <summary>
    /// The value of <see cref="KeyRingKeyPart.PublicKeyOnly"/> for a call that reads the key's public half.
    /// </summary>
    private const bool PublicKeyOnly = true;

    /// <summary>
    /// Gets the curves that the provider's elliptic-curve rows name, by the JWK names that the rows carry.
    /// </summary>
    private static EccCurveSpecification[] RowCurves { get; } =
    [EccCurveSpecification.P256, EccCurveSpecification.P384, EccCurveSpecification.P521];

    /// <summary>
    /// Gets the options of the provider, which name the stores.
    /// </summary>
    private IOptions<KeyRingRemoteKeyProviderOptions> ProviderOptions { get; } = options;

    /// <summary>
    /// Gets the opener that reaches a key in a store.
    /// </summary>
    private IKeyRingKeyOpener Opener { get; } = opener;

    /// <summary>
    /// Gets the gates of the stores that a call has reached, by the store's name.
    /// </summary>
    private ConcurrentDictionary<string, KeyRingGate> Gates { get; } =
        new ConcurrentDictionary<string, KeyRingGate>(StringComparer.Ordinal);

    /// <summary>
    /// Gets or sets a value indicating whether the provider has been disposed, after which no call opens a key.
    /// </summary>
    private bool IsDisposed { get; set; }

    /// <inheritdoc />
    public string Name => RemoteKeyProviderNames.KeyRing;

    /// <inheritdoc />
    public bool TryValidateKeyId(string keyId, [NotNullWhen(false)] out string? failure)
    {
        ArgumentNullException.ThrowIfNull(keyId);

        if (KeyRingKeyId.TryParse(keyId, out _, out _))
        {
            failure = null;
            return true;
        }

        failure = NotStoreAndKeyMessage;
        return false;
    }

    /// <inheritdoc />
    public bool TryValidateIdentity(string identity, [NotNullWhen(false)] out string? failure)
    {
        ArgumentNullException.ThrowIfNull(identity);

        failure = NoIdentityMessage;
        return false;
    }

    /// <inheritdoc />
    public bool TryGetLocation(string keyId, [NotNullWhen(true)] out string? location)
    {
        ArgumentNullException.ThrowIfNull(keyId);

        location = null;
        return false;
    }

    /// <inheritdoc />
    /// <exception cref="InvalidOperationException">
    /// Always thrown: the provider creates no keys, since the operator provisions them in the device.
    /// </exception>
    public ValueTask<RemoteKeyCreationResult> CreateKeyAsync(
        RemoteKeyCreationRequest request,
        CancellationToken cancellationToken
    ) =>
        throw new InvalidOperationException(
            "The key-ring provider creates no keys: the operator provisions them in the device."
        );

    /// <inheritdoc />
    /// <exception cref="ArgumentException">
    /// Thrown when the key identifier of <paramref name="request"/> is not <c>&lt;store&gt;/&lt;key&gt;</c> of a store
    /// in the options, or the request's row is not of a secret type that the provider holds.
    /// </exception>
    /// <exception cref="CryptographicException">
    /// Thrown when the store refuses the key, the key is of another kind than the row's, or its size or curve is not
    /// the row's.
    /// </exception>
    public async ValueTask GetPublicKeyAsync(
        RemotePublicKeyRequest request,
        IBufferWriter<byte> subjectPublicKeyInfo,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(subjectPublicKeyInfo);
        ThrowIfAccess(request.Access, nameof(request));

        var (store, gate, keyName) = Resolve(request.KeyId, nameof(request));
        var row = request.Algorithm;
        var expectedSizeBits = row.KeySizeBits;
        var part = new KeyRingKeyPart(keyName, PublicKeyOnly);

        byte[] bytes;
        if (row.SecretType == SecretKeyTypes.Rsa)
        {
            bytes = await gate.RunAsync<RSA, byte[]>(
                    part,
                    () => Opener.OpenRsaPublicKey(store, keyName),
                    rsa => ExportPublicKey(rsa, expectedSizeBits),
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        else if (row.SecretType == SecretKeyTypes.Ecc && row is RemoteKeyAgreementAlgorithm)
        {
            bytes = await gate.RunAsync<ECDiffieHellman, byte[]>(
                    part,
                    () => Opener.OpenEcdhPublicKey(store, keyName),
                    ecdh => ExportEccPublicKey(ecdh, expectedSizeBits, row.Curve),
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        else if (row.SecretType == SecretKeyTypes.Ecc)
        {
            bytes = await gate.RunAsync<ECDsa, byte[]>(
                    part,
                    () => Opener.OpenEcdsaPublicKey(store, keyName),
                    ecdsa => ExportEccPublicKey(ecdsa, expectedSizeBits, row.Curve),
                    cancellationToken
                )
                .ConfigureAwait(false);
        }
        else
        {
            throw new ArgumentException(
                $"The key-ring provider holds no key of the secret type '{row.SecretType}'.",
                nameof(request)
            );
        }

        subjectPublicKeyInfo.Write(bytes);
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentException">
    /// Thrown when the key identifier of <paramref name="request"/> is not <c>&lt;store&gt;/&lt;key&gt;</c> of a store
    /// in the options, or the request's row names no digest.
    /// </exception>
    /// <exception cref="CryptographicException">
    /// Thrown when the store refuses the key or the signature does not fit in the buffer.
    /// </exception>
    public async ValueTask<int> SignAsync(
        RemoteSignatureRequest request,
        Memory<byte> signature,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        ThrowIfAccess(request.Access, nameof(request));

        var (store, gate, keyName) = Resolve(request.KeyId, nameof(request));
        var row = request.Algorithm;

        // The data of the request is the digest that the key signs (ADR-1568 decision 11).
        var digest = request.Data;
        var hash = row.DigestAlgorithm
            ?? throw new ArgumentException("The signing row names no digest.", nameof(request));
        var part = new KeyRingKeyPart(keyName, FullKey);

        if (row.SecretType == SecretKeyTypes.Rsa)
        {
            var isPss = row.Algorithm.StartsWith(PssAlgorithmPrefix, StringComparison.Ordinal);
            var padding = isPss ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1;

            return await gate.RunAsync<RSA, int>(
                    part,
                    () => Opener.OpenRsa(store, keyName),
                    rsa =>
                    {
                        if (
                            !rsa.TrySignHash(
                                digest.Span,
                                signature.Span,
                                hash,
                                padding,
                                out var written
                            )
                        )
                        {
                            throw new CryptographicException(SignatureDoesNotFitMessage);
                        }

                        return written;
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);
        }

        // The key's own type returns an ECDSA signature as the fixed-size r‖s.
        return await gate.RunAsync<ECDsa, int>(
                part,
                () => Opener.OpenEcdsa(store, keyName),
                ecdsa =>
                {
                    if (!ecdsa.TrySignHash(digest.Span, signature.Span, out var written))
                    {
                        throw new CryptographicException(SignatureDoesNotFitMessage);
                    }

                    return written;
                },
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentException">
    /// Thrown when the key identifier of <paramref name="request"/> is not <c>&lt;store&gt;/&lt;key&gt;</c> of a store
    /// in the options.
    /// </exception>
    /// <exception cref="CryptographicException">
    /// Thrown when the store refuses the key, the key refuses the ciphertext or the plaintext does not fit in the
    /// buffer.
    /// </exception>
    public async ValueTask<int> DecryptAsync(
        RemoteDecryptionRequest request,
        Memory<byte> plaintext,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        ThrowIfAccess(request.Access, nameof(request));

        var (store, gate, keyName) = Resolve(request.KeyId, nameof(request));
        var ciphertext = request.Ciphertext;
        var isSha256 = string.Equals(
            request.Algorithm.Algorithm,
            RsaOaep256Algorithm,
            StringComparison.Ordinal
        );
        var padding = isSha256 ? RSAEncryptionPadding.OaepSHA256 : RSAEncryptionPadding.OaepSHA1;
        var part = new KeyRingKeyPart(keyName, FullKey);

        // The plaintext goes straight into the caller's buffer, so the provider holds no copy of it to zero.
        return await gate.RunAsync<RSA, int>(
                part,
                () => Opener.OpenRsa(store, keyName),
                rsa =>
                {
                    if (!rsa.TryDecrypt(ciphertext.Span, plaintext.Span, padding, out var written))
                    {
                        throw new CryptographicException(
                            "The plaintext does not fit in the buffer."
                        );
                    }

                    return written;
                },
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentException">
    /// Thrown when the key identifier of <paramref name="request"/> is not <c>&lt;store&gt;/&lt;key&gt;</c> of a store
    /// in the options.
    /// </exception>
    /// <exception cref="CryptographicException">
    /// Thrown when the store refuses the key, the key refuses the peer public key or the shared secret does not fit in
    /// the buffer.
    /// </exception>
    public async ValueTask<int> DeriveSharedSecretAsync(
        RemoteKeyAgreementRequest request,
        Memory<byte> sharedSecret,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        ThrowIfAccess(request.Access, nameof(request));

        var (store, gate, keyName) = Resolve(request.KeyId, nameof(request));
        var part = new KeyRingKeyPart(keyName, FullKey);

        return await gate.RunAsync<ECDiffieHellman, int>(
                part,
                () => Opener.OpenEcdh(store, keyName),
                ecdh => DeriveSecret(ecdh, request, sharedSecret),
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    /// <inheritdoc />
    /// <exception cref="NotSupportedException">
    /// Always thrown: no row selects decapsulation, since a key of a key store of the operating system never
    /// decapsulates.
    /// </exception>
    // See ADR-1604 decision 6.
    public ValueTask<int> DecapsulateAsync(
        RemoteDecapsulationRequest request,
        Memory<byte> sharedSecret,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException("The key-ring provider holds no key that decapsulates.");

    /// <inheritdoc />
    /// <exception cref="InvalidOperationException">
    /// Always thrown: the provider destroys no keys, since the operator who provisioned a key removes it.
    /// </exception>
    public ValueTask DestroyKeyAsync(string keyId, CancellationToken cancellationToken) =>
        throw new InvalidOperationException(
            "The key-ring provider destroys no keys: the operator who provisioned a key removes it."
        );

    /// <inheritdoc />
    /// <exception cref="InvalidOperationException">
    /// Always thrown: the provider tags no keys.
    /// </exception>
    public ValueTask RetagKeyAsync(
        string keyId,
        string deployment,
        CancellationToken cancellationToken
    ) => throw new InvalidOperationException("The key-ring provider tags no keys.");

    /// <inheritdoc />
    public bool IsInLocation(string keyId)
    {
        ArgumentNullException.ThrowIfNull(keyId);

        // The provider lists no keys, so no key lies in a location that a sweep reaches.
        return false;
    }

    /// <inheritdoc />
    /// <exception cref="InvalidOperationException">
    /// Always thrown: the provider creates no keys to list.
    /// </exception>
    public IAsyncEnumerable<RemoteKeyListing> ListKeysAsync(
        RemoteKeyListRequest request,
        CancellationToken cancellationToken
    ) => throw new InvalidOperationException("The key-ring provider creates no keys to list.");

    /// <summary>
    /// Disposes the gate of every store, and with each the objects that its calls opened, so that no later call opens a
    /// key.
    /// </summary>
    public void Dispose()
    {
        IsDisposed = true;

        foreach (var gate in Gates.Values)
        {
            gate.Dispose();
        }

        Gates.Clear();
    }

    /// <summary>
    /// Reads a key identifier and finds the options and the gate of the store that it names.
    /// </summary>
    /// <param name="keyId">The identifier of the key, <c>&lt;store&gt;/&lt;key&gt;</c>.</param>
    /// <param name="parameterName">The name of the parameter that held the identifier, for a failure.</param>
    /// <returns>The store's options, its gate and the key's own name in the store.</returns>
    /// <exception cref="ArgumentException">
    /// Thrown when <paramref name="keyId"/> is not <c>&lt;store&gt;/&lt;key&gt;</c>, or names a store that the options
    /// don't hold.
    /// </exception>
    /// <exception cref="ObjectDisposedException">Thrown when the provider has been disposed.</exception>
    private (KeyRingStoreOptions Store, KeyRingGate Gate, string KeyName) Resolve(
        string keyId,
        string parameterName
    )
    {
        ObjectDisposedException.ThrowIf(IsDisposed, this);

        if (!KeyRingKeyId.TryParse(keyId, out var storeName, out var keyName))
        {
            throw new ArgumentException(
                "The key identifier is not a key-ring identifier, <store>/<key>.",
                parameterName
            );
        }

        if (!ProviderOptions.Value.Stores.TryGetValue(storeName, out var store))
        {
            throw new ArgumentException(
                $"The key-ring provider has no store named '{storeName}'.",
                parameterName
            );
        }

        var gate = Gates.GetOrAdd(
            storeName,
            static (_, maxConcurrency) => new KeyRingGate(maxConcurrency),
            store.MaxConcurrency
        );

        return (store, gate, keyName);
    }

    /// <summary>
    /// Exports the public half of a key after checking that its size is the one that the request's row names.
    /// </summary>
    /// <param name="key">The key whose public half to export.</param>
    /// <param name="expectedSizeBits">The size in bits that the request's row names.</param>
    /// <returns>The DER-encoded <c>SubjectPublicKeyInfo</c> of the key.</returns>
    /// <exception cref="CryptographicException">
    /// Thrown when the key is not <paramref name="expectedSizeBits"/> bits.
    /// </exception>
    private static byte[] ExportPublicKey(AsymmetricAlgorithm key, int expectedSizeBits)
    {
        if (key.KeySize != expectedSizeBits)
        {
            throw new CryptographicException(
                $"The key is {key.KeySize} bits, not the {expectedSizeBits} bits of the requested row."
            );
        }

        return key.ExportSubjectPublicKeyInfo();
    }

    /// <summary>
    /// Exports the public half of an elliptic-curve key after checking that its size and its curve are the ones that
    /// the request's row names.
    /// </summary>
    /// <param name="key">The key whose public half to export.</param>
    /// <param name="expectedSizeBits">The size in bits that the request's row names.</param>
    /// <param name="curveName">The JWK name of the row's curve, such as <c>P-256</c>.</param>
    /// <returns>The DER-encoded <c>SubjectPublicKeyInfo</c> of the key.</returns>
    /// <exception cref="CryptographicException">
    /// Thrown when the key is not <paramref name="expectedSizeBits"/> bits, or is not on the row's curve.
    /// </exception>
    private static byte[] ExportEccPublicKey(
        ECAlgorithm key,
        int expectedSizeBits,
        string? curveName
    )
    {
        // A key of another size keeps the size's message. The key's curve is compared with the row's by its OID, never
        // by its size, which another curve can share, as brainpoolP256r1 shares P-256's (ADR-1561).
        if (key.KeySize == expectedSizeBits && !IsOnRowCurve(key, curveName))
        {
            throw new CryptographicException(KeyNotOnRowCurveMessage);
        }

        return ExportPublicKey(key, expectedSizeBits);
    }

    /// <summary>
    /// Agrees the raw shared secret between a key and a peer's public key and copies it into the caller's buffer, then
    /// zeroes the array that the agreement returned.
    /// </summary>
    /// <param name="ecdh">The key that agrees.</param>
    /// <param name="request">The request, whose row names the key's curve and which holds the peer's key.</param>
    /// <param name="sharedSecret">The buffer that receives the shared secret.</param>
    /// <returns>The number of bytes written to <paramref name="sharedSecret"/>.</returns>
    /// <exception cref="CryptographicException">
    /// Thrown when the peer's key is not a key on the curve of the request's row or is refused, or the shared secret
    /// does not fit in <paramref name="sharedSecret"/>.
    /// </exception>
    private static int DeriveSecret(
        ECDiffieHellman ecdh,
        RemoteKeyAgreementRequest request,
        Memory<byte> sharedSecret
    )
    {
        using var peerKey = ECDiffieHellman.Create();
        try
        {
            peerKey.ImportSubjectPublicKeyInfo(request.PeerSubjectPublicKeyInfo.Span, out _);
        }
        catch (CryptographicException exception)
        {
            throw new CryptographicException(PeerKeyRefusedMessage, exception);
        }
        catch (PlatformNotSupportedException exception)
        {
            // Windows reports a point that is off its curve as a curve it doesn't support.
            throw new CryptographicException(PeerKeyRefusedMessage, exception);
        }

        // The peer's curve is compared with the row's by its OID, never by its size, which another curve can share, as
        // brainpoolP256r1 shares P-256's (ADR-1561).
        if (!IsOnRowCurve(peerKey, request.Algorithm.Curve))
        {
            throw new CryptographicException(PeerKeyRefusedMessage);
        }

        using var peerPublicKey = peerKey.PublicKey;

        var secret = ecdh.DeriveRawSecretAgreement(peerPublicKey);
        try
        {
            if (secret.Length > sharedSecret.Length)
            {
                throw new CryptographicException("The shared secret does not fit in the buffer.");
            }

            secret.AsSpan().CopyTo(sharedSecret.Span);
            return secret.Length;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    /// <summary>
    /// Determines whether a key is on the curve that a row names, comparing the curves by their OIDs.
    /// </summary>
    /// <param name="key">The key whose curve to compare.</param>
    /// <param name="curveName">The JWK name of the row's curve, such as <c>P-256</c>.</param>
    /// <returns>
    /// <see langword="true"/> if the key is on the row's curve; otherwise, <see langword="false"/>, also when the row
    /// names no curve of the provider's rows.
    /// </returns>
    private static bool IsOnRowCurve(ECAlgorithm key, string? curveName)
    {
        var curve = key.ExportParameters(includePrivateParameters: false).Curve;
        foreach (var rowCurve in RowCurves)
        {
            if (string.Equals(rowCurve.CurveName, curveName, StringComparison.Ordinal))
            {
                return EccCurveSpecification.IsSameNamedCurve(curve, rowCurve.Curve);
            }
        }

        return false;
    }
}
