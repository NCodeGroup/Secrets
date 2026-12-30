// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Decrypts, agrees keys and decapsulates through the contracts of a
/// <see cref="RemoteKeyBinding"/>'s services.
/// </summary>
// See ADR-1575 and ADR-1604.
internal static class RemoteKeyDecryption
{
    /// <summary>
    /// The size in bytes of the shared secret that every ML-KEM parameter set makes (FIPS 203).
    /// </summary>
    private const int SharedSecretSizeBytes = 32;

    /// <summary>
    /// Decrypts the ciphertext with the bound remote key and writes the plaintext to <paramref name="plaintext"/>.
    /// </summary>
    /// <param name="binding">The remote key, its provider and the row of the mapping vocabulary that it was created
    /// for.</param>
    /// <param name="ciphertext">The data to decrypt.</param>
    /// <param name="plaintext">Receives the plaintext.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The number of bytes written to <paramref name="plaintext"/>.</returns>
    /// <exception cref="CryptographicException">
    /// The provider refuses the ciphertext or reports a length that does not fit <paramref name="plaintext"/>.
    /// </exception>
    /// <exception cref="InvalidOperationException">The binding's row is not a decryption row.</exception>
    public static async ValueTask<int> DecryptAsync(
        RemoteKeyBinding binding,
        ReadOnlyMemory<byte> ciphertext,
        Memory<byte> plaintext,
        CancellationToken cancellationToken
    )
    {
        if (binding.Algorithm is not RemoteDecryptionAlgorithm algorithm)
            throw new InvalidOperationException(
                $"The remote key is bound to the '{binding.Algorithm.Algorithm}' row, which does not decrypt."
            );

        var request = new RemoteDecryptionRequest
        {
            KeyId = binding.Reference.KeyId,
            Algorithm = algorithm,
            Ciphertext = ciphertext,
            Access = binding.Access,
        };

        // Each call to the service is traced and measured (ADR-1599).
        return await RemoteKeyOperation
            .RunAsync(
                RemoteKeyTelemetry.DecryptOperation,
                binding,
                async token =>
                {
                    if (!binding.Services.TryGet<IRemoteKeyDecryptor>(out var decryptor))
                    {
                        throw new NotSupportedException(
                            $"The remote key service '{binding.Services.Name}' has no decryption operation."
                        );
                    }
                    var written = await decryptor
                        .DecryptAsync(request, plaintext, token)
                        .ConfigureAwait(false);
                    return RemoteKeyResultLength.Check(written, plaintext.Span, "plaintext");
                },
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    /// <summary>
    /// Agrees a shared secret between the bound remote key and the peer's public key and writes it to
    /// <paramref name="sharedSecret"/>.
    /// </summary>
    /// <param name="binding">The remote key, its provider and the row of the mapping vocabulary that it was created
    /// for.</param>
    /// <param name="peerSubjectPublicKeyInfo">The DER-encoded <c>SubjectPublicKeyInfo</c> of the peer's public
    /// key.</param>
    /// <param name="sharedSecret">Receives the shared secret.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The number of bytes written to <paramref name="sharedSecret"/>.</returns>
    /// <exception cref="CryptographicException">
    /// The provider refuses the peer key or reports a length that does not fit <paramref name="sharedSecret"/>.
    /// </exception>
    /// <exception cref="InvalidOperationException">The binding's row is not a key agreement row.</exception>
    public static async ValueTask<int> DeriveSharedSecretAsync(
        RemoteKeyBinding binding,
        ReadOnlyMemory<byte> peerSubjectPublicKeyInfo,
        Memory<byte> sharedSecret,
        CancellationToken cancellationToken
    )
    {
        if (binding.Algorithm is not RemoteKeyAgreementAlgorithm algorithm)
            throw new InvalidOperationException(
                $"The remote key is bound to the '{binding.Algorithm.Algorithm}' row, which does not agree keys."
            );

        var request = new RemoteKeyAgreementRequest
        {
            KeyId = binding.Reference.KeyId,
            Algorithm = algorithm,
            PeerSubjectPublicKeyInfo = peerSubjectPublicKeyInfo,
            Access = binding.Access,
        };

        // Each call to the service is traced and measured (ADR-1599).
        return await RemoteKeyOperation
            .RunAsync(
                RemoteKeyTelemetry.DeriveSharedSecretOperation,
                binding,
                async token =>
                {
                    if (!binding.Services.TryGet<IRemoteKeyAgreement>(out var keyAgreement))
                    {
                        throw new NotSupportedException(
                            $"The remote key service '{binding.Services.Name}' has no key agreement operation."
                        );
                    }
                    var written = await keyAgreement
                        .DeriveSharedSecretAsync(request, sharedSecret, token)
                        .ConfigureAwait(false);
                    return RemoteKeyResultLength.Check(written, sharedSecret.Span, "shared secret");
                },
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    /// <summary>
    /// Decapsulates the ciphertext with the bound remote key and writes the shared secret to
    /// <paramref name="sharedSecret"/>.
    /// </summary>
    /// <param name="binding">The remote key, its provider and the row of the mapping vocabulary that it was created
    /// for.</param>
    /// <param name="ciphertext">The sender's ciphertext, which encapsulates the shared secret.</param>
    /// <param name="sharedSecret">Receives the shared secret.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The number of bytes written to <paramref name="sharedSecret"/>.</returns>
    /// <exception cref="CryptographicException">
    /// The provider refuses the ciphertext or reports a length that does not fit <paramref name="sharedSecret"/>.
    /// </exception>
    /// <exception cref="IOException">The provider reports a shared secret that is not 32 bytes.</exception>
    /// <exception cref="InvalidOperationException">The binding's row is not a key encapsulation row.</exception>
    // See ADR-1604 decision 6.
    public static async ValueTask<int> DecapsulateAsync(
        RemoteKeyBinding binding,
        ReadOnlyMemory<byte> ciphertext,
        Memory<byte> sharedSecret,
        CancellationToken cancellationToken
    )
    {
        if (binding.Algorithm is not RemoteKeyEncapsulationAlgorithm algorithm)
            throw new InvalidOperationException(
                $"The remote key is bound to the '{binding.Algorithm.Algorithm}' row, which does not decapsulate."
            );

        var request = new RemoteDecapsulationRequest
        {
            KeyId = binding.Reference.KeyId,
            Algorithm = algorithm,
            Ciphertext = ciphertext,
            Access = binding.Access,
        };

        // Each call to the service is traced and measured (ADR-1599).
        return await RemoteKeyOperation
            .RunAsync(
                RemoteKeyTelemetry.DecapsulateOperation,
                binding,
                async token =>
                {
                    if (!binding.Services.TryGet<IRemoteKeyDecapsulator>(out var decapsulator))
                    {
                        throw new NotSupportedException(
                            $"The remote key service '{binding.Services.Name}' has no decapsulation operation."
                        );
                    }
                    var written = await decapsulator
                        .DecapsulateAsync(request, sharedSecret, token)
                        .ConfigureAwait(false);
                    written = RemoteKeyResultLength.Check(
                        written,
                        sharedSecret.Span,
                        "shared secret"
                    );
                    if (written == SharedSecretSizeBytes)
                        return written;

                    CryptographicOperations.ZeroMemory(sharedSecret.Span);
                    throw new IOException(
                        $"The provider reported a shared secret of {written} bytes, and a decapsulation makes {SharedSecretSizeBytes}."
                    );
                },
                cancellationToken
            )
            .ConfigureAwait(false);
    }
}
