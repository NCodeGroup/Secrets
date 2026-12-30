// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using NCode.Buffers;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Signs through the <see cref="IRemoteKeySigner"/> of a <see cref="RemoteKeyBinding"/>'s services and returns the
/// signature in the form that JOSE and COSE carry.
/// </summary>
// See ADR-1575.
internal static class RemoteKeySigning
{
    /// <summary>
    /// The size in bytes of the buffer that holds the digest of the signing input.
    /// </summary>
    private const int HashMaxSizeBytes = 64;

    /// <summary>
    /// The name of the result that a signing call writes, which the message of a length that doesn't fit names.
    /// </summary>
    private const string SignatureName = "signature";

    /// <summary>
    /// Signs the input with the bound remote key and writes the signature to <paramref name="signature"/>.
    /// </summary>
    /// <param name="binding">The remote key, its provider and the row of the mapping vocabulary that it was created
    /// for.</param>
    /// <param name="signingInput">The data to sign.</param>
    /// <param name="signature">Receives the signature.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The number of bytes written to <paramref name="signature"/>.</returns>
    /// <exception cref="CryptographicException">
    /// The signature that the provider returns does not fit <paramref name="signature"/>, or is not a valid DER encoded
    /// ECDSA signature when the row says that it is.
    /// </exception>
    /// <exception cref="InvalidOperationException">The binding's row is not a signing row.</exception>
    public static async ValueTask<int> SignAsync(
        RemoteKeyBinding binding,
        ReadOnlyMemory<byte> signingInput,
        Memory<byte> signature,
        CancellationToken cancellationToken
    )
    {
        if (binding.Algorithm is not RemoteSigningAlgorithm algorithm)
            throw new InvalidOperationException(
                $"The remote key is bound to the '{binding.Algorithm.Algorithm}' row, which does not sign."
            );

        // Each call to the service is traced and measured (ADR-1599).
        return await RemoteKeyOperation
            .RunAsync(
                RemoteKeyTelemetry.SignOperation,
                binding,
                token => SignInputAsync(binding, algorithm, signingInput, signature, token),
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    /// <summary>
    /// Signs the digest of the input when the row has a digest algorithm, and the input itself otherwise.
    /// </summary>
    /// <param name="binding">The remote key and its provider.</param>
    /// <param name="algorithm">The binding's signing row.</param>
    /// <param name="signingInput">The data to sign.</param>
    /// <param name="signature">Receives the signature.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The number of bytes written to <paramref name="signature"/>.</returns>
    private static async ValueTask<int> SignInputAsync(
        RemoteKeyBinding binding,
        RemoteSigningAlgorithm algorithm,
        ReadOnlyMemory<byte> signingInput,
        Memory<byte> signature,
        CancellationToken cancellationToken
    )
    {
        if (algorithm.DigestAlgorithm is not { } digestAlgorithm)
            return await SignDataAsync(
                    binding,
                    algorithm,
                    signingInput,
                    signature,
                    cancellationToken
                )
                .ConfigureAwait(false);

        using var hashLease = BufferFactory.Rent(
            HashMaxSizeBytes,
            isSensitive: false,
            out Memory<byte> hash
        );
        var hashLength = CryptographicOperations.HashData(
            digestAlgorithm,
            signingInput.Span,
            hash.Span
        );

        return await SignDataAsync(
                binding,
                algorithm,
                hash[..hashLength],
                signature,
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    /// <summary>
    /// Asks the provider to sign the data and writes the signature in the form that JOSE and COSE carry. When the
    /// row's signature is DER encoded, it converts the provider's result to the IEEE P1363 form.
    /// </summary>
    /// <param name="binding">The remote key and its provider.</param>
    /// <param name="algorithm">The binding's signing row.</param>
    /// <param name="data">The data that the provider signs.</param>
    /// <param name="signature">Receives the signature.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The number of bytes written to <paramref name="signature"/>.</returns>
    private static async ValueTask<int> SignDataAsync(
        RemoteKeyBinding binding,
        RemoteSigningAlgorithm algorithm,
        ReadOnlyMemory<byte> data,
        Memory<byte> signature,
        CancellationToken cancellationToken
    )
    {
        var request = new RemoteSignatureRequest
        {
            KeyId = binding.Reference.KeyId,
            Algorithm = algorithm,
            Data = data,
            Access = binding.Access,
        };
        if (!binding.Services.TryGet<IRemoteKeySigner>(out var signer))
        {
            throw new NotSupportedException(
                $"The remote key service '{binding.Services.Name}' has no signing operation."
            );
        }

        if (!algorithm.IsDerEncodedSignature)
        {
            var written = await signer
                .SignAsync(request, signature, cancellationToken)
                .ConfigureAwait(false);
            return RemoteKeyResultLength.Check(written, signature.Span, SignatureName);
        }

        var fieldSizeBytes = (algorithm.KeySizeBits + 7) / 8;

        // Each INTEGER adds a sign byte, a tag and a length; the SEQUENCE adds a tag and a length.
        using var derLease = BufferFactory.Rent(
            checked(2 * fieldSizeBytes + 12),
            isSensitive: false,
            out Memory<byte> der
        );
        var derWritten = await signer
            .SignAsync(request, der, cancellationToken)
            .ConfigureAwait(false);
        derWritten = RemoteKeyResultLength.Check(derWritten, der.Span, SignatureName);

        return EcdsaSignatureConverter.ConvertDerToIeeeP1363(
            der.Span[..derWritten],
            fieldSizeBytes,
            signature.Span
        );
    }
}
