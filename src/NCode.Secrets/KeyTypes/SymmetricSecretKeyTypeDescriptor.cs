// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Buffers;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Secrets.KeyTypes;

/// <summary>
/// The built-in <see cref="ISecretKeyTypeDescriptor"/> for <see cref="SecretKeyTypes.Symmetric"/> keys. Symmetric keys
/// have no public key, so <see cref="ISecretKeyTypeDescriptor.SupportsPublicKeyExport"/> is <c>false</c>; their
/// generated material is the one-time reveal value.
/// </summary>
// See ADR-1572 decision 1.
internal sealed class SymmetricSecretKeyTypeDescriptor(
    ISecretKeyFactory secretKeyFactory,
    IRandomNumberGenerator randomNumberGenerator
) : SecretKeyTypeDescriptor
{
    /// <summary>
    /// Gets the factory that <see cref="DeserializeKeyMaterial"/> uses to create the <see cref="SymmetricSecretKey"/>.
    /// </summary>
    private ISecretKeyFactory SecretKeyFactory { get; } = secretKeyFactory;

    /// <summary>
    /// Gets the random number generator that <see cref="GenerateKeyMaterial{TWriter}"/> fills the key material from.
    /// </summary>
    private IRandomNumberGenerator Generator { get; } = randomNumberGenerator;

    /// <inheritdoc />
    public override string KeyType => SecretKeyTypes.Symmetric;

    /// <inheritdoc />
    public override Type KeyClrType => typeof(SymmetricSecretKey);

    /// <inheritdoc />
    public override string? ValidateGeneration(SecretKeyGenerationParameters parameters) =>
        RejectCurveIfPresent(parameters) ?? ValidateKeySizeBits(parameters.KeySizeBits);

    /// <summary>
    /// Validates that a symmetric key size is a multiple of 8 that is at least 128 bits.
    /// </summary>
    /// <param name="keySizeBits">The requested key size, in bits.</param>
    /// <returns>A rejection reason when the key size is invalid; otherwise <c>null</c>.</returns>
    private static string? ValidateKeySizeBits(int keySizeBits) =>
        keySizeBits < 128 || keySizeBits % 8 != 0
            ? $"The symmetric key size '{keySizeBits}' bits is invalid; expected a multiple of 8 "
                + "that is at least 128 bits."
            : null;

    /// <inheritdoc />
    public override GeneratedSecretKeyMaterial GenerateKeyMaterial<TWriter>(
        SecretKeyGenerationParameters parameters,
        ref TWriter keyMaterial
    )
    {
        var keySizeBits = parameters.KeySizeBits;
        if (ValidateKeySizeBits(keySizeBits) is { } error)
        {
            throw new ArgumentException(error, nameof(parameters));
        }

        var keySizeBytes = keySizeBits >> 3;
        var span = keyMaterial.GetSpan(keySizeBytes);
        var key = span[..keySizeBytes];
        Generator.Fill(key);

        // Reveal-once plaintext for symmetric shared secrets; asymmetric private keys stay null.
        // See ADR-1572 decision 1.
        using var lease = BinaryTextEncoding.RentEncoded(
            key,
            BinaryTextFormat.Base64UrlStrict,
            isSensitive: true,
            out Span<char> text
        );
        var secretMaterial = Secret.Create<char>(text);
        keyMaterial.Advance(keySizeBytes);

        return new GeneratedSecretKeyMaterial
        {
            KeySizeBits = keySizeBits,
            SecretEncoding = SecretEncodings.SymmetricRaw,
            SecretMaterial = secretMaterial,
            PublicKey = null,
        };
    }

    /// <inheritdoc />
    public override SecretKey DeserializeKeyMaterial(
        KeyMetadata metadata,
        string secretEncoding,
        ReadOnlySpan<byte> keyMaterial
    )
    {
        if (secretEncoding != SecretEncodings.SymmetricRaw)
        {
            throw new InvalidOperationException(
                $"The '{secretEncoding}' encoding is not supported for a '{KeyType}' secret."
            );
        }

        return SecretKeyFactory.CreateSymmetric(metadata, keyMaterial);
    }
}
