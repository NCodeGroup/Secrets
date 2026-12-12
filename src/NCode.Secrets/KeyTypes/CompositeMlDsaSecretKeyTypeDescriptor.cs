// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using NCode.Buffers;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Secrets.KeyTypes;

// .NET 10's CompositeMLDsa and CompositeMLDsaAlgorithm types are [Experimental] (SYSLIB5006) as a whole, but RFC 10073
// fixes the algorithm and its PKCS#8 and SubjectPublicKeyInfo encodings (ADR-1605 decision 8). The type names them
// throughout, so the suppression spans the type and ends after it; remove it once .NET drops the attribute.
#pragma warning disable SYSLIB5006

/// <summary>
/// The built-in <see cref="ISecretKeyTypeDescriptor"/> for post-quantum composite <c>ML-DSA</c> (RFC 10073) signature
/// keys. Generates key pairs, imports public <c>PEM</c> material, and deserializes stored <c>PKCS#8</c> /
/// <c>SPKI</c> DER into <see cref="CompositeMlDsaSecretKey"/> instances, which hold the private key protected in
/// memory.
/// </summary>
/// <param name="secretKeyMaterialProtector">Protects the private key each key holds in memory.</param>
// See ADR-1605.
internal class CompositeMlDsaSecretKeyTypeDescriptor(
    ISecretKeyMaterialProtector secretKeyMaterialProtector
) : ISecretKeyTypeDescriptor
{
    /// <summary>
    /// Gets the protector that wraps the private key each key holds in memory.
    /// </summary>
    private ISecretKeyMaterialProtector Protector { get; } = secretKeyMaterialProtector;

    /// <inheritdoc />
    public string KeyType => CompositeMlDsaSecretKey.TypeName;

    /// <inheritdoc />
    public Type KeyClrType => typeof(CompositeMlDsaSecretKey);

    /// <inheritdoc />
    public bool IsAsymmetric => true;

    /// <inheritdoc />
    public bool SupportsPublicKeyExport => true;

    /// <inheritdoc />
    public IReadOnlyCollection<string> PublicKeyImportFormats { get; } =
    [SecretKeyImportFormats.Pem];

    /// <inheritdoc />
    public string? ValidateGeneration(SecretKeyGenerationParameters parameters) =>
        TryResolveAlgorithm(parameters, out _, out var error) ? null : error;

    /// <inheritdoc />
    public GeneratedSecretKeyMaterial GenerateKeyMaterial<TWriter>(
        SecretKeyGenerationParameters parameters,
        ref TWriter keyMaterial
    )
        where TWriter : IBufferWriter<byte>, allows ref struct
    {
        if (!TryResolveAlgorithm(parameters, out var algorithm, out var error))
        {
            throw new ArgumentException(error, nameof(parameters));
        }

        CompositeMlDsaAlgorithms.ThrowIfNotSupported(algorithm);

        using var key = CompositeMLDsa.GenerateKey(algorithm);
        ExportPkcs8PrivateKey(key, ref keyMaterial);
        return new GeneratedSecretKeyMaterial
        {
            KeySizeBits = parameters.KeySizeBits,
            SecretEncoding = SecretEncodings.Pkcs8,
            SecretMaterial = null,
            PublicKey = ExportBase64UrlSubjectPublicKeyInfo(key),
        };
    }

    /// <summary>
    /// Exports the <c>PKCS#8</c> private key of the specified key to the destination, asking the writer for a larger
    /// span until the export succeeds.
    /// </summary>
    /// <typeparam name="TWriter">The type of the buffer writer that receives the private key.</typeparam>
    /// <param name="key">The key whose private key is exported.</param>
    /// <param name="destination">The writer that receives the <c>PKCS#8</c> private key.</param>
    private static void ExportPkcs8PrivateKey<TWriter>(CompositeMLDsa key, ref TWriter destination)
        where TWriter : IBufferWriter<byte>, allows ref struct
    {
        var byteCount = Pkcs8ExportBuffer.InitialSize;
        while (true)
        {
            var span = destination.GetSpan(byteCount);
            if (key.TryExportPkcs8PrivateKey(span, out var bytesWritten))
            {
                destination.Advance(bytesWritten);
                return;
            }

            byteCount = checked(byteCount * 2);
        }
    }

    /// <summary>
    /// Exports the <c>SubjectPublicKeyInfo</c> of the specified key into a rented buffer, growing the buffer until the
    /// export succeeds, and returns it base64url-encoded.
    /// </summary>
    /// <param name="key">The key whose <c>SubjectPublicKeyInfo</c> is exported.</param>
    /// <returns>The base64url-encoded <c>SubjectPublicKeyInfo</c> of the key.</returns>
    private static string ExportBase64UrlSubjectPublicKeyInfo(CompositeMLDsa key)
    {
        var byteCount = SubjectPublicKeyInfoExportBuffer.InitialSize;
        while (true)
        {
            using var _ = BufferFactory.Rent(byteCount, isSensitive: false, out Span<byte> span);
            if (key.TryExportSubjectPublicKeyInfo(span, out var bytesWritten))
            {
                return BinaryTextEncoding.EncodeToString(
                    span[..bytesWritten],
                    BinaryTextFormat.Base64UrlStrict
                );
            }

            byteCount = checked(byteCount * 2);
        }
    }

    /// <inheritdoc />
    public ImportedSecretKeyMaterial ImportPublicKeyMaterial<TWriter>(
        SecretKeyImportParameters parameters,
        ref TWriter keyMaterial
    )
        where TWriter : IBufferWriter<byte>, allows ref struct
    {
        var (subjectPublicKeyInfo, algorithm) = parameters.Format switch
        {
            SecretKeyImportFormats.Pem => ParsePemPublicKey(parameters.KeyMaterial),
            _ => throw new ArgumentException(
                $"The import format '{parameters.Format}' is not supported for composite ML-DSA keys.",
                nameof(parameters)
            ),
        };

        var span = keyMaterial.GetSpan(subjectPublicKeyInfo.Length);
        subjectPublicKeyInfo.CopyTo(span);
        keyMaterial.Advance(subjectPublicKeyInfo.Length);
        return new ImportedSecretKeyMaterial
        {
            KeySizeBits = CompositeMlDsaAlgorithms.GetKeySizeBits(algorithm),
            SecretEncoding = SecretEncodings.Spki,
        };
    }

    /// <inheritdoc />
    public SecretKey DeserializeKeyMaterial(
        KeyMetadata metadata,
        string secretEncoding,
        ReadOnlySpan<byte> keyMaterial
    )
    {
        switch (secretEncoding)
        {
            case SecretEncodings.Pkcs8:
            {
                var algorithm = CompositeMlDsaAlgorithms.ReadPkcs8(keyMaterial);
                var keySizeBits = CompositeMlDsaAlgorithms.GetKeySizeBits(algorithm);
                using var key = CompositeMLDsa.ImportPkcs8PrivateKey(keyMaterial);
                var publicKey = key.ExportCompositeMLDsaPublicKey();
                var protectedKeyMaterial = Protector.Protect(keyMaterial);
                return new DefaultCompositeMlDsaSecretKey(
                    Protector,
                    metadata,
                    algorithm,
                    keySizeBits,
                    protectedKeyMaterial,
                    publicKey,
                    certificateRawData: null
                );
            }

            case SecretEncodings.Spki:
            {
                var algorithm = CompositeMlDsaAlgorithms.ReadSubjectPublicKeyInfo(keyMaterial);
                var keySizeBits = CompositeMlDsaAlgorithms.GetKeySizeBits(algorithm);
                using var key = CompositeMLDsa.ImportSubjectPublicKeyInfo(keyMaterial);
                var publicKey = key.ExportCompositeMLDsaPublicKey();
                return new PublicCompositeMlDsaSecretKey(
                    metadata,
                    algorithm,
                    keySizeBits,
                    publicKey,
                    certificateRawData: null
                );
            }

            default:
                throw new InvalidOperationException(
                    $"The '{secretEncoding}' encoding is not supported for a composite ML-DSA secret."
                );
        }
    }

    /// <inheritdoc />
    public ExportedPublicKey? ExportPublicKey(SecretKey secretKey)
    {
        if (secretKey is not CompositeMlDsaSecretKey compositeMlDsa)
        {
            return null;
        }

        var subjectPublicKeyInfo = BufferFactory.CreateArrayBufferWriter();
        compositeMlDsa.ExportSubjectPublicKeyInfo(ref subjectPublicKeyInfo);
        return new ExportedPublicKey
        {
            SubjectPublicKeyInfo = subjectPublicKeyInfo.WrittenMemory,
            Pem = compositeMlDsa.ExportSubjectPublicKeyInfoPem(),
        };
    }

    /// <summary>
    /// Resolves the composite ML-DSA combination that a generation request names, or says why it cannot.
    /// </summary>
    /// <param name="parameters">The generation request, which names the combination.</param>
    /// <param name="algorithm">The resolved combination when the method returns <see langword="true"/>.</param>
    /// <param name="error">The reason the request is refused when the method returns <see langword="false"/>.</param>
    /// <returns><see langword="true"/> when the request names a supported combination; otherwise,
    /// <see langword="false"/>.</returns>
    private static bool TryResolveAlgorithm(
        SecretKeyGenerationParameters parameters,
        [NotNullWhen(true)] out CompositeMLDsaAlgorithm? algorithm,
        out string? error
    )
    {
        // The composite ML-DSA combination is selected by its name alone (carried in the 'Curve' slot), since four to
        // eight combinations share each key size (ADR-1605 decision 4). A combination fixes the size of its keys, so a
        // named combination is refused for any other requested size.
        if (parameters.Curve is { } name)
        {
            if (!CompositeMlDsaAlgorithms.TryGetByName(name, out algorithm))
            {
                error =
                    $"The composite ML-DSA combination '{name}' is not supported; expected a combination of RFC 10073, such as 'MLDSA65-ECDSA-P256-SHA512'.";
                return false;
            }

            var keySizeBits = CompositeMlDsaAlgorithms.GetKeySizeBits(algorithm);
            if (keySizeBits != parameters.KeySizeBits)
            {
                error =
                    $"The composite ML-DSA key size '{parameters.KeySizeBits}' bits is invalid for the combination '{name}', "
                    + $"whose keys are {keySizeBits} bits.";
                algorithm = null;
                return false;
            }

            error = null;
            return true;
        }

        error =
            $"The composite ML-DSA key size '{parameters.KeySizeBits}' bits does not select a combination; name the "
            + "combination, such as 'MLDSA65-ECDSA-P256-SHA512'.";
        algorithm = null;
        return false;
    }

    /// <summary>
    /// Reads the <c>SubjectPublicKeyInfo</c> of a <c>PUBLIC KEY</c> PEM and refuses any other label.
    /// </summary>
    /// <param name="keyMaterial">The PEM text to read.</param>
    /// <returns>The DER-encoded <c>SubjectPublicKeyInfo</c> of the public key, and its combination.</returns>
    /// <exception cref="ArgumentException">
    /// The PEM is malformed, its label is not <c>PUBLIC KEY</c>, or it is not a composite ML-DSA public key.
    /// </exception>
    /// <exception cref="PlatformNotSupportedException">The platform does not support the key's combination.</exception>
    private static (
        byte[] SubjectPublicKeyInfo,
        CompositeMLDsaAlgorithm Algorithm
    ) ParsePemPublicKey(string keyMaterial)
    {
        if (!PemEncoding.TryFind(keyMaterial, out var fields))
        {
            throw new ArgumentException("The supplied PEM material is malformed.");
        }

        var label = keyMaterial.AsSpan()[fields.Label];
        if (!label.SequenceEqual("PUBLIC KEY"))
        {
            throw new ArgumentException(
                $"Only 'PUBLIC KEY' PEM material may be imported for composite ML-DSA keys; got '{label}'."
            );
        }

        var base64 = keyMaterial.AsSpan()[fields.Base64Data];
        var subjectPublicKeyInfo = BinaryTextEncoding.DecodeToArray(
            base64,
            BinaryTextFormat.Base64
        );
        try
        {
            var algorithm = CompositeMlDsaAlgorithms.ReadSubjectPublicKeyInfo(subjectPublicKeyInfo);
            using var key = CompositeMLDsa.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);
            var exported = key.ExportSubjectPublicKeyInfo();
            return (exported, algorithm);
        }
        catch (CryptographicException exception)
        {
            throw new ArgumentException(
                "The supplied PEM is not a supported composite ML-DSA public key.",
                exception
            );
        }
    }
}
#pragma warning restore SYSLIB5006
