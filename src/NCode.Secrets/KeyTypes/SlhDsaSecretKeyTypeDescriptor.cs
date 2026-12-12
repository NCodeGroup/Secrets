// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using NCode.Buffers;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.KeyTypes;

// .NET 10's SlhDsa and SlhDsaAlgorithm types are [Experimental] (SYSLIB5006) as a whole, but FIPS 205 fixes the
// algorithm and RFC 9909 its PKCS#8 and SubjectPublicKeyInfo encodings (ADR-1597). The type names them throughout, so
// the suppression spans the type and ends after it; remove it once .NET drops the attribute.
#pragma warning disable SYSLIB5006

/// <summary>
/// The built-in <see cref="ISecretKeyTypeDescriptor"/> for post-quantum <c>SLH-DSA</c> (FIPS 205) stateless hash-based
/// signature keys. Generates key pairs, imports public <c>PEM</c> material, and deserializes stored <c>PKCS#8</c> /
/// <c>SPKI</c> DER into <see cref="SlhDsaSecretKey"/> instances, which hold the private key protected in memory.
/// Creates the key whose private half a key management service holds through
/// <see cref="ISecretKeyFactory.CreateSlhDsaRemote"/>.
/// </summary>
/// <param name="secretKeyMaterialProtector">Protects the private key each key holds in memory.</param>
/// <param name="secretKeyFactory">Creates the key that a key management service holds.</param>
// See ADR-1597 and ADR-1604.
internal class SlhDsaSecretKeyTypeDescriptor(
    ISecretKeyMaterialProtector secretKeyMaterialProtector,
    ISecretKeyFactory secretKeyFactory
) : ISecretKeyTypeDescriptor, IRemoteSecretKeyTypeDescriptor
{
    /// <summary>
    /// Gets the protector that wraps the private key each key holds in memory.
    /// </summary>
    private ISecretKeyMaterialProtector Protector { get; } = secretKeyMaterialProtector;

    /// <summary>
    /// Gets the factory that creates the key that a key management service holds.
    /// </summary>
    private ISecretKeyFactory SecretKeyFactory { get; } = secretKeyFactory;

    /// <inheritdoc />
    public string KeyType => SlhDsaSecretKey.TypeName;

    /// <inheritdoc />
    public Type KeyClrType => typeof(SlhDsaSecretKey);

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

        using var key = SlhDsa.GenerateKey(algorithm);
        ExportPkcs8PrivateKey(key, ref keyMaterial);
        return new GeneratedSecretKeyMaterial
        {
            KeySizeBits = algorithm.PublicKeySizeInBytes * 8,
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
    private static void ExportPkcs8PrivateKey<TWriter>(SlhDsa key, ref TWriter destination)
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
    private static string ExportBase64UrlSubjectPublicKeyInfo(SlhDsa key)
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
        var subjectPublicKeyInfo = parameters.Format switch
        {
            SecretKeyImportFormats.Pem => ParsePemPublicKey(parameters.KeyMaterial),
            _ => throw new ArgumentException(
                $"The import format '{parameters.Format}' is not supported for SLH-DSA keys.",
                nameof(parameters)
            ),
        };

        using var key = SlhDsa.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);
        var span = keyMaterial.GetSpan(subjectPublicKeyInfo.Length);
        subjectPublicKeyInfo.CopyTo(span);
        keyMaterial.Advance(subjectPublicKeyInfo.Length);
        return new ImportedSecretKeyMaterial
        {
            KeySizeBits = key.Algorithm.PublicKeySizeInBytes * 8,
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
                using var key = SlhDsa.ImportPkcs8PrivateKey(keyMaterial);
                var publicKey = key.ExportSlhDsaPublicKey();
                var protectedKeyMaterial = Protector.Protect(keyMaterial);
                return new DefaultSlhDsaSecretKey(
                    Protector,
                    metadata,
                    key.Algorithm,
                    protectedKeyMaterial,
                    publicKey,
                    certificateRawData: null
                );
            }

            case SecretEncodings.Spki:
            {
                using var key = SlhDsa.ImportSubjectPublicKeyInfo(keyMaterial);
                var publicKey = key.ExportSlhDsaPublicKey();
                return new PublicSlhDsaSecretKey(
                    metadata,
                    key.Algorithm,
                    publicKey,
                    certificateRawData: null
                );
            }

            default:
                throw new InvalidOperationException(
                    $"The '{secretEncoding}' encoding is not supported for an SLH-DSA secret."
                );
        }
    }

    /// <inheritdoc />
    public ExportedPublicKey? ExportPublicKey(SecretKey secretKey)
    {
        if (secretKey is not SlhDsaSecretKey slhDsa)
        {
            return null;
        }

        var subjectPublicKeyInfo = BufferFactory.CreateArrayBufferWriter();
        slhDsa.ExportSubjectPublicKeyInfo(ref subjectPublicKeyInfo);
        return new ExportedPublicKey
        {
            SubjectPublicKeyInfo = subjectPublicKeyInfo.WrittenMemory,
            Pem = slhDsa.ExportSubjectPublicKeyInfoPem(),
        };
    }

    /// <inheritdoc />
    public SecretKey CreateRemoteKey(
        KeyMetadata metadata,
        ReadOnlySpan<byte> subjectPublicKeyInfo,
        RemoteKeyBinding binding
    ) => SecretKeyFactory.CreateSlhDsaRemote(metadata, subjectPublicKeyInfo, binding);

    /// <summary>
    /// Resolves the SLH-DSA parameter set that a generation request names, or says why it cannot.
    /// </summary>
    /// <param name="parameters">The generation request, which names the parameter set.</param>
    /// <param name="algorithm">The resolved parameter set when the method returns <see langword="true"/>.</param>
    /// <param name="error">The reason the request is refused when the method returns <see langword="false"/>.</param>
    /// <returns><see langword="true"/> when the request names a supported parameter set; otherwise,
    /// <see langword="false"/>.</returns>
    private static bool TryResolveAlgorithm(
        SecretKeyGenerationParameters parameters,
        [NotNullWhen(true)] out SlhDsaAlgorithm? algorithm,
        out string? error
    )
    {
        // The SLH-DSA parameter set is selected by its name alone (carried in the 'Curve' slot), since four parameter
        // sets share each key size. A parameter set fixes the size of its keys, so a named parameter set is refused for
        // any other requested size.
        if (parameters.Curve is { } name)
        {
            if (!SlhDsaParameterSets.TryGetByName(name, out algorithm))
            {
                error =
                    $"The SLH-DSA parameter set '{name}' is not supported; expected a SHA2 or SHAKE parameter set, such as 'SLH-DSA-SHA2-128s'.";
                return false;
            }

            var keySizeBits = algorithm.PublicKeySizeInBytes * 8;
            if (keySizeBits != parameters.KeySizeBits)
            {
                error =
                    $"The SLH-DSA key size '{parameters.KeySizeBits}' bits is invalid for the parameter set '{name}', "
                    + $"whose keys are {keySizeBits} bits.";
                algorithm = null;
                return false;
            }

            error = null;
            return true;
        }

        error =
            $"The SLH-DSA key size '{parameters.KeySizeBits}' bits does not select a parameter set; name the parameter "
            + "set, such as 'SLH-DSA-SHA2-128s'.";
        algorithm = null;
        return false;
    }

    /// <summary>
    /// Reads the <c>SubjectPublicKeyInfo</c> of a <c>PUBLIC KEY</c> PEM and refuses any other label.
    /// </summary>
    /// <param name="keyMaterial">The PEM text to read.</param>
    /// <returns>The DER-encoded <c>SubjectPublicKeyInfo</c> of the public key.</returns>
    /// <exception cref="ArgumentException">
    /// The PEM is malformed, its label is not <c>PUBLIC KEY</c>, or it is not an SLH-DSA public key.
    /// </exception>
    private static byte[] ParsePemPublicKey(string keyMaterial)
    {
        if (!PemEncoding.TryFind(keyMaterial, out var fields))
        {
            throw new ArgumentException("The supplied PEM material is malformed.");
        }

        var label = keyMaterial.AsSpan()[fields.Label];
        if (!label.SequenceEqual("PUBLIC KEY"))
        {
            throw new ArgumentException(
                $"Only 'PUBLIC KEY' PEM material may be imported for SLH-DSA keys; got '{label}'."
            );
        }

        try
        {
            using var key = SlhDsa.ImportFromPem(keyMaterial);
            return key.ExportSubjectPublicKeyInfo();
        }
        catch (CryptographicException exception)
        {
            throw new ArgumentException(
                "The supplied PEM is not a supported SLH-DSA public key.",
                exception
            );
        }
    }
}
#pragma warning restore SYSLIB5006
