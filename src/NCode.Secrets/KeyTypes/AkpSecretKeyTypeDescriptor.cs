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

// ML-DSA's PKCS#8, SubjectPublicKeyInfo and PEM members are [Experimental] (SYSLIB5006) in .NET 10, but RFC 9881 fixes
// their encoding (NCodeGroup/Jose ADR-1118 and ADR-1590). Each member that calls one suppresses SYSLIB5006 around
// itself; remove the suppressions once .NET drops the attribute.

/// <summary>
/// The built-in <see cref="ISecretKeyTypeDescriptor"/> for <c>AKP</c> (Algorithm Key Pair) keys backing post-quantum
/// <c>ML-DSA</c> (FIPS 204 / RFC 9964) signatures. Generates key pairs, imports public <c>PEM</c> material, and
/// deserializes stored <c>PKCS#8</c> / <c>SPKI</c> DER into
/// <see cref="AkpSecretKey"/> instances, which hold the private key protected in memory. Creates the key whose private half
/// a key management service holds through <see cref="ISecretKeyFactory.CreateAkpRemote"/>.
/// </summary>
/// <param name="secretKeyMaterialProtector">Protects the private key each key holds in memory.</param>
/// <param name="secretKeyFactory">Creates the key that a key management service holds.</param>
// See NCodeGroup/Jose ADR-1118 and ADR-1604.
internal class AkpSecretKeyTypeDescriptor(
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
    public string KeyType => AkpSecretKey.TypeName;

    /// <inheritdoc />
    public Type KeyClrType => typeof(AkpSecretKey);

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

        using var key = MLDsa.GenerateKey(algorithm);
        ExportPkcs8PrivateKey(key, ref keyMaterial);
        return new GeneratedSecretKeyMaterial
        {
            KeySizeBits = algorithm.PublicKeySizeInBytes * 8,
            SecretEncoding = SecretEncodings.Pkcs8,
            SecretMaterial = null,
            PublicKey = ExportBase64UrlSubjectPublicKeyInfo(key),
        };
    }

#pragma warning disable SYSLIB5006 // See the note above the type.
    /// <summary>
    /// Exports the <c>PKCS#8</c> private key of the specified key to the destination, asking the writer for a larger
    /// span until the export succeeds.
    /// </summary>
    /// <typeparam name="TWriter">The type of the buffer writer that receives the private key.</typeparam>
    /// <param name="key">The key whose private key is exported.</param>
    /// <param name="destination">The writer that receives the <c>PKCS#8</c> private key.</param>
    private static void ExportPkcs8PrivateKey<TWriter>(MLDsa key, ref TWriter destination)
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
#pragma warning restore SYSLIB5006

#pragma warning disable SYSLIB5006 // See the note above the type.
    /// <summary>
    /// Exports the <c>SubjectPublicKeyInfo</c> of the specified key into a rented buffer, growing the buffer until the
    /// export succeeds, and returns it base64url-encoded.
    /// </summary>
    /// <param name="key">The key whose <c>SubjectPublicKeyInfo</c> is exported.</param>
    /// <returns>The base64url-encoded <c>SubjectPublicKeyInfo</c> of the key.</returns>
    private static string ExportBase64UrlSubjectPublicKeyInfo(MLDsa key)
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
#pragma warning restore SYSLIB5006

#pragma warning disable SYSLIB5006 // See the note above the type.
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
                $"The import format '{parameters.Format}' is not supported for AKP keys.",
                nameof(parameters)
            ),
        };

        using var key = MLDsa.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);
        var span = keyMaterial.GetSpan(subjectPublicKeyInfo.Length);
        subjectPublicKeyInfo.CopyTo(span);
        keyMaterial.Advance(subjectPublicKeyInfo.Length);
        return new ImportedSecretKeyMaterial
        {
            KeySizeBits = key.Algorithm.PublicKeySizeInBytes * 8,
            SecretEncoding = SecretEncodings.Spki,
        };
    }
#pragma warning restore SYSLIB5006

#pragma warning disable SYSLIB5006 // See the note above the type.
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
                using var key = MLDsa.ImportPkcs8PrivateKey(keyMaterial);
                var publicKey = key.ExportMLDsaPublicKey();
                var protectedKeyMaterial = Protector.Protect(keyMaterial);
                return new DefaultAkpSecretKey(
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
                using var key = MLDsa.ImportSubjectPublicKeyInfo(keyMaterial);
                var publicKey = key.ExportMLDsaPublicKey();
                return new PublicAkpSecretKey(
                    metadata,
                    key.Algorithm,
                    publicKey,
                    certificateRawData: null
                );
            }

            default:
                throw new InvalidOperationException(
                    $"The '{secretEncoding}' encoding is not supported for an AKP secret."
                );
        }
    }
#pragma warning restore SYSLIB5006

    /// <inheritdoc />
    public ExportedPublicKey? ExportPublicKey(SecretKey secretKey)
    {
        if (secretKey is not AkpSecretKey akp)
        {
            return null;
        }

        var subjectPublicKeyInfo = BufferFactory.CreateArrayBufferWriter();
        akp.ExportSubjectPublicKeyInfo(ref subjectPublicKeyInfo);
        return new ExportedPublicKey
        {
            SubjectPublicKeyInfo = subjectPublicKeyInfo.WrittenMemory,
            Pem = akp.ExportSubjectPublicKeyInfoPem(),
        };
    }

    /// <inheritdoc />
    public SecretKey CreateRemoteKey(
        KeyMetadata metadata,
        ReadOnlySpan<byte> subjectPublicKeyInfo,
        RemoteKeyBinding binding
    ) => SecretKeyFactory.CreateAkpRemote(metadata, subjectPublicKeyInfo, binding);

    /// <summary>
    /// Resolves the ML-DSA parameter set that a generation request names, or says why it cannot.
    /// </summary>
    /// <param name="parameters">The generation request, which names the parameter set or its key size.</param>
    /// <param name="algorithm">The resolved parameter set when the method returns <see langword="true"/>.</param>
    /// <param name="error">The reason the request is refused when the method returns <see langword="false"/>.</param>
    /// <returns><see langword="true"/> when the request names a supported parameter set; otherwise,
    /// <see langword="false"/>.</returns>
    private static bool TryResolveAlgorithm(
        SecretKeyGenerationParameters parameters,
        [NotNullWhen(true)] out MLDsaAlgorithm? algorithm,
        out string? error
    )
    {
        // The AKP parameter set may be selected by its 'alg' name (carried in the 'Curve' slot) or by key size. A
        // parameter set fixes the size of its keys, so a named parameter set is refused for any other requested size.
        if (parameters.Curve is { } name)
        {
            if (!MlDsaParameterSets.TryGetByName(name, out algorithm))
            {
                error =
                    $"The ML-DSA parameter set '{name}' is not supported; expected 'ML-DSA-44', 'ML-DSA-65', or 'ML-DSA-87'.";
                return false;
            }

            var keySizeBits = algorithm.PublicKeySizeInBytes * 8;
            if (keySizeBits != parameters.KeySizeBits)
            {
                error =
                    $"The ML-DSA key size '{parameters.KeySizeBits}' bits is invalid for the parameter set '{name}', "
                    + $"whose keys are {keySizeBits} bits.";
                algorithm = null;
                return false;
            }

            error = null;
            return true;
        }

        if (MlDsaParameterSets.TryGetByKeySizeBits(parameters.KeySizeBits, out algorithm))
        {
            error = null;
            return true;
        }

        error =
            $"The ML-DSA key size '{parameters.KeySizeBits}' bits does not match a supported parameter set.";
        return false;
    }

#pragma warning disable SYSLIB5006 // See the note above the type.
    /// <summary>
    /// Reads the <c>SubjectPublicKeyInfo</c> of a <c>PUBLIC KEY</c> PEM and refuses any other label.
    /// </summary>
    /// <param name="keyMaterial">The PEM text to read.</param>
    /// <returns>The DER-encoded <c>SubjectPublicKeyInfo</c> of the public key.</returns>
    /// <exception cref="ArgumentException">
    /// The PEM is malformed, its label is not <c>PUBLIC KEY</c>, or it is not an AKP public key.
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
                $"Only 'PUBLIC KEY' PEM material may be imported for AKP keys; got '{label}'."
            );
        }

        try
        {
            using var key = MLDsa.ImportFromPem(keyMaterial);
            return key.ExportSubjectPublicKeyInfo();
        }
        catch (CryptographicException exception)
        {
            throw new ArgumentException(
                "The supplied PEM is not a supported AKP public key.",
                exception
            );
        }
    }
#pragma warning restore SYSLIB5006
}
