// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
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
/// <c>ML-DSA</c> (FIPS 204 / RFC 9964) signatures. Generates key pairs, imports a public key as a <c>PUBLIC KEY</c> or
/// <c>CERTIFICATE</c> PEM or in the <c>certificate</c> import format, and deserializes stored <c>PKCS#8</c>,
/// <c>SPKI</c> and <c>X.509</c> DER into <see cref="AkpSecretKey"/> instances, which hold the private key protected in
/// memory. Creates the key whose private half a key management service holds through
/// <see cref="ISecretKeyFactory.CreateAkpRemote"/>.
/// </summary>
/// <param name="secretKeyMaterialProtector">Protects the private key each key holds in memory.</param>
/// <param name="secretKeyFactory">Creates the key of a stored certificate and the key that a key management service
/// holds.</param>
// See NCodeGroup/Jose ADR-1118 and this repository's ADR-1604 and ADR-1620 decision 5.
internal class AkpSecretKeyTypeDescriptor(
    ISecretKeyMaterialProtector secretKeyMaterialProtector,
    ISecretKeyFactory secretKeyFactory
) : AsymmetricSecretKeyTypeDescriptor(secretKeyFactory), IRemoteSecretKeyTypeDescriptor
{
    /// <summary>
    /// Gets the protector that wraps the private key each key holds in memory.
    /// </summary>
    private ISecretKeyMaterialProtector Protector { get; } = secretKeyMaterialProtector;

    /// <inheritdoc />
    public override string KeyType => AkpSecretKey.TypeName;

    /// <inheritdoc />
    public override Type KeyClrType => typeof(AkpSecretKey);

    /// <inheritdoc />
    public override string? ValidateGeneration(SecretKeyGenerationParameters parameters) =>
        TryResolveAlgorithm(parameters, out _, out var error) ? null : error;

    /// <inheritdoc />
    public override GeneratedSecretKeyMaterial GenerateKeyMaterial<TWriter>(
        SecretKeyGenerationParameters parameters,
        ref TWriter keyMaterial
    )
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
    protected override (byte[] SubjectPublicKeyInfo, int KeySizeBits) ImportPublicKeyPem(string pem)
    {
        try
        {
            using var key = MLDsa.ImportFromPem(pem);
            return (key.ExportSubjectPublicKeyInfo(), key.Algorithm.PublicKeySizeInBytes * 8);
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

    /// <inheritdoc />
    // See ADR-1620 decisions 3 and 5.
    protected override bool TryGetCertificateKeySizeBits(
        X509Certificate2 certificate,
        out int keySizeBits
    )
    {
#pragma warning disable SYSLIB5006 // See the note above the type.
        using var key = certificate.GetMLDsaPublicKey();
#pragma warning restore SYSLIB5006
        keySizeBits = key is null ? 0 : key.Algorithm.PublicKeySizeInBytes * 8;
        return key is not null;
    }

#pragma warning disable SYSLIB5006 // See the note above the type.
    /// <inheritdoc />
    protected override SecretKey CreatePrivateKeyFromPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> pkcs8
    )
    {
        using var key = MLDsa.ImportPkcs8PrivateKey(pkcs8);
        var publicKey = key.ExportMLDsaPublicKey();
        var protectedKeyMaterial = Protector.Protect(pkcs8);
        return new DefaultAkpSecretKey(
            Protector,
            metadata,
            key.Algorithm,
            protectedKeyMaterial,
            publicKey,
            certificateRawData: null
        );
    }
#pragma warning restore SYSLIB5006

#pragma warning disable SYSLIB5006 // See the note above the type.
    /// <inheritdoc />
    protected override SecretKey CreatePublicKeyFromSpki(
        KeyMetadata metadata,
        ReadOnlySpan<byte> subjectPublicKeyInfo
    )
    {
        using var key = MLDsa.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo);
        var publicKey = key.ExportMLDsaPublicKey();
        return new PublicAkpSecretKey(metadata, key.Algorithm, publicKey, certificateRawData: null);
    }
#pragma warning restore SYSLIB5006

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
}
