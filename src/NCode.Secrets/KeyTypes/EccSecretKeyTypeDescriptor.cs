// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.KeyTypes;

/// <summary>
/// The built-in <see cref="ISecretKeyTypeDescriptor"/> for <see cref="SecretKeyTypes.Ecc"/> keys. The supported curves
/// come from the injected <see cref="IEccCurveCatalog"/> (the single, extensible source of truth), so a caller may
/// request a specific curve by name, with its key size, or let the key size select the one catalog curve of that size;
/// a size that two catalog curves share selects neither and is refused until the curve is named. ECC keys are
/// asymmetric and therefore expose exportable and importable public-key material.
/// </summary>
// See NCodeGroup/Jose ADR-1068 and ADR-1561.
internal sealed class EccSecretKeyTypeDescriptor(
    ISecretKeyFactory secretKeyFactory,
    IEccCurveCatalog eccCurveCatalog
) : AsymmetricSecretKeyTypeDescriptor(secretKeyFactory), IRemoteSecretKeyTypeDescriptor
{
    /// <summary>
    /// Gets the catalog from which the descriptor resolves the curve of a key to generate.
    /// </summary>
    private IEccCurveCatalog EccCurveCatalog { get; } = eccCurveCatalog;

    /// <inheritdoc />
    public override string KeyType => SecretKeyTypes.Ecc;

    /// <inheritdoc />
    public override Type KeyClrType => typeof(EccSecretKey);

    /// <inheritdoc />
    public override string? ValidateGeneration(SecretKeyGenerationParameters parameters) =>
        TryResolveCurve(parameters, out _, out var error) ? null : error;

    /// <inheritdoc />
    public override GeneratedSecretKeyMaterial GenerateKeyMaterial<TWriter>(
        SecretKeyGenerationParameters parameters,
        ref TWriter keyMaterial
    )
    {
        if (!TryResolveCurve(parameters, out var specification, out var error))
        {
            throw new ArgumentException(error, nameof(parameters));
        }

        using var ecdsa = ECDsa.Create(specification.Curve);
        return ExportPkcs8(ecdsa, ref keyMaterial);
    }

    /// <inheritdoc />
    protected override (byte[] SubjectPublicKeyInfo, int KeySizeBits) ImportPublicKeyPem(string pem)
    {
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(pem);
            return (ecdsa.ExportSubjectPublicKeyInfo(), ecdsa.KeySize);
        }
        catch (Exception exception)
            when (exception
                    is ArgumentException
                        or CryptographicException
                        or PlatformNotSupportedException
            )
        {
            throw new ArgumentException(
                "The supplied public key PEM is not a valid elliptic-curve key.",
                exception
            );
        }
    }

    /// <inheritdoc />
    protected override bool TryGetCertificateKeySizeBits(
        X509Certificate2 certificate,
        out int keySizeBits
    )
    {
        // .NET reads a certificate whose key usage is key agreement alone only as an ECDH key (#265).
        using ECAlgorithm? publicKey = certificate.GetECDsaPublicKey()
            ?? (ECAlgorithm?)certificate.GetECDiffieHellmanPublicKey();
        keySizeBits = publicKey?.KeySize ?? 0;
        return publicKey is not null;
    }

    /// <inheritdoc />
    protected override SecretKey CreatePrivateKeyFromPkcs8(
        KeyMetadata metadata,
        ReadOnlySpan<byte> pkcs8
    ) => SecretKeyFactory.CreateEccPkcs8(metadata, pkcs8);

    /// <inheritdoc />
    protected override SecretKey CreatePublicKeyFromSpki(
        KeyMetadata metadata,
        ReadOnlySpan<byte> subjectPublicKeyInfo
    ) => SecretKeyFactory.CreateEccSpki(metadata, subjectPublicKeyInfo);

    /// <inheritdoc />
    public SecretKey CreateRemoteKey(
        KeyMetadata metadata,
        ReadOnlySpan<byte> subjectPublicKeyInfo,
        RemoteKeyBinding binding
    ) => SecretKeyFactory.CreateEccRemote(metadata, subjectPublicKeyInfo, binding);

    /// <summary>
    /// Formats the names of the curves as a comma-separated list, each name in single quotes.
    /// </summary>
    /// <param name="curves">The curves to list.</param>
    /// <returns>The quoted curve names, separated by a comma and a space.</returns>
    private static string FormatCurves(IEnumerable<EccCurveSpecification> curves)
    {
        var curveNames = curves.Select(curve => $"'{curve.CurveName}'");
        return string.Join(", ", curveNames);
    }

    /// <summary>
    /// Resolves the curve that the generation parameters request, by its name when the parameters give one and by
    /// the key size otherwise.
    /// </summary>
    /// <param name="parameters">The parameters of the key to generate.</param>
    /// <param name="specification">
    /// When this method returns <see langword="true"/>, the resolved curve; otherwise <see langword="null"/>.
    /// </param>
    /// <param name="error">
    /// When this method returns <see langword="false"/>, a message that says why no curve was resolved; otherwise
    /// <see langword="null"/>.
    /// </param>
    /// <returns><see langword="true"/> when a curve was resolved; otherwise <see langword="false"/>.</returns>
    // A curve fixes the size of its keys, so a named curve is refused for any other requested size, and two curves can
    // share a size, so a size selects a curve only when it is the one catalog curve of that size (ADR-1561).
    private bool TryResolveCurve(
        SecretKeyGenerationParameters parameters,
        [NotNullWhen(true)] out EccCurveSpecification? specification,
        out string? error
    )
    {
        if (parameters.Curve is { } curveName)
        {
            if (!EccCurveCatalog.TryGetByName(curveName, out var byName))
            {
                specification = null;
                error = $"The ECC curve '{curveName}' is not supported.";
                return false;
            }

            if (byName.CurveSizeBits != parameters.KeySizeBits)
            {
                specification = null;
                error =
                    $"The ECC key size '{parameters.KeySizeBits}' bits is invalid for the curve '{curveName}', "
                    + $"whose keys are {byName.CurveSizeBits} bits.";
                return false;
            }

            specification = byName;
            error = null;
            return true;
        }

        var curvesOfSize = EccCurveCatalog.GetByCurveSizeBits(parameters.KeySizeBits);
        if (curvesOfSize.Count == 1)
        {
            specification = curvesOfSize[0];
            error = null;
            return true;
        }

        specification = null;
        if (curvesOfSize.Count == 0)
        {
            var curveDescriptions = EccCurveCatalog.Curves.Select(curve =>
                $"'{curve.CurveName}' ({curve.CurveSizeBits} bits)"
            );
            var expected = string.Join(", ", curveDescriptions);
            error =
                $"The ECC key size '{parameters.KeySizeBits}' bits is invalid; expected {expected}.";
            return false;
        }

        error =
            $"The ECC key size '{parameters.KeySizeBits}' bits does not select a curve; "
            + FormatCurves(curvesOfSize)
            + " have that size, so name the curve.";
        return false;
    }
}
