// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Secrets.KeyMaterial;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Fuzz;

/// <summary>
/// Provides the targets of the imports that read a key of any family from one format: PEM, PKCS#8,
/// SubjectPublicKeyInfo, a certificate and PKCS#12.
/// </summary>
// See ADR-1667.
internal static class FormatTargets
{
    /// <summary>
    /// Imports the input as PEM text holding a private key, unencrypted and encrypted.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    public static void Pem(ReadOnlySpan<byte> input)
    {
        if (!FuzzImport.TryDecodeText(input, out var text))
            return;

        var factory = FuzzImport.KeyFactory;
        FuzzImport.Attempt(() => factory.CreatePem(FuzzImport.Metadata, text));
        FuzzImport.Attempt(() =>
            factory.CreateEncryptedPem(FuzzImport.Metadata, text, FuzzImport.Password)
        );
    }

    /// <summary>
    /// Imports the input as a PKCS#8 private key, unencrypted and encrypted, through the key factory, and as the
    /// stored PKCS#8 material of each asymmetric key type.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    public static void Pkcs8(ReadOnlySpan<byte> input)
    {
        var bytes = input.ToArray();
        var factory = FuzzImport.KeyFactory;
        FuzzImport.Attempt(() => factory.CreatePkcs8(FuzzImport.Metadata, bytes));
        FuzzImport.Attempt(() =>
            factory.CreateEncryptedPkcs8(FuzzImport.Metadata, bytes, FuzzImport.Password)
        );
        foreach (var keyType in FuzzImport.AsymmetricKeyTypes)
        {
            FuzzImport.Attempt(() =>
                keyType.DeserializeKeyMaterial(FuzzImport.Metadata, SecretEncodings.Pkcs8, bytes)
            );
        }
    }

    /// <summary>
    /// Imports the input as the stored SubjectPublicKeyInfo of each asymmetric key type, and as <c>PUBLIC KEY</c> PEM
    /// text through each one's public key import.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    public static void Spki(ReadOnlySpan<byte> input)
    {
        var bytes = input.ToArray();
        FuzzImport.TryDecodeText(input, out var text);
        foreach (var keyType in FuzzImport.AsymmetricKeyTypes)
        {
            FuzzImport.Attempt(() =>
                keyType.DeserializeKeyMaterial(FuzzImport.Metadata, SecretEncodings.Spki, bytes)
            );
            if (text is null)
                continue;

            var parameters = new SecretKeyImportParameters
            {
                Format = SecretKeyImportFormats.Pem,
                KeyMaterial = text,
            };
            FuzzImport.Attempt(() => keyType.ImportPublicKey(FuzzImport.Metadata, parameters));
        }
    }

    /// <summary>
    /// Imports the input as the stored DER certificate of each asymmetric key type, and as a certificate in PEM or
    /// base64 text through each one's public key import.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    public static void Certificate(ReadOnlySpan<byte> input)
    {
        var bytes = input.ToArray();
        FuzzImport.TryDecodeText(input, out var text);
        foreach (var keyType in FuzzImport.AsymmetricKeyTypes)
        {
            FuzzImport.Attempt(() =>
                keyType.DeserializeKeyMaterial(FuzzImport.Metadata, SecretEncodings.X509, bytes)
            );
            if (text is null)
                continue;

            var parameters = new SecretKeyImportParameters
            {
                Format = SecretKeyImportFormats.Certificate,
                KeyMaterial = text,
            };
            FuzzImport.Attempt(() => keyType.ImportPublicKey(FuzzImport.Metadata, parameters));
        }
    }

    /// <summary>
    /// Imports the input as a PKCS#12 file with the fuzz password.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    public static void Pkcs12(ReadOnlySpan<byte> input)
    {
        var bytes = input.ToArray();
        var factory = FuzzImport.KeyFactory;
        FuzzImport.Attempt(() =>
            factory.CreatePkcs12(FuzzImport.Metadata, bytes, FuzzImport.Password)
        );
    }
}
