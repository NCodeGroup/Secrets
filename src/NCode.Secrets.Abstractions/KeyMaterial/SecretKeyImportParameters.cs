// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using JetBrains.Annotations;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.KeyMaterial;

/// <summary>
/// Describes caller-supplied <b>public</b> key material to import into a new secret. The
/// <see cref="ISecretKeyTypeDescriptor"/> for the requested key type parses and validates the material.
/// </summary>
/// <seealso href="/concepts/key-types/"/>
// See ADR-1560.
[PublicAPI]
[ExcludeFromCodeCoverage]
public sealed class SecretKeyImportParameters
{
    /// <summary>
    /// Gets the name of the encoding of the supplied <see cref="KeyMaterial"/>, such as a
    /// <see cref="SecretKeyImportFormats"/> name. Names compare ordinally.
    /// </summary>
    public required string Format { get; init; }

    /// <summary>
    /// Gets the caller-supplied public key material, encoded per <see cref="Format"/> (PEM text, or base64 DER for a
    /// certificate).
    /// </summary>
    public required string KeyMaterial { get; init; }

    /// <summary>
    /// Creates the parameters that import the specified <c>SubjectPublicKeyInfo</c>: a <c>PUBLIC KEY</c> PEM in the
    /// <see cref="SecretKeyImportFormats.Pem"/> format, which every asymmetric key type imports.
    /// </summary>
    /// <param name="subjectPublicKeyInfo">The DER-encoded <c>SubjectPublicKeyInfo</c> of the public key.</param>
    /// <returns>The parameters that import the public key.</returns>
    public static SecretKeyImportParameters FromSubjectPublicKeyInfo(
        ReadOnlySpan<byte> subjectPublicKeyInfo
    )
    {
        var pem = PemEncoding.WriteString(PublicKeyPem.Label, subjectPublicKeyInfo);
        return new SecretKeyImportParameters
        {
            Format = SecretKeyImportFormats.Pem,
            KeyMaterial = pem,
        };
    }
}
