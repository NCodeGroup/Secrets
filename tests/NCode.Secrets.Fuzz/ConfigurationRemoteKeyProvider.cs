// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Fuzz;

/// <summary>
/// The provider that the configuration target's remote key entries name, which reaches no key management service: it
/// answers each public key request with a fixed 2048-bit RSA key for an RSA row and a fixed P-256 key for any other row,
/// and implements no other operation.
/// </summary>
// See ADR-1667 decision 2. The configuration loader reads only the public key of a remote key, so the provider
// implements only <see cref="IRemotePublicKeyReader"/>.
internal sealed class ConfigurationRemoteKeyProvider : IRemotePublicKeyReader
{
    /// <summary>
    /// The provider's name, which <see cref="ConfigurationRemoteKeyDescriptors"/> and the configuration target's
    /// references name.
    /// </summary>
    public const string ProviderName = "fuzz-configuration";

    /// <summary>
    /// Gets the <c>SubjectPublicKeyInfo</c> the provider returns for an RSA row.
    /// </summary>
    private static byte[] RsaPublicKey { get; } = CreateRsaPublicKey();

    /// <summary>
    /// Gets the <c>SubjectPublicKeyInfo</c> the provider returns for any other row.
    /// </summary>
    private static byte[] EccPublicKey { get; } = CreateEccPublicKey();

    /// <inheritdoc />
    public string Name => ProviderName;

    /// <inheritdoc />
    public bool TryValidateKeyId(string keyId, [NotNullWhen(false)] out string? failure)
    {
        ArgumentNullException.ThrowIfNull(keyId);
        if (keyId.Length > 0)
        {
            failure = null;
            return true;
        }

        failure = "The key identifier is empty.";
        return false;
    }

    /// <inheritdoc />
    public bool TryValidateIdentity(string identity, [NotNullWhen(false)] out string? failure)
    {
        ArgumentNullException.ThrowIfNull(identity);
        failure = "The fuzz service takes on no identity.";
        return false;
    }

    /// <inheritdoc />
    public bool TryGetLocation(string keyId, [NotNullWhen(true)] out string? location)
    {
        ArgumentNullException.ThrowIfNull(keyId);
        location = null;
        return false;
    }

    /// <inheritdoc />
    public ValueTask GetPublicKeyAsync(
        RemotePublicKeyRequest request,
        IBufferWriter<byte> subjectPublicKeyInfo,
        CancellationToken cancellationToken
    )
    {
        var publicKey = string.Equals(
            request.Algorithm.SecretType,
            SecretKeyTypes.Rsa,
            StringComparison.Ordinal
        )
            ? RsaPublicKey
            : EccPublicKey;
        subjectPublicKeyInfo.Write(publicKey);
        return ValueTask.CompletedTask;
    }

    /// <summary>
    /// Creates the <c>SubjectPublicKeyInfo</c> of a new 2048-bit RSA key.
    /// </summary>
    /// <returns>The <c>SubjectPublicKeyInfo</c>.</returns>
    private static byte[] CreateRsaPublicKey()
    {
        using var rsa = RSA.Create(2048);
        return rsa.ExportSubjectPublicKeyInfo();
    }

    /// <summary>
    /// Creates the <c>SubjectPublicKeyInfo</c> of a new P-256 key.
    /// </summary>
    /// <returns>The <c>SubjectPublicKeyInfo</c>.</returns>
    private static byte[] CreateEccPublicKey()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return ecdsa.ExportSubjectPublicKeyInfo();
    }
}
