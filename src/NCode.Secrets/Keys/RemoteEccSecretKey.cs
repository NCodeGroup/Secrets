// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Keys;

/// <summary>
/// Provides an <see cref="EccSecretKey"/> whose private half a key management service holds. The key keeps the
/// service's public half (as a <c>SubjectPublicKeyInfo</c>), so it exports and verifies like any public elliptic-curve
/// key, and it signs by asking the service through its <see cref="RemoteKeyBinding"/>. It agrees keys by asking the
/// service.
/// </summary>
// See ADR-1575.
internal sealed class RemoteEccSecretKey : EccSecretKey, IRemoteSecretKey
{
    /// <summary>
    /// Initializes a new instance of the <see cref="RemoteEccSecretKey"/> class.
    /// </summary>
    /// <param name="metadata">The metadata of the key.</param>
    /// <param name="curveName">The <c>JWK</c> <c>crv</c> name of the key's curve, or <see langword="null"/> when the
    /// catalog does not know the curve.</param>
    /// <param name="curveSizeBits">The size of the key's curve, in bits.</param>
    /// <param name="subjectPublicKeyInfo">The <c>SubjectPublicKeyInfo</c> DER of the service's public key.</param>
    /// <param name="binding">The binding of the key to its provider, reference and mapping row.</param>
    public RemoteEccSecretKey(
        KeyMetadata metadata,
        string? curveName,
        int curveSizeBits,
        ReadOnlyMemory<byte> subjectPublicKeyInfo,
        RemoteKeyBinding binding
    )
        : base(metadata, curveName, curveSizeBits, certificateRawData: null)
    {
        SubjectPublicKeyInfo = subjectPublicKeyInfo;
        Binding = binding;
        Verifiers = new PublicKeyPool<ECDsa>(ExportECDsa, Environment.ProcessorCount);
    }

    /// <summary>
    /// Gets the service's public key as a <c>SubjectPublicKeyInfo</c>, which <see cref="ExportECDsa"/> and
    /// <see cref="ExportECDiffieHellman"/> import.
    /// </summary>
    private ReadOnlyMemory<byte> SubjectPublicKeyInfo { get; }

    /// <inheritdoc />
    public RemoteKeyBinding Binding { get; }

    /// <summary>
    /// Gets the pool of the <see cref="ECDsa"/> objects that <see cref="VerifyData"/> verifies with.
    /// </summary>
    // See ADR-1702 decision 2.
    internal PublicKeyPool<ECDsa> Verifiers { get; }

    /// <inheritdoc />
    public override bool HasPrivateKey => false;

    /// <inheritdoc />
    public override ECDsa ExportECDsa()
    {
        var ecdsa = ECDsa.Create();
        try
        {
            ecdsa.ImportSubjectPublicKeyInfo(SubjectPublicKeyInfo.Span, out _);
            return ecdsa;
        }
        catch
        {
            ecdsa.Dispose();
            throw;
        }
    }

    /// <inheritdoc />
    public override ECDiffieHellman ExportECDiffieHellman()
    {
        var ecDiffieHellman = ECDiffieHellman.Create();
        try
        {
            ecDiffieHellman.ImportSubjectPublicKeyInfo(SubjectPublicKeyInfo.Span, out _);
            return ecDiffieHellman;
        }
        catch
        {
            ecDiffieHellman.Dispose();
            throw;
        }
    }

    /// <inheritdoc />
    /// <remarks>
    /// The key verifies with an <see cref="ECDsa"/> it keeps for later verifications, imported from the public half it
    /// holds, and imports a new one only when every one it keeps is in use. It never calls the service to verify.
    /// </remarks>
    public override bool VerifyData(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        HashAlgorithmName hashAlgorithm
    )
    {
        var verifier = Verifiers.Rent();
        try
        {
            return verifier.VerifyData(data, signature, hashAlgorithm);
        }
        finally
        {
            Verifiers.Return(verifier);
        }
    }

    /// <inheritdoc />
    public ValueTask<int> SignAsync(
        string algorithm,
        ReadOnlyMemory<byte> signingInput,
        Memory<byte> signature,
        CancellationToken cancellationToken
    )
    {
        if (!string.Equals(algorithm, Binding.Algorithm.Algorithm, StringComparison.Ordinal))
            throw new InvalidOperationException(
                $"The remote key is bound to the algorithm '{Binding.Algorithm.Algorithm}' and cannot sign with '{algorithm}'."
            );

        return RemoteKeySigning.SignAsync(Binding, signingInput, signature, cancellationToken);
    }

    /// <inheritdoc />
    public ValueTask<int> DecryptAsync(
        string algorithm,
        ReadOnlyMemory<byte> ciphertext,
        Memory<byte> plaintext,
        CancellationToken cancellationToken
    ) => throw new InvalidOperationException("An elliptic-curve key does not decrypt.");

    /// <inheritdoc />
    public ValueTask<int> DeriveSharedSecretAsync(
        string algorithm,
        ReadOnlyMemory<byte> peerSubjectPublicKeyInfo,
        Memory<byte> sharedSecret,
        CancellationToken cancellationToken
    )
    {
        if (!string.Equals(algorithm, Binding.Algorithm.Algorithm, StringComparison.Ordinal))
            throw new InvalidOperationException(
                $"The remote key is bound to the algorithm '{Binding.Algorithm.Algorithm}' and cannot agree keys with '{algorithm}'."
            );

        return RemoteKeyDecryption.DeriveSharedSecretAsync(
            Binding,
            peerSubjectPublicKeyInfo,
            sharedSecret,
            cancellationToken
        );
    }

    /// <inheritdoc />
    public ValueTask<int> DecapsulateAsync(
        string algorithm,
        ReadOnlyMemory<byte> ciphertext,
        Memory<byte> sharedSecret,
        CancellationToken cancellationToken
    ) => throw new InvalidOperationException("An elliptic-curve key does not decapsulate.");

    /// <inheritdoc />
    protected override void AppendMembers(StringBuilder builder)
    {
        base.AppendMembers(builder);
        builder.Append(", Provider = '").Append(Binding.Reference.Provider).Append('\'');
    }
}
