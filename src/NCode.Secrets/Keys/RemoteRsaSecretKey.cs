// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Keys;

/// <summary>
/// Provides an <see cref="RsaSecretKey"/> whose private half a key management service holds. The key keeps the
/// service's public half (as a <c>SubjectPublicKeyInfo</c>), so it exports and verifies like any public <c>RSA</c> key,
/// and it signs or decrypts by asking the service through its <see cref="RemoteKeyBinding"/>.
/// </summary>
// See ADR-1575.
internal sealed class RemoteRsaSecretKey : RsaSecretKey, IRemoteSecretKey
{
    /// <summary>
    /// Initializes a new instance of the <see cref="RemoteRsaSecretKey"/> class.
    /// </summary>
    /// <param name="metadata">The metadata of the key.</param>
    /// <param name="modulusSizeBits">The size of the key's modulus, in bits.</param>
    /// <param name="subjectPublicKeyInfo">The <c>SubjectPublicKeyInfo</c> DER of the service's public key.</param>
    /// <param name="binding">The binding of the key to its provider, reference and mapping row.</param>
    public RemoteRsaSecretKey(
        KeyMetadata metadata,
        int modulusSizeBits,
        ReadOnlyMemory<byte> subjectPublicKeyInfo,
        RemoteKeyBinding binding
    )
        : base(metadata, modulusSizeBits, certificateRawData: null)
    {
        SubjectPublicKeyInfo = subjectPublicKeyInfo;
        Binding = binding;
        Verifiers = new PublicKeyPool<RSA>(ExportRSA, Environment.ProcessorCount);
    }

    /// <summary>
    /// Gets the <c>SubjectPublicKeyInfo</c> of the service's public half, which <see cref="ExportRSA"/> imports into
    /// the <see cref="RSA"/> instance that it returns.
    /// </summary>
    private ReadOnlyMemory<byte> SubjectPublicKeyInfo { get; }

    /// <inheritdoc />
    public RemoteKeyBinding Binding { get; }

    /// <summary>
    /// Gets the pool of the <see cref="RSA"/> objects that <see cref="VerifyData"/> verifies with.
    /// </summary>
    // See ADR-1701 decision 2.
    internal PublicKeyPool<RSA> Verifiers { get; }

    /// <inheritdoc />
    public override bool HasPrivateKey => false;

    /// <inheritdoc />
    public override RSA ExportRSA()
    {
        var rsa = RSA.Create();
        try
        {
            rsa.ImportSubjectPublicKeyInfo(SubjectPublicKeyInfo.Span, out _);
            return rsa;
        }
        catch
        {
            rsa.Dispose();
            throw;
        }
    }

    /// <inheritdoc />
    /// <remarks>
    /// The key verifies with an <see cref="RSA"/> it keeps for later verifications, imported from the public half it
    /// holds, and imports a new one only when every one it keeps is in use. It never calls the service to verify.
    /// </remarks>
    public override bool VerifyData(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        HashAlgorithmName hashAlgorithm,
        RSASignaturePadding padding
    )
    {
        var verifier = Verifiers.Rent();
        try
        {
            return verifier.VerifyData(data, signature, hashAlgorithm, padding);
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
    )
    {
        if (!string.Equals(algorithm, Binding.Algorithm.Algorithm, StringComparison.Ordinal))
            throw new InvalidOperationException(
                $"The remote key is bound to the algorithm '{Binding.Algorithm.Algorithm}' and cannot decrypt with '{algorithm}'."
            );

        return RemoteKeyDecryption.DecryptAsync(Binding, ciphertext, plaintext, cancellationToken);
    }

    /// <inheritdoc />
    public ValueTask<int> DeriveSharedSecretAsync(
        string algorithm,
        ReadOnlyMemory<byte> peerSubjectPublicKeyInfo,
        Memory<byte> sharedSecret,
        CancellationToken cancellationToken
    ) => throw new InvalidOperationException("An RSA key does not agree keys.");

    /// <inheritdoc />
    public ValueTask<int> DecapsulateAsync(
        string algorithm,
        ReadOnlyMemory<byte> ciphertext,
        Memory<byte> sharedSecret,
        CancellationToken cancellationToken
    ) => throw new InvalidOperationException("An RSA key does not decapsulate.");

    /// <inheritdoc />
    protected override void AppendMembers(StringBuilder builder)
    {
        base.AppendMembers(builder);
        builder.Append(", Provider = '").Append(Binding.Reference.Provider).Append('\'');
    }
}
