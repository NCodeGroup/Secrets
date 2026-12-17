// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text;
using NCode.Buffers;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Keys;

/// <summary>
/// Provides an <see cref="AkpSecretKey"/> whose private half a key management service holds. The key keeps the
/// service's raw public key and its <c>SubjectPublicKeyInfo</c>, so it exports and verifies like any public
/// <c>ML-DSA</c> key, and it signs by asking the service to sign the message representative μ through its
/// <see cref="RemoteKeyBinding"/>.
/// </summary>
// See ADR-1604 decisions 1, 4 and 8.
internal sealed class RemoteAkpSecretKey : AkpSecretKey, IRemoteSecretKey
{
    /// <summary>
    /// Initializes a new instance of the <see cref="RemoteAkpSecretKey"/> class.
    /// </summary>
    /// <param name="metadata">The metadata of the key.</param>
    /// <param name="algorithm">The ML-DSA parameter set of the key.</param>
    /// <param name="publicKey">The raw ML-DSA public key bytes of the service's public half.</param>
    /// <param name="subjectPublicKeyInfo">The <c>SubjectPublicKeyInfo</c> DER of the service's public half.</param>
    /// <param name="binding">The binding of the key to its provider, reference and mapping row.</param>
    public RemoteAkpSecretKey(
        KeyMetadata metadata,
        MLDsaAlgorithm algorithm,
        ReadOnlyMemory<byte> publicKey,
        ReadOnlyMemory<byte> subjectPublicKeyInfo,
        RemoteKeyBinding binding
    )
        : base(metadata, algorithm, publicKey, certificateRawData: null)
    {
        SubjectPublicKeyInfo = subjectPublicKeyInfo;
        Binding = binding;
        Verifiers = new PublicKeyPool<MLDsa>(ExportMLDsa, Environment.ProcessorCount);
    }

    /// <summary>
    /// Gets the <c>SubjectPublicKeyInfo</c> of the service's public half, which
    /// <see cref="ExportSubjectPublicKeyInfo{TWriter}"/> writes as it is.
    /// </summary>
    private ReadOnlyMemory<byte> SubjectPublicKeyInfo { get; }

    /// <inheritdoc />
    public RemoteKeyBinding Binding { get; }

    /// <summary>
    /// Gets the pool of the <see cref="MLDsa"/> objects that <see cref="VerifyData"/> verifies with.
    /// </summary>
    // See ADR-1701 decision 2.
    internal PublicKeyPool<MLDsa> Verifiers { get; }

    /// <inheritdoc />
    public override bool HasPrivateKey => false;

    /// <inheritdoc />
    public override void ExportSubjectPublicKeyInfo<TWriter>(ref TWriter destination)
    {
        var source = SubjectPublicKeyInfo.Span;
        var span = destination.GetSpan(source.Length);
        source.CopyTo(span);
        destination.Advance(source.Length);
    }

    /// <inheritdoc />
    public override MLDsa ExportMLDsa() => MLDsa.ImportMLDsaPublicKey(Algorithm, RawPublicKey.Span);

    /// <inheritdoc />
    /// <remarks>
    /// The key verifies with an <see cref="MLDsa"/> it keeps for later verifications, imported from the public half it
    /// holds, and imports a new one only when every one it keeps is in use. It never calls the service to verify.
    /// </remarks>
    public override bool VerifyData(
        ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature,
        ReadOnlySpan<byte> context = default
    )
    {
        var verifier = Verifiers.Rent();
        try
        {
            return verifier.VerifyData(data, signature, context);
        }
        finally
        {
            Verifiers.Return(verifier);
        }
    }

    /// <inheritdoc />
    public async ValueTask<int> SignAsync(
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

        if (Binding.Algorithm is not RemoteSigningAlgorithm { IsExternalMu: true })
            throw new InvalidOperationException(
                $"The remote key is bound to the '{Binding.Algorithm.Algorithm}' row, which does not sign the message representative."
            );

        // The service signs μ, so the signing input stays on the host and meets no limit of the service.
        using var muLease = BufferFactory.Rent(
            MlDsaExternalMu.SizeInBytes,
            isSensitive: false,
            out Memory<byte> mu
        );
        MlDsaExternalMu.Compute(RawPublicKey.Span, signingInput.Span, mu.Span);

        return await RemoteKeySigning
            .SignAsync(Binding, mu, signature, cancellationToken)
            .ConfigureAwait(false);
    }

    /// <inheritdoc />
    public ValueTask<int> DecryptAsync(
        string algorithm,
        ReadOnlyMemory<byte> ciphertext,
        Memory<byte> plaintext,
        CancellationToken cancellationToken
    ) => throw new InvalidOperationException("An ML-DSA key does not decrypt.");

    /// <inheritdoc />
    public ValueTask<int> DeriveSharedSecretAsync(
        string algorithm,
        ReadOnlyMemory<byte> peerSubjectPublicKeyInfo,
        Memory<byte> sharedSecret,
        CancellationToken cancellationToken
    ) => throw new InvalidOperationException("An ML-DSA key does not agree keys.");

    /// <inheritdoc />
    public ValueTask<int> DecapsulateAsync(
        string algorithm,
        ReadOnlyMemory<byte> ciphertext,
        Memory<byte> sharedSecret,
        CancellationToken cancellationToken
    ) => throw new InvalidOperationException("An ML-DSA key does not decapsulate.");

    /// <inheritdoc />
    protected override void AppendMembers(StringBuilder builder)
    {
        base.AppendMembers(builder);
        builder.Append(", Provider = '").Append(Binding.Reference.Provider).Append('\'');
    }
}
