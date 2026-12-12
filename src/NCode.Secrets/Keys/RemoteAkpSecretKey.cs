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
internal sealed class RemoteAkpSecretKey(
    KeyMetadata metadata,
    MLDsaAlgorithm algorithm,
    ReadOnlyMemory<byte> publicKey,
    ReadOnlyMemory<byte> subjectPublicKeyInfo,
    RemoteKeyBinding binding
) : AkpSecretKey(metadata, algorithm, publicKey, certificateRawData: null), IRemoteSecretKey
{
    /// <summary>
    /// Gets the <c>SubjectPublicKeyInfo</c> of the service's public half, which
    /// <see cref="ExportSubjectPublicKeyInfo{TWriter}"/> writes as it is.
    /// </summary>
    private ReadOnlyMemory<byte> SubjectPublicKeyInfo { get; } = subjectPublicKeyInfo;

    /// <inheritdoc />
    public RemoteKeyBinding Binding { get; } = binding;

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
            .SignAsync(Binding, mu[..MlDsaExternalMu.SizeInBytes], signature, cancellationToken)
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
