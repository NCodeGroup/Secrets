// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Keys;

/// <summary>
/// Provides an <see cref="MlKemSecretKey"/> whose decapsulation key a key management service holds. The key keeps the
/// service's raw encapsulation key and its <c>SubjectPublicKeyInfo</c>, so it exports and encapsulates like any public
/// <c>ML-KEM</c> key, and it decapsulates by asking the service through its <see cref="RemoteKeyBinding"/>.
/// </summary>
// See ADR-1604 decisions 1, 6 and 8.
internal sealed class RemoteMlKemSecretKey(
    KeyMetadata metadata,
    MLKemAlgorithm algorithm,
    ReadOnlyMemory<byte> publicKey,
    ReadOnlyMemory<byte> subjectPublicKeyInfo,
    RemoteKeyBinding binding
) : MlKemSecretKey(metadata, algorithm, publicKey, certificateRawData: null), IRemoteSecretKey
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
    public override MLKem ExportMLKem() =>
        MLKem.ImportEncapsulationKey(Algorithm, RawPublicKey.Span);

    /// <inheritdoc />
    public ValueTask<int> SignAsync(
        string algorithm,
        ReadOnlyMemory<byte> signingInput,
        Memory<byte> signature,
        CancellationToken cancellationToken
    ) => throw new InvalidOperationException("An ML-KEM key does not sign.");

    /// <inheritdoc />
    public ValueTask<int> DecryptAsync(
        string algorithm,
        ReadOnlyMemory<byte> ciphertext,
        Memory<byte> plaintext,
        CancellationToken cancellationToken
    ) => throw new InvalidOperationException("An ML-KEM key does not decrypt.");

    /// <inheritdoc />
    public ValueTask<int> DeriveSharedSecretAsync(
        string algorithm,
        ReadOnlyMemory<byte> peerSubjectPublicKeyInfo,
        Memory<byte> sharedSecret,
        CancellationToken cancellationToken
    ) => throw new InvalidOperationException("An ML-KEM key does not agree keys.");

    /// <inheritdoc />
    public ValueTask<int> DecapsulateAsync(
        string algorithm,
        ReadOnlyMemory<byte> ciphertext,
        Memory<byte> sharedSecret,
        CancellationToken cancellationToken
    )
    {
        if (!string.Equals(algorithm, Binding.Algorithm.Algorithm, StringComparison.Ordinal))
            throw new InvalidOperationException(
                $"The remote key is bound to the algorithm '{Binding.Algorithm.Algorithm}' and cannot decapsulate with '{algorithm}'."
            );

        return RemoteKeyDecryption.DecapsulateAsync(
            Binding,
            ciphertext,
            sharedSecret,
            cancellationToken
        );
    }

    /// <inheritdoc />
    protected override void AppendMembers(StringBuilder builder)
    {
        base.AppendMembers(builder);
        builder.Append(", Provider = '").Append(Binding.Reference.Provider).Append('\'');
    }
}
