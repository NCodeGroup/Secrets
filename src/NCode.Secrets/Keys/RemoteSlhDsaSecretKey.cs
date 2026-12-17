// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Text;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Keys;

// .NET 10's SlhDsa and SlhDsaAlgorithm types are [Experimental] (SYSLIB5006) as a whole, but FIPS 205 fixes the
// algorithm and RFC 9909 its PKCS#8 and SubjectPublicKeyInfo encodings (ADR-1597). The type names them throughout, so
// the suppression spans the type and ends after it; remove it once .NET drops the attribute.
#pragma warning disable SYSLIB5006

/// <summary>
/// Provides an <see cref="SlhDsaSecretKey"/> whose private half a key management service holds. The key keeps the
/// service's raw public key and its <c>SubjectPublicKeyInfo</c>, so it exports and verifies like any public
/// <c>SLH-DSA</c> key, and it signs by sending the whole signing input to the service through its
/// <see cref="RemoteKeyBinding"/>.
/// </summary>
// See ADR-1604 decisions 1, 5 and 8.
internal sealed class RemoteSlhDsaSecretKey : SlhDsaSecretKey, IRemoteSecretKey
{
    /// <summary>
    /// Initializes a new instance of the <see cref="RemoteSlhDsaSecretKey"/> class.
    /// </summary>
    /// <param name="metadata">The metadata of the key.</param>
    /// <param name="algorithm">The SLH-DSA parameter set of the key.</param>
    /// <param name="publicKey">The raw SLH-DSA public key bytes of the service's public half.</param>
    /// <param name="subjectPublicKeyInfo">The <c>SubjectPublicKeyInfo</c> DER of the service's public half.</param>
    /// <param name="binding">The binding of the key to its provider, reference and mapping row.</param>
    public RemoteSlhDsaSecretKey(
        KeyMetadata metadata,
        SlhDsaAlgorithm algorithm,
        ReadOnlyMemory<byte> publicKey,
        ReadOnlyMemory<byte> subjectPublicKeyInfo,
        RemoteKeyBinding binding
    )
        : base(metadata, algorithm, publicKey, certificateRawData: null)
    {
        SubjectPublicKeyInfo = subjectPublicKeyInfo;
        Binding = binding;
        Verifiers = new PublicKeyPool<SlhDsa>(ExportSlhDsa, Environment.ProcessorCount);
    }

    /// <summary>
    /// Gets the <c>SubjectPublicKeyInfo</c> of the service's public half, which
    /// <see cref="ExportSubjectPublicKeyInfo{TWriter}"/> writes as it is.
    /// </summary>
    private ReadOnlyMemory<byte> SubjectPublicKeyInfo { get; }

    /// <inheritdoc />
    public RemoteKeyBinding Binding { get; }

    /// <summary>
    /// Gets the pool of the <see cref="SlhDsa"/> objects that <see cref="VerifyData"/> verifies with.
    /// </summary>
    // See ADR-1701 decision 2.
    internal PublicKeyPool<SlhDsa> Verifiers { get; }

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
    public override SlhDsa ExportSlhDsa() =>
        SlhDsa.ImportSlhDsaPublicKey(Algorithm, RawPublicKey.Span);

    /// <inheritdoc />
    /// <remarks>
    /// The key verifies with an <see cref="SlhDsa"/> it keeps for later verifications, imported from the public half it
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

        // The row names no digest, so the service receives the whole signing input and signs it as pure SLH-DSA.
        return RemoteKeySigning.SignAsync(Binding, signingInput, signature, cancellationToken);
    }

    /// <inheritdoc />
    public ValueTask<int> DecryptAsync(
        string algorithm,
        ReadOnlyMemory<byte> ciphertext,
        Memory<byte> plaintext,
        CancellationToken cancellationToken
    ) => throw new InvalidOperationException("An SLH-DSA key does not decrypt.");

    /// <inheritdoc />
    public ValueTask<int> DeriveSharedSecretAsync(
        string algorithm,
        ReadOnlyMemory<byte> peerSubjectPublicKeyInfo,
        Memory<byte> sharedSecret,
        CancellationToken cancellationToken
    ) => throw new InvalidOperationException("An SLH-DSA key does not agree keys.");

    /// <inheritdoc />
    public ValueTask<int> DecapsulateAsync(
        string algorithm,
        ReadOnlyMemory<byte> ciphertext,
        Memory<byte> sharedSecret,
        CancellationToken cancellationToken
    ) => throw new InvalidOperationException("An SLH-DSA key does not decapsulate.");

    /// <inheritdoc />
    protected override void AppendMembers(StringBuilder builder)
    {
        base.AppendMembers(builder);
        builder.Append(", Provider = '").Append(Binding.Reference.Provider).Append('\'');
    }
}
#pragma warning restore SYSLIB5006
