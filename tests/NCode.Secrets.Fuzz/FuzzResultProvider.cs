// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Fuzz;

/// <summary>
/// The provider of the remote result target's keys, which answers each signature, decryption and decapsulation at once
/// with the result and the length the target sets, as a service that returns any response would.
/// </summary>
// See ADR-1724 decision 1.
internal sealed class FuzzResultProvider
    : IRemoteKeyProvider,
        IRemotePublicKeyReader,
        IRemoteKeySigner,
        IRemoteKeyDecryptor,
        IRemoteKeyDecapsulator
{
    /// <summary>
    /// The provider's name, which the remote result target's mapping rows and references name.
    /// </summary>
    public const string ProviderName = "fuzz-result";

    /// <summary>
    /// The message of each operation the provider refuses.
    /// </summary>
    private const string NotAnswered = "The fuzz harness answers no other operation.";

    /// <summary>
    /// Gets or sets the bytes the provider writes as its next result, as many as fit the buffer.
    /// </summary>
    public ReadOnlyMemory<byte> Result { get; set; }

    /// <summary>
    /// Gets or sets the length the provider reports for its next result, whatever it wrote.
    /// </summary>
    public int ReportedLength { get; set; }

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
    public ValueTask<RemoteKeyCreationResult> CreateKeyAsync(
        RemoteKeyCreationRequest request,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException(NotAnswered);

    /// <inheritdoc />
    /// <exception cref="InvalidOperationException">Always; the fuzz harness never reads a public key.</exception>
    public ValueTask GetPublicKeyAsync(
        RemotePublicKeyRequest request,
        IBufferWriter<byte> subjectPublicKeyInfo,
        CancellationToken cancellationToken
    ) => throw new InvalidOperationException(NotAnswered);

    /// <inheritdoc />
    public ValueTask<int> SignAsync(
        RemoteSignatureRequest request,
        Memory<byte> signature,
        CancellationToken cancellationToken
    ) => ValueTask.FromResult(Answer(signature));

    /// <inheritdoc />
    public ValueTask<int> DecryptAsync(
        RemoteDecryptionRequest request,
        Memory<byte> plaintext,
        CancellationToken cancellationToken
    ) => ValueTask.FromResult(Answer(plaintext));

    /// <inheritdoc />
    public ValueTask<int> DeriveSharedSecretAsync(
        RemoteKeyAgreementRequest request,
        Memory<byte> sharedSecret,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException(NotAnswered);

    /// <inheritdoc />
    public ValueTask<int> DecapsulateAsync(
        RemoteDecapsulationRequest request,
        Memory<byte> sharedSecret,
        CancellationToken cancellationToken
    ) => ValueTask.FromResult(Answer(sharedSecret));

    /// <inheritdoc />
    public ValueTask DestroyKeyAsync(string keyId, CancellationToken cancellationToken) =>
        throw new NotSupportedException(NotAnswered);

    /// <inheritdoc />
    public ValueTask RetagKeyAsync(
        string keyId,
        string deployment,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException(NotAnswered);

    /// <inheritdoc />
    public bool IsInLocation(string keyId) => false;

    /// <inheritdoc />
    public IAsyncEnumerable<RemoteKeyListing> ListKeysAsync(
        RemoteKeyListRequest request,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException(NotAnswered);

    /// <summary>
    /// Writes as much of <see cref="Result"/> as fits the buffer.
    /// </summary>
    /// <param name="destination">The buffer the key gave the provider.</param>
    /// <returns><see cref="ReportedLength"/>.</returns>
    private int Answer(Memory<byte> destination)
    {
        var length = Math.Min(Result.Length, destination.Length);
        Result.Span[..length].CopyTo(destination.Span);
        return ReportedLength;
    }
}
