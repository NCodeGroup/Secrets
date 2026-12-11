// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Collections.Immutable;
using System.Security.Cryptography;
using NCode.Buffers;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Configuration;

/// <summary>
/// Loads the configured key entries into secret keys: a PEM or PKCS#12 file, base64url symmetric material, or a remote
/// key that <see cref="IRemoteKeyResolver"/> reads. A refused entry fails the whole load with an exception that names
/// the entry and its key id, and never quotes the entry's material or password.
/// </summary>
// See ADR-1598 decisions 2 and 4.
internal sealed class ConfiguredSecretKeyLoader(
    ISecretKeyFactory secretKeyFactory,
    IRemoteKeyResolver remoteKeyResolver
)
{
    /// <summary>
    /// Gets the factory that creates the keys of local material.
    /// </summary>
    private ISecretKeyFactory SecretKeyFactory { get; } = secretKeyFactory;

    /// <summary>
    /// Gets the resolver that reads the keys that a key management service holds.
    /// </summary>
    private IRemoteKeyResolver RemoteKeyResolver { get; } = remoteKeyResolver;

    /// <summary>
    /// Loads each entry, in order, into a secret key.
    /// </summary>
    /// <param name="entries">The configured key entries.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The keys, in the order of the entries.</returns>
    /// <exception cref="InvalidOperationException">An entry is refused.</exception>
    public async ValueTask<IReadOnlyList<SecretKey>> LoadAsync(
        IReadOnlyList<ConfiguredSecretKeyOptions> entries,
        CancellationToken cancellationToken
    )
    {
        var keys = ImmutableArray.CreateBuilder<SecretKey>(entries.Count);

        for (var index = 0; index < entries.Count; ++index)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var entry = entries[index];

            try
            {
                var key = await LoadEntryAsync(entry, cancellationToken).ConfigureAwait(false);
                keys.Add(key);
            }
            catch (Exception exception)
                when (exception is not OperationCanceledException
                    || !cancellationToken.IsCancellationRequested
                )
            {
                // Only the caller's own cancellation passes through: a callee's timeout refuses the entry.
                // A local failure's text may quote the material it couldn't read (ADR-1598 decision 4).
                var reason = GetReason(exception);
                var innerException = entry.RemoteKey is not null ? exception : null;
                throw new InvalidOperationException(
                    $"The secret key entry {ConfiguredSecretKeysOptions.DefaultSectionName}:{index} with the key id '{entry.KeyId}' is refused: {reason}.",
                    innerException
                );
            }
        }

        return keys.MoveToImmutable();
    }

    /// <summary>
    /// Maps an exception to the fixed reason a refusal names, which never quotes the exception's text.
    /// </summary>
    /// <param name="exception">The exception that refused the entry.</param>
    /// <returns>The reason the refusal names.</returns>
    private static string GetReason(Exception exception) =>
        exception switch
        {
            FileNotFoundException or DirectoryNotFoundException => "its file does not exist",
            IOException or UnauthorizedAccessException => "its file cannot be read",
            RemoteKeyRefusedException => "the remote key resolver refuses it",
            OperationCanceledException => "its read was cancelled or timed out",
            CryptographicException =>
                "its material is not a key the key model reads, or its password is wrong",
            ArgumentException or FormatException or NotSupportedException =>
                "its material is not a key the key model reads",
            _ => "it cannot be loaded",
        };

    /// <summary>
    /// Loads one entry into a secret key from the one source of key material that the entry sets.
    /// </summary>
    /// <param name="entry">The configured key entry.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The entry's key.</returns>
    private async ValueTask<SecretKey> LoadEntryAsync(
        ConfiguredSecretKeyOptions entry,
        CancellationToken cancellationToken
    )
    {
        var metadata = new KeyMetadata
        {
            KeyId = entry.KeyId,
            Use = entry.Use,
            Algorithm = entry.Algorithm,
            ActivatesWhen = entry.ActivatesWhen,
            RetiresWhen = entry.RetiresWhen,
            ExpiresWhen = entry.ExpiresWhen,
        };

        if (entry.RemoteKey is not null)
            return await LoadRemoteKeyAsync(metadata, entry.RemoteKey, cancellationToken)
                .ConfigureAwait(false);

        if (!string.IsNullOrEmpty(entry.PemFile))
            return LoadPemFile(metadata, entry.PemFile, entry.Password);

        if (!string.IsNullOrEmpty(entry.Pkcs12File))
            return LoadPkcs12File(metadata, entry.Pkcs12File, entry.Password);

        if (!string.IsNullOrEmpty(entry.SymmetricKey))
            return LoadSymmetricKey(metadata, entry.SymmetricKey);

        throw new InvalidOperationException("The entry sets no source of key material.");
    }

    /// <summary>
    /// Reads the bytes of a file into a buffer rented as sensitive, resolving a relative path against the application's
    /// base directory.
    /// </summary>
    /// <param name="path">The file's path, absolute or relative to the application's base directory.</param>
    /// <param name="bytes">When this method returns, the file's bytes, in the rented buffer.</param>
    /// <returns>The owner of the rented buffer, which clears it when disposed.</returns>
    private static IMemoryOwner<byte> ReadFile(string path, out Span<byte> bytes)
    {
        var fullPath = Path.GetFullPath(path, AppContext.BaseDirectory);

        // No buffer of its own: every byte of the file goes straight into the sensitive buffer.
        using var stream = new FileStream(
            fullPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize: 0
        );

        var length = checked((int)stream.Length);
        var owner = BufferFactory.Rent(length, isSensitive: true, out bytes);
        try
        {
            stream.ReadExactly(bytes);
            return owner;
        }
        catch
        {
            owner.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Creates an asymmetric key from a PEM file, decrypting it when a password is set.
    /// </summary>
    /// <param name="metadata">The key's metadata.</param>
    /// <param name="path">The PEM file's path.</param>
    /// <param name="password">The password of an encrypted PEM file, or <see langword="null"/>.</param>
    /// <returns>The file's key.</returns>
    private AsymmetricSecretKey LoadPemFile(KeyMetadata metadata, string path, string? password)
    {
        using var bytesOwner = ReadFile(path, out Span<byte> bytes);
        using var charsOwner = SecureEncoding.UTF8.RentChars(
            bytes,
            isSensitive: true,
            out Span<char> chars
        );

        return string.IsNullOrEmpty(password)
            ? SecretKeyFactory.CreatePem(metadata, chars)
            : SecretKeyFactory.CreateEncryptedPem(metadata, chars, password);
    }

    /// <summary>
    /// Creates an asymmetric key from a PKCS#12 file, opening it with the password when one is set.
    /// </summary>
    /// <param name="metadata">The key's metadata.</param>
    /// <param name="path">The PKCS#12 file's path.</param>
    /// <param name="password">The file's password, or <see langword="null"/>.</param>
    /// <returns>The file's key.</returns>
    private AsymmetricSecretKey LoadPkcs12File(KeyMetadata metadata, string path, string? password)
    {
        using var bytesOwner = ReadFile(path, out Span<byte> bytes);
        return SecretKeyFactory.CreatePkcs12(metadata, bytes, password);
    }

    /// <summary>
    /// Creates a symmetric key from base64url text of its material.
    /// </summary>
    /// <param name="metadata">The key's metadata.</param>
    /// <param name="symmetricKey">The key's material as base64url without padding.</param>
    /// <returns>The symmetric key.</returns>
    private SymmetricSecretKey LoadSymmetricKey(KeyMetadata metadata, string symmetricKey)
    {
        using var _ = BinaryTextEncoding.RentDecoded(
            symmetricKey,
            BinaryTextFormat.Base64UrlStrict,
            isSensitive: true,
            out Span<byte> bytes
        );
        return SecretKeyFactory.CreateSymmetric(metadata, bytes);
    }

    /// <summary>
    /// Reads a key that a key management service holds, through the resolver that serves the reference's provider.
    /// </summary>
    /// <param name="metadata">The key's metadata.</param>
    /// <param name="remoteKey">The entry's remote key reference and the values that choose its row.</param>
    /// <param name="cancellationToken">The token to monitor for cancellation requests.</param>
    /// <returns>The remote key.</returns>
    private async ValueTask<SecretKey> LoadRemoteKeyAsync(
        KeyMetadata metadata,
        ConfiguredRemoteKeyOptions remoteKey,
        CancellationToken cancellationToken
    )
    {
        if (!RemoteKeyReference.TryParse(remoteKey.Reference, out var reference))
            throw new RemoteKeyRefusedException("The remote key reference is not valid.");

        var selector = new RemoteKeyAlgorithmSelector
        {
            Provider = reference.Provider,
            Algorithm = metadata.Algorithm ?? string.Empty,
            SecretType = remoteKey.KeyType ?? string.Empty,
            KeySizeBits = remoteKey.KeySizeBits,
            Curve = remoteKey.Curve,
        };

        var resolution = RemoteKeyResolver.Resolve(selector);
        var binding = resolution.Bind(reference.KeyId);
        return await RemoteKeyResolver
            .ReadKeyAsync(binding, metadata, cancellationToken)
            .ConfigureAwait(false);
    }
}
