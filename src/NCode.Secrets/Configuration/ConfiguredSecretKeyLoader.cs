// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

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
        var keys = new List<SecretKey>(entries.Count);

        for (var index = 0; index < entries.Count; ++index)
        {
            var entry = entries[index];

            try
            {
                var key = await LoadEntryAsync(entry, cancellationToken);
                keys.Add(key);
            }
            catch (Exception exception) when (exception is not OperationCanceledException)
            {
                // A local failure's text may quote the material it couldn't read (ADR-1598 decision 4).
                var reason = GetReason(exception);
                var innerException = entry.RemoteKey is not null ? exception : null;
                throw new InvalidOperationException(
                    $"The secret key entry {ConfiguredSecretKeysOptions.DefaultSectionName}:{index} with the key id '{entry.KeyId}' is refused: {reason}.",
                    innerException
                );
            }
        }

        return keys;
    }

    /// <summary>
    /// Maps an exception to the fixed reason a refusal names, which never quotes the exception's text.
    /// </summary>
    private static string GetReason(Exception exception) =>
        exception switch
        {
            FileNotFoundException or DirectoryNotFoundException => "its file does not exist",
            IOException or UnauthorizedAccessException => "its file cannot be read",
            RemoteKeyRefusedException => "the remote key resolver refuses it",
            CryptographicException =>
                "its material is not a key the key model reads, or its password is wrong",
            ArgumentException or FormatException or NotSupportedException =>
                "its material is not a key the key model reads",
            _ => "it cannot be loaded",
        };

    /// <summary>
    /// Loads one entry into a secret key from the one source of key material that the entry sets.
    /// </summary>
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
            return await LoadRemoteKeyAsync(metadata, entry.RemoteKey, cancellationToken);

        if (!string.IsNullOrEmpty(entry.PemFile))
            return LoadPemFile(metadata, entry.PemFile, entry.Password);

        if (!string.IsNullOrEmpty(entry.Pkcs12File))
            return LoadPkcs12File(metadata, entry.Pkcs12File, entry.Password);

        if (!string.IsNullOrEmpty(entry.SymmetricKey))
            return LoadSymmetricKey(metadata, entry.SymmetricKey);

        throw new InvalidOperationException("The entry sets no source of key material.");
    }

    /// <summary>
    /// Reads the bytes of a file, resolving a relative path against the application's base directory.
    /// </summary>
    private static byte[] ReadFile(string path)
    {
        var fullPath = Path.GetFullPath(path, AppContext.BaseDirectory);
        return File.ReadAllBytes(fullPath);
    }

    /// <summary>
    /// Creates an asymmetric key from a PEM file, decrypting it when a password is set.
    /// </summary>
    private AsymmetricSecretKey LoadPemFile(KeyMetadata metadata, string path, string? password)
    {
        var bytes = ReadFile(path);
        try
        {
            using var _ = SecureEncoding.UTF8.RentChars(
                bytes,
                isSensitive: true,
                out Span<char> chars
            );

            return string.IsNullOrEmpty(password)
                ? SecretKeyFactory.CreatePem(metadata, chars)
                : SecretKeyFactory.CreateEncryptedPem(metadata, chars, password);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>
    /// Creates an asymmetric key from a PKCS#12 file, opening it with the password when one is set.
    /// </summary>
    private AsymmetricSecretKey LoadPkcs12File(KeyMetadata metadata, string path, string? password)
    {
        var bytes = ReadFile(path);
        try
        {
            return SecretKeyFactory.CreatePkcs12(metadata, bytes, password);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>
    /// Creates a symmetric key from base64url text of its material.
    /// </summary>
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
        return await RemoteKeyResolver.ReadKeyAsync(binding, metadata, cancellationToken);
    }
}
