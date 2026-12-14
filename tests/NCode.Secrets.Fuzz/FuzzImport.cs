// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text.Unicode;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Fuzz;

/// <summary>
/// Provides the services, the metadata and the password every target imports with, and runs one import, letting
/// through only an exception that the import's documentation doesn't name.
/// </summary>
// See ADR-1667 decision 3: the documented failures are a CryptographicException, a NotSupportedException, its
// PlatformNotSupportedException included, and an ArgumentException of that exact type.
internal static class FuzzImport
{
    /// <summary>
    /// The password of every encrypted input, which the seed corpus encrypts its keys with.
    /// </summary>
    public const string Password = "fuzz-password";

    /// <summary>
    /// The identifier of every key a target imports or configures.
    /// </summary>
    public const string KeyId = "fuzz-key";

    /// <summary>
    /// Gets the services of <c>AddSecretsLibrary()</c>, which the targets import through.
    /// </summary>
    private static ServiceProvider Services { get; } = CreateServices();

    /// <summary>
    /// Gets the key factory of <c>AddSecretsLibrary()</c>.
    /// </summary>
    public static ISecretKeyFactory KeyFactory { get; } =
        Services.GetRequiredService<ISecretKeyFactory>();

    /// <summary>
    /// Gets the descriptors of the asymmetric key types that <c>AddSecretsLibrary()</c> registers.
    /// </summary>
    public static IReadOnlyList<AsymmetricSecretKeyTypeDescriptor> AsymmetricKeyTypes { get; } =
    [
        .. Services
            .GetRequiredService<ISecretKeyTypeCatalog>()
            .Descriptors.OfType<AsymmetricSecretKeyTypeDescriptor>(),
    ];

    /// <summary>
    /// Gets the descriptor of the symmetric key type that <c>AddSecretsLibrary()</c> registers.
    /// </summary>
    public static ISecretKeyTypeDescriptor SymmetricKeyType { get; } =
        Services
            .GetRequiredService<ISecretKeyTypeCatalog>()
            .Descriptors.Single(x => x.KeyType == SecretKeyTypes.Symmetric);

    /// <summary>
    /// Gets the metadata of every key a target imports.
    /// </summary>
    public static KeyMetadata Metadata { get; } = new() { KeyId = KeyId };

    /// <summary>
    /// Runs one import and ignores the documented failure that refuses its input.
    /// </summary>
    /// <param name="import">The import, which returns the key it creates.</param>
    public static void Attempt(Func<SecretKey> import)
    {
        try
        {
            import();
        }
        catch (Exception exception) when (IsDocumented(exception))
        {
            // The import refused the input as its documentation says it does: not a finding.
        }
    }

    /// <summary>
    /// Gets whether an import's documentation names the exception as the way it refuses its input.
    /// </summary>
    /// <param name="exception">The exception the import threw.</param>
    /// <returns><see langword="true"/> for a documented failure; otherwise, <see langword="false"/>.</returns>
    public static bool IsDocumented(Exception exception) =>
        exception is CryptographicException or NotSupportedException
        || exception.GetType() == typeof(ArgumentException);

    /// <summary>
    /// Decodes the input as UTF-8 text, as the PEM and text imports read it.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    /// <param name="text">When this method returns <see langword="true"/>, the decoded text.</param>
    /// <returns><see langword="true"/> when the input is valid UTF-8; otherwise, <see langword="false"/>.</returns>
    public static bool TryDecodeText(ReadOnlySpan<byte> input, [NotNullWhen(true)] out string? text)
    {
        if (!Utf8.IsValid(input))
        {
            text = null;
            return false;
        }

        text = SecureEncoding.UTF8.GetString(input);
        return true;
    }

    /// <summary>
    /// Creates the services of <c>AddSecretsLibrary()</c>.
    /// </summary>
    /// <returns>The service provider.</returns>
    private static ServiceProvider CreateServices()
    {
        var services = new ServiceCollection();
        services.AddSecretsLibrary();
        return services.BuildServiceProvider();
    }
}
