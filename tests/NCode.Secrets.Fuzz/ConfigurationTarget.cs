// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

namespace NCode.Secrets.Fuzz;

/// <summary>
/// Provides the target of the configuration loader: a host that lists one key in configuration and loads it as it
/// starts, from a symmetric key, a PEM file, an encrypted PEM file or a PKCS#12 file that holds the input.
/// </summary>
// See ADR-1667 decision 3: the loader refuses an entry with an InvalidOperationException that gives a fixed reason, and
// names an exception it doesn't expect with the reason "it cannot be loaded", which counts as a finding.
internal static class ConfigurationTarget
{
    /// <summary>
    /// The source bits' value that makes the rest of the input the entry's symmetric key, as UTF-8 text.
    /// </summary>
    public const byte SymmetricSource = 0;

    /// <summary>
    /// The source bits' value that makes the rest of the input the entry's PEM file.
    /// </summary>
    public const byte PemSource = 1;

    /// <summary>
    /// The source bits' value that makes the rest of the input the entry's encrypted PEM file.
    /// </summary>
    public const byte EncryptedPemSource = 2;

    /// <summary>
    /// The source bits' value that makes the rest of the input the entry's PKCS#12 file.
    /// </summary>
    public const byte Pkcs12Source = 3;

    /// <summary>
    /// The source bits: the bits of the input's first byte that choose the source of the entry's key material.
    /// </summary>
    private const int SourceMask = 3;

    /// <summary>
    /// The end of the message of a refusal whose exception the loader doesn't expect.
    /// </summary>
    private const string UnexpectedRefusal = "it cannot be loaded.";

    /// <summary>
    /// The configuration path of the one entry the host lists.
    /// </summary>
    private const string Entry = "SecretProtection:Keys:0:";

    /// <summary>
    /// Gets the folder that holds <see cref="MaterialFile"/>, one per process, which the process deletes as it exits.
    /// </summary>
    private static DirectoryInfo MaterialFolder { get; } = CreateMaterialFolder();

    /// <summary>
    /// Gets the file that holds the input as the entry's PEM or PKCS#12 file.
    /// </summary>
    private static string MaterialFile { get; } = Path.Join(MaterialFolder.FullName, "material");

    /// <summary>
    /// Starts a host whose one configured key the input's first byte chooses the source of, and the rest of the input
    /// holds.
    /// </summary>
    /// <param name="input">The fuzz input.</param>
    public static void Run(ReadOnlySpan<byte> input)
    {
        if (input.IsEmpty)
            return;

        var material = input[1..];
        var settings = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            [Entry + "KeyId"] = FuzzImport.KeyId,
        };
        switch (input[0] & SourceMask)
        {
            case SymmetricSource:
                if (!FuzzImport.TryDecodeText(material, out var text))
                    return;
                settings[Entry + "SymmetricKey"] = text;
                break;
            case PemSource:
                File.WriteAllBytes(MaterialFile, material);
                settings[Entry + "PemFile"] = MaterialFile;
                break;
            case EncryptedPemSource:
                File.WriteAllBytes(MaterialFile, material);
                settings[Entry + "PemFile"] = MaterialFile;
                settings[Entry + "Password"] = FuzzImport.Password;
                break;
            case Pkcs12Source:
                File.WriteAllBytes(MaterialFile, material);
                settings[Entry + "Pkcs12File"] = MaterialFile;
                settings[Entry + "Password"] = FuzzImport.Password;
                break;
        }

        Start(settings);
    }

    /// <summary>
    /// Creates the folder that holds <see cref="MaterialFile"/>, and deletes it, with the file, when the process exits.
    /// </summary>
    /// <returns>The folder.</returns>
    private static DirectoryInfo CreateMaterialFolder()
    {
        var folder = Directory.CreateTempSubdirectory("ncode-secrets-fuzz-");
        AppDomain.CurrentDomain.ProcessExit += (_, _) => folder.Delete(recursive: true);
        return folder;
    }

    /// <summary>
    /// Builds and starts a host whose configuration holds the settings, and ignores a documented refusal.
    /// </summary>
    /// <param name="settings">The configuration's settings.</param>
    private static void Start(Dictionary<string, string?> settings)
    {
        var builder = Host.CreateEmptyApplicationBuilder(settings: null);
        builder.Configuration.AddInMemoryCollection(settings);
        builder.Services.AddSecretsLibrary().AddConfiguredSecretKeys(builder.Configuration);
        using var host = builder.Build();
        try
        {
            host.Start();
        }
        catch (InvalidOperationException exception)
            when (!exception.Message.EndsWith(UnexpectedRefusal, StringComparison.Ordinal))
        {
            // The loader refused the entry with one of its fixed reasons: not a finding.
        }
        catch (OptionsValidationException)
        {
            // The entry's settings failed validation as the host started: not a finding.
        }
    }
}
