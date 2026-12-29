// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Fuzz;

/// <summary>
/// Provides the target of the configuration loader: a host that lists one key in configuration and loads it as it
/// starts, from a symmetric key, a PEM file, an encrypted PEM file or a PKCS#12 file that holds the input, or from a
/// remote key entry whose reference and row settings the input holds, through a provider that reaches no service.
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
    /// The source bits' value that makes the rest of the input the entry's remote key settings, as UTF-8 text with one
    /// setting to a line: the reference, the key type, the key size in bits, the curve and the entry's algorithm. An
    /// empty line, or a line past the text's end, leaves its setting out.
    /// </summary>
    public const byte RemoteSource = 4;

    /// <summary>
    /// The source bits: the bits of the input's first byte that choose the source of the entry's key material. A value
    /// that names no source ends the run.
    /// </summary>
    private const int SourceMask = 7;

    /// <summary>
    /// The end of the message of a refusal whose exception the loader doesn't expect.
    /// </summary>
    private const string UnexpectedRefusal = "it cannot be loaded.";

    /// <summary>
    /// The configuration path of the one entry the host lists.
    /// </summary>
    private const string Entry = "SecretProtection:Keys:0:";

    /// <summary>
    /// Gets the settings, under <see cref="Entry"/>, that the lines of a remote source's text set, in order.
    /// </summary>
    private static string[] RemoteSettings { get; } =
    [
        "RemoteKey:Reference",
        "RemoteKey:KeyType",
        "RemoteKey:KeySizeBits",
        "RemoteKey:Curve",
        "Algorithm",
    ];

    /// <summary>
    /// Gets the provider each host registers, which a remote source's reference names.
    /// </summary>
    private static ConfigurationRemoteKeyProvider RemoteKeyProvider { get; } = new();

    /// <summary>
    /// Gets the description of <see cref="RemoteKeyProvider"/> and its rows, which each host registers.
    /// </summary>
    private static ConfigurationRemoteKeyDescriptors RemoteKeyDescriptors { get; } = new();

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
            case RemoteSource:
                if (!FuzzImport.TryDecodeText(material, out var remote))
                    return;
                AddRemoteSettings(settings, remote);
                break;
            default:
                return;
        }

        Start(settings);
    }

    /// <summary>
    /// Sets the remote key settings that the text's lines hold, in the order of <see cref="RemoteSettings"/>, leaving out
    /// the setting of an empty line.
    /// </summary>
    /// <param name="settings">The configuration's settings.</param>
    /// <param name="text">The remote source's text.</param>
    private static void AddRemoteSettings(Dictionary<string, string?> settings, string text)
    {
        var lines = text.Split('\n');
        var count = Math.Min(lines.Length, RemoteSettings.Length);
        for (var index = 0; index < count; ++index)
        {
            if (lines[index].Length > 0)
                settings[Entry + RemoteSettings[index]] = lines[index];
        }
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
        builder.Services.AddSingleton<IRemoteKeyProvider>(RemoteKeyProvider);
        builder.Services.AddSingleton<IRemoteKeyService>(RemoteKeyProvider);
        builder.Services.AddSingleton<IRemoteKeyDescriptorSource>(RemoteKeyDescriptors);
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
