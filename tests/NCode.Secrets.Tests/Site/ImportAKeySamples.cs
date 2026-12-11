// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Secrets.Site;

// The samples of docs/site/guides/import-a-key.mdx.
public sealed class ImportAKeySamples : IAsyncLifetime
{
    private DirectoryInfo Folder { get; } = Directory.CreateTempSubdirectory("ncode-secrets-site-");

    private ServiceProvider Provider { get; } = SiteSamples.CreateServiceProvider();

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync()
    {
        await Provider.DisposeAsync();
        Folder.Delete(recursive: true);
    }

    [Fact]
    public void SiteImportPemSample_Runs()
    {
        var factory = Provider.GetRequiredService<ISecretKeyFactory>();
        var path = Path.Combine(Folder.FullName, "partner-2027.pem");
        using var rsa = RSA.Create(2048);
        var privateKeyPem = rsa.ExportPkcs8PrivateKeyPem();
        File.WriteAllText(path, privateKeyPem, SecureEncoding.UTF8);

        // begin-snippet: SiteImportPem
        var pem = File.ReadAllText(path, SecureEncoding.UTF8);
        var partnerKey = factory.CreatePem(
            new KeyMetadata { KeyId = "partner-2027", Use = "sig" },
            pem
        );
        // end-snippet

        Assert.IsAssignableFrom<RsaSecretKey>(partnerKey);
        Assert.True(partnerKey.HasPrivateKey);
    }

    [Fact]
    public void SiteImportEncryptedPemSample_Runs()
    {
        var factory = Provider.GetRequiredService<ISecretKeyFactory>();
        char[] password = ['c', 'o', 'r', 'r', 'e', 'c', 't', '-', 'h', 'o', 'r', 's', 'e'];
        var pbe = new PbeParameters(
            PbeEncryptionAlgorithm.Aes256Cbc,
            HashAlgorithmName.SHA256,
            100_000
        );
        using var rsa = RSA.Create(2048);
        var encryptedPem = rsa.ExportEncryptedPkcs8PrivateKeyPem(password, pbe);

        // begin-snippet: SiteImportEncryptedPem
        var partnerKey = factory.CreateEncryptedPem(
            new KeyMetadata { KeyId = "partner-2027", Use = "sig" },
            encryptedPem,
            password
        );

        // Clear the password once the key is imported: a char[] can be cleared, a string can't.
        Array.Clear(password);
        // end-snippet

        Assert.IsAssignableFrom<RsaSecretKey>(partnerKey);
        Assert.True(partnerKey.HasPrivateKey);
    }
}
