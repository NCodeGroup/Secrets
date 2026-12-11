// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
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

    [Fact]
    public void SiteImportPkcs12Sample_Runs()
    {
        var factory = Provider.GetRequiredService<ISecretKeyFactory>();
        var path = Path.Combine(Folder.FullName, "partner-2027.pfx");
        char[] password = ['c', 'o', 'r', 'r', 'e', 'c', 't', '-', 'h', 'o', 'r', 's', 'e'];

        // A certificate authority and the partner's certificate it issued, saved together as a PKCS#12 file.
        using var authorityKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var authorityRequest = new CertificateRequest(
            "CN=Partner CA",
            authorityKey,
            HashAlgorithmName.SHA256
        );
        authorityRequest.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(true, false, 0, true)
        );
        using var authority = authorityRequest.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddYears(2)
        );
        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafRequest = new CertificateRequest(
            "CN=partner-2027",
            leafKey,
            HashAlgorithmName.SHA256
        );
        using var leafPublic = leafRequest.Create(
            authority,
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddYears(1),
            [1, 2, 3, 4]
        );
        using var leaf = leafPublic.CopyWithPrivateKey(leafKey);
        using var authorityPublic = X509CertificateLoader.LoadCertificate(authority.RawData);
        var file = new X509Certificate2Collection { authorityPublic, leaf }.Export(
            X509ContentType.Pkcs12,
            new string(password)
        );
        Assert.NotNull(file);
        File.WriteAllBytes(path, file);

        // begin-snippet: SiteImportPkcs12
        var pfx = File.ReadAllBytes(path);
        var partnerKey = factory.CreatePkcs12(
            new KeyMetadata { KeyId = "partner-2027", Use = "sig" },
            pfx,
            password
        );

        // Clear the password once the key is imported, as for an encrypted PEM.
        Array.Clear(password);
        // end-snippet

        Assert.IsAssignableFrom<EccSecretKey>(partnerKey);
        Assert.True(partnerKey.HasPrivateKey);
        Assert.Equal(leaf.RawData, partnerKey.CertificateRawData?.ToArray());
        var issuer = Assert.Single(partnerKey.IssuerCertificatesRawData);
        Assert.Equal(authority.RawData, issuer.ToArray());
        Assert.Equal("partner-2027", partnerKey.KeyId);
        Assert.Equal(new DateTimeOffset(leaf.NotAfter), partnerKey.Metadata.ExpiresWhen);
    }

    [Fact]
    public void SiteImportCertificateSample_Runs()
    {
        var factory = Provider.GetRequiredService<ISecretKeyFactory>();
        var path = Path.Combine(Folder.FullName, "partner-2027.cer");
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=partner-2027",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        using var issued = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddYears(1)
        );
        File.WriteAllBytes(path, issued.Export(X509ContentType.Cert));

        // begin-snippet: SiteImportCertificate
        using var certificate = X509CertificateLoader.LoadCertificateFromFile(path);
        var partnerKey = factory.Create(new KeyMetadata { Use = "sig" }, certificate);
        // end-snippet

        Assert.IsAssignableFrom<RsaSecretKey>(partnerKey);
        Assert.False(partnerKey.HasPrivateKey);
        Assert.True(partnerKey.HasCertificate);
        Assert.Equal(certificate.Thumbprint, partnerKey.KeyId);
        Assert.Equal(new DateTimeOffset(certificate.NotAfter), partnerKey.Metadata.ExpiresWhen);
    }
}
