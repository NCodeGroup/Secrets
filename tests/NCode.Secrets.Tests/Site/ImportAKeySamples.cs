// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;

namespace NCode.Secrets.Tests.Site;

// The samples of docs/site/guides/import-a-key.mdx.
public sealed class ImportAKeySamples : IAsyncLifetime
{
    private DirectoryInfo Folder { get; } = Directory.CreateTempSubdirectory("ncode-secrets-site-");

    private ServiceProvider Provider { get; } = SiteSamples.CreateServiceProvider();

    public ValueTask InitializeAsync() => ValueTask.CompletedTask;

    public async ValueTask DisposeAsync()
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
        var notBefore = new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var notAfter = notBefore.AddYears(1);
        var authorityNotAfter = notBefore.AddYears(2);

        // A certificate authority and the partner's certificate it issued, saved together as a PKCS#12 file.
        using var authorityKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var authorityRequest = new CertificateRequest(
            "CN=Partner CA",
            authorityKey,
            HashAlgorithmName.SHA256
        );
        var authorityConstraints = new X509BasicConstraintsExtension(true, false, 0, true);
        authorityRequest.CertificateExtensions.Add(authorityConstraints);
        using var authority = authorityRequest.CreateSelfSigned(notBefore, authorityNotAfter);
        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafRequest = new CertificateRequest(
            "CN=partner-2027",
            leafKey,
            HashAlgorithmName.SHA256
        );
        using var leafPublic = leafRequest.Create(authority, notBefore, notAfter, [1, 2, 3, 4]);
        using var leaf = leafPublic.CopyWithPrivateKey(leafKey);
        using var authorityPublic = X509CertificateLoader.LoadCertificate(authority.RawData);
        var certificates = new X509Certificate2Collection { authorityPublic, leaf };
        var exportPassword = new string(password);
        var file = certificates.Export(X509ContentType.Pkcs12, exportPassword);
        Assert.NotNull(file);
        File.WriteAllBytes(path, file);

        // begin-snippet: SiteImportPkcs12
        var pfx = File.ReadAllBytes(path);
        var metadata = new KeyMetadata { KeyId = "partner-2027", Use = "sig" };
        var partnerKey = factory.CreatePkcs12(metadata, pfx, password);

        // Clear the password once the key is imported, as for an encrypted PEM.
        Array.Clear(password);
        // end-snippet

        Assert.IsAssignableFrom<EccSecretKey>(partnerKey);
        Assert.True(partnerKey.HasPrivateKey);
        var certificateRawData = partnerKey.CertificateRawData?.ToArray();
        Assert.Equal(leaf.RawData, certificateRawData);
        var issuer = Assert.Single(partnerKey.IssuerCertificatesRawData);
        var issuerRawData = issuer.ToArray();
        Assert.Equal(authority.RawData, issuerRawData);
        Assert.Equal("partner-2027", partnerKey.KeyId);
        Assert.Equal(notAfter, partnerKey.Metadata.ExpiresWhen);
    }

    [Fact]
    public void SiteImportCertificateSample_Runs()
    {
        var factory = Provider.GetRequiredService<ISecretKeyFactory>();
        var path = Path.Combine(Folder.FullName, "partner-2027.cer");
        var notBefore = new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var notAfter = notBefore.AddYears(1);
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=partner-2027",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        using var issued = request.CreateSelfSigned(notBefore, notAfter);
        File.WriteAllBytes(path, issued.RawData);

        // begin-snippet: SiteImportCertificate
        using var certificate = X509CertificateLoader.LoadCertificateFromFile(path);
        var metadata = new KeyMetadata { Use = "sig" };
        var partnerKey = factory.Create(metadata, certificate);
        // end-snippet

        Assert.IsAssignableFrom<RsaSecretKey>(partnerKey);
        Assert.False(partnerKey.HasPrivateKey);
        Assert.True(partnerKey.HasCertificate);
        Assert.Equal(certificate.Thumbprint, partnerKey.KeyId);
        Assert.Equal(notAfter, partnerKey.Metadata.ExpiresWhen);
    }
}
