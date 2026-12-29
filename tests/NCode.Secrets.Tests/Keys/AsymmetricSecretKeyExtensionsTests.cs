// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Tests.Keys;

// See ADR-1595 decision 4.
public class AsymmetricSecretKeyExtensionsTests : BaseTests
{
    private static byte[] Data { get; } = [1, 2, 3, 4];

    #region TryComputeSubjectPublicKeyInfoHash Tests

    [Fact]
    public void TryComputeSubjectPublicKeyInfoHash_WhenSha256_WritesTheHashOfTheSubjectPublicKeyInfo()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var factory = CreateFactory();
        var key = factory.CreateEcc(new KeyMetadata(), ecdsa);
        var subjectPublicKeyInfo = ecdsa.ExportSubjectPublicKeyInfo();
        var expected = SHA256.HashData(subjectPublicKeyInfo);
        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];

        var written = key.TryComputeSubjectPublicKeyInfoHash(
            HashAlgorithmName.SHA256,
            hash,
            out var bytesWritten
        );

        Assert.True(written);
        Assert.Equal(SHA256.HashSizeInBytes, bytesWritten);
        var actual = hash.ToArray();
        Assert.Equal(expected, actual);
    }

    [Fact]
    public void TryComputeSubjectPublicKeyInfoHash_WhenPrivateKeyAndItsPublicHalf_WritesTheSameHash()
    {
        using var rsa = RSA.Create(2048);
        var factory = CreateFactory();
        var privateKey = factory.CreateRsa(new KeyMetadata(), rsa);
        var publicKey = factory.CreateRsaPublicKey(new KeyMetadata(), rsa);
        var privateHash = new byte[SHA384.HashSizeInBytes];
        var publicHash = new byte[SHA384.HashSizeInBytes];

        privateKey.TryComputeSubjectPublicKeyInfoHash(HashAlgorithmName.SHA384, privateHash, out _);
        publicKey.TryComputeSubjectPublicKeyInfoHash(HashAlgorithmName.SHA384, publicHash, out _);

        Assert.Equal(privateHash, publicHash);
    }

    [Fact]
    public void TryComputeSubjectPublicKeyInfoHash_WhenDestinationIsTooSmall_ReturnsFalse()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var factory = CreateFactory();
        var key = factory.CreateEccPublicKey(new KeyMetadata(), ecdsa);
        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes - 1];

        var written = key.TryComputeSubjectPublicKeyInfoHash(
            HashAlgorithmName.SHA256,
            hash,
            out var bytesWritten
        );

        Assert.False(written);
        Assert.Equal(0, bytesWritten);
    }

    [Fact]
    public void TryComputeSubjectPublicKeyInfoHash_WhenKeyIsNull_Throws()
    {
        AsymmetricSecretKey key = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            key.TryComputeSubjectPublicKeyInfoHash(HashAlgorithmName.SHA256, [], out _)
        );

        Assert.Equal("secretKey", exception.ParamName);
    }

    #endregion

    #region HasSamePublicKey Tests

    [Fact]
    public void HasSamePublicKey_WhenPrivateKeyAndItsPublicHalf_ReturnsTrue()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var factory = CreateFactory();
        var privateKey = factory.CreateEcc(new KeyMetadata(), ecdsa);
        var publicKey = factory.CreateEccPublicKey(new KeyMetadata(), ecdsa);

        var same = privateKey.HasSamePublicKey(publicKey);

        Assert.True(same);
    }

    [Fact]
    public void HasSamePublicKey_WhenKeysDiffer_ReturnsFalse()
    {
        using var first = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var second = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var factory = CreateFactory();
        var firstKey = factory.CreateEcc(new KeyMetadata(), first);
        var secondKey = factory.CreateEcc(new KeyMetadata(), second);

        var same = firstKey.HasSamePublicKey(secondKey);

        Assert.False(same);
    }

    [Fact]
    public void HasSamePublicKey_WhenKeyIsNull_Throws()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var factory = CreateFactory();
        var other = factory.CreateEccPublicKey(new KeyMetadata(), ecdsa);
        AsymmetricSecretKey key = null!;

        var exception = Assert.Throws<ArgumentNullException>(() => key.HasSamePublicKey(other));

        Assert.Equal("secretKey", exception.ParamName);
    }

    [Fact]
    public void HasSamePublicKey_WhenOtherIsNull_Throws()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var factory = CreateFactory();
        var key = factory.CreateEcc(new KeyMetadata(), ecdsa);

        var exception = Assert.Throws<ArgumentNullException>(() => key.HasSamePublicKey(null!));

        Assert.Equal("other", exception.ParamName);
    }

    #endregion

    #region ExportCertificateWithPrivateKey Tests

    [Fact]
    public void ExportCertificateWithPrivateKey_WhenRsa_BindsTheKeysPrivateHalf()
    {
        using var rsa = RSA.Create(2048);
        using var certificate = CreateSelfSignedCertificate(
            new CertificateRequest(
                "CN=test",
                rsa,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pss
            )
        );
        var key = CreateFactory().CreateRsa(new KeyMetadata(), rsa, certificate);

        using var exported = key.ExportCertificateWithPrivateKey();

        Assert.True(exported.HasPrivateKey);
        Assert.Equal(certificate.RawData, exported.RawData);
        using var privateKey = exported.GetRSAPrivateKey();
        Assert.NotNull(privateKey);
        var signature = privateKey.SignData(
            Data,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pss
        );
        Assert.True(
            rsa.VerifyData(Data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss)
        );
    }

    [Fact]
    public void ExportCertificateWithPrivateKey_WhenEcc_BindsTheKeysPrivateHalf()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = CreateSelfSignedCertificate(
            new CertificateRequest("CN=test", ecdsa, HashAlgorithmName.SHA256)
        );
        var key = CreateFactory().CreateEcc(new KeyMetadata(), ecdsa, certificate);

        using var exported = key.ExportCertificateWithPrivateKey();

        Assert.True(exported.HasPrivateKey);
        using var privateKey = exported.GetECDsaPrivateKey();
        Assert.NotNull(privateKey);
        var signature = privateKey.SignData(Data, HashAlgorithmName.SHA256);
        Assert.True(ecdsa.VerifyData(Data, signature, HashAlgorithmName.SHA256));
    }

    // .NET reads a certificate whose key usage is key agreement alone only as an ECDH key, so the binding pairs the
    // key through ECDiffieHellman (#265).
    [Fact]
    public void ExportCertificateWithPrivateKey_WhenEccKeyAgreementCertificate_BindsTheKeysPrivateHalf()
    {
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = KeyAgreementCertificates.Create(ecdh);
        var key = CreateFactory().CreateEcc(new KeyMetadata(), ecdh, certificate);
        using var peer = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);

        using var exported = key.ExportCertificateWithPrivateKey();

        Assert.True(exported.HasPrivateKey);
        Assert.Equal(certificate.RawData, exported.RawData);
        using var privateKey = exported.GetECDiffieHellmanPrivateKey();
        Assert.NotNull(privateKey);
        Assert.Equal(
            ecdh.DeriveRawSecretAgreement(peer.PublicKey),
            privateKey.DeriveRawSecretAgreement(peer.PublicKey)
        );
    }

    // .NET 10's ML-DSA certificate members are [Experimental] (SYSLIB5006), as ADR-1620 records; the suppression spans
    // this test and ends after it.
#pragma warning disable SYSLIB5006
    [Fact]
    public void ExportCertificateWithPrivateKey_WhenMlDsa_BindsTheKeysPrivateHalf()
    {
        Assert.SkipUnless(MLDsa.IsSupported, PostQuantumSkipReasons.MLDsaMissing);

        using var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);
        using var certificate = CreateSelfSignedCertificate(
            new CertificateRequest("CN=test", mlDsa)
        );
        var key = CreateFactory().CreateAkp(new KeyMetadata(), mlDsa, certificate);

        using var exported = key.ExportCertificateWithPrivateKey();

        Assert.True(exported.HasPrivateKey);
        using var privateKey = exported.GetMLDsaPrivateKey();
        Assert.NotNull(privateKey);
        var signature = privateKey.SignData(Data);
        Assert.True(mlDsa.VerifyData(Data, signature));
    }

    [Fact]
    public void ExportCertificateWithPrivateKey_WhenSlhDsa_BindsTheKeysPrivateHalf()
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        using var slhDsa = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128f);
        using var certificate = CreateSelfSignedCertificate(
            new CertificateRequest("CN=test", slhDsa)
        );
        var key = CreateFactory().CreateSlhDsa(new KeyMetadata(), slhDsa, certificate);

        using var exported = ExportCertificateWithPrivateKeyOrSkip(
            key,
            PostQuantumSkipReasons.SlhDsaCertificateBindingMissing
        );

        Assert.True(exported.HasPrivateKey);
        using var privateKey = exported.GetSlhDsaPrivateKey();
        Assert.NotNull(privateKey);
        var signature = privateKey.SignData(Data);
        Assert.True(slhDsa.VerifyData(Data, signature));
    }

    // .NET 10 can't bind a composite ML-DSA key's private half to a certificate, so the binding refuses it as a family
    // it doesn't know; the certificate's issuer is an ECDSA key because .NET 10 can't sign one with a composite key.
    [Fact]
    public void ExportCertificateWithPrivateKey_WhenCompositeMlDsa_Throws()
    {
        var algorithm = CompositeMLDsaAlgorithm.MLDsa44WithECDsaP256;
        Assert.SkipUnless(
            CompositeMLDsa.IsAlgorithmSupported(algorithm),
            PostQuantumSkipReasons.CompositeMLDsaCombinationMissing
        );

        using var compositeMLDsa = CompositeMLDsa.GenerateKey(algorithm);
        using var issuerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = CreateIssuedCertificate(new PublicKey(compositeMLDsa), issuerKey);
        var key = CreateFactory()
            .CreateCompositeMlDsa(new KeyMetadata(), compositeMLDsa, certificate);

        var exception = Assert.Throws<NotSupportedException>(() =>
            key.ExportCertificateWithPrivateKey()
        );

        Assert.Equal(
            "A key of the type 'composite-ml-dsa' has no certificate binding.",
            exception.Message
        );
    }

    // An ML-KEM key can't sign its own certificate, so an ECDSA key issues it; the bound key decapsulates what the
    // key's public half encapsulates.
    [Fact]
    public void ExportCertificateWithPrivateKey_WhenMlKem_BindsTheKeysPrivateHalf()
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        using var mlKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        using var issuerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = CreateIssuedCertificate(new PublicKey(mlKem), issuerKey);
        var key = CreateFactory().CreateMlKem(new KeyMetadata(), mlKem, certificate);

        using var exported = ExportCertificateWithPrivateKeyOrSkip(
            key,
            PostQuantumSkipReasons.MLKemCertificateBindingMissing
        );

        Assert.True(exported.HasPrivateKey);
        using var privateKey = exported.GetMLKemPrivateKey();
        Assert.NotNull(privateKey);
        mlKem.Encapsulate(out var ciphertext, out var sharedSecret);
        var decapsulated = privateKey.Decapsulate(ciphertext);
        Assert.Equal(sharedSecret, decapsulated);
    }
#pragma warning restore SYSLIB5006

    [Fact]
    public void ExportCertificateWithPrivateKey_WhenTheKeysFamilyHasNoCertificateBinding_Throws()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = CreateSelfSignedCertificate(
            new CertificateRequest("CN=test", ecdsa, HashAlgorithmName.SHA256)
        );
        var key = new UnboundFamilySecretKey(certificate.RawData);

        var exception = Assert.Throws<NotSupportedException>(() =>
            key.ExportCertificateWithPrivateKey()
        );

        Assert.Equal("A key of the type 'unbound' has no certificate binding.", exception.Message);
    }

    [Fact]
    public void ExportCertificateWithPrivateKey_WhenTheCertificateHoldsAnotherPublicKey_Throws()
    {
        using var rsa = RSA.Create(2048);
        using var other = RSA.Create(2048);
        using var certificate = CreateSelfSignedCertificate(
            new CertificateRequest(
                "CN=test",
                other,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pss
            )
        );
        var protectedPkcs8PrivateKey = SecretKeyMaterialProtector.Protect(
            rsa.ExportPkcs8PrivateKey()
        );
        var key = new DefaultRsaSecretKey(
            SecretKeyMaterialProtector,
            new KeyMetadata(),
            modulusSizeBits: 2048,
            protectedPkcs8PrivateKey: protectedPkcs8PrivateKey,
            certificateRawData: certificate.RawData,
            issuerCertificatesRawData: null
        );

        var exception = Assert.Throws<InvalidOperationException>(() =>
            key.ExportCertificateWithPrivateKey()
        );

        Assert.Equal("The key's certificate holds another public key.", exception.Message);
    }

    [Fact]
    public void ExportCertificateWithPrivateKey_WhenTheKeyHoldsNoPrivateHalf_Throws()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = CreateSelfSignedCertificate(
            new CertificateRequest("CN=test", ecdsa, HashAlgorithmName.SHA256)
        );
        using var publicCertificate = X509CertificateLoader.LoadCertificate(certificate.RawData);
        var key = CreateFactory().Create(new KeyMetadata(), publicCertificate);

        var exception = Assert.Throws<InvalidOperationException>(() =>
            key.ExportCertificateWithPrivateKey()
        );

        Assert.Equal(
            "The key holds no private half in this process to bind to its certificate.",
            exception.Message
        );
    }

    [Fact]
    public void ExportCertificateWithPrivateKey_WhenTheKeyHasNoCertificate_Throws()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var key = CreateFactory().CreateEcc(new KeyMetadata(), ecdsa);

        var exception = Assert.Throws<InvalidOperationException>(() =>
            key.ExportCertificateWithPrivateKey()
        );

        Assert.Equal("The key has no certificate to bind its private half to.", exception.Message);
    }

    [Fact]
    public void ExportCertificateWithPrivateKey_WhenKeyIsNull_Throws()
    {
        AsymmetricSecretKey key = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
            key.ExportCertificateWithPrivateKey()
        );

        Assert.Equal("secretKey", exception.ParamName);
    }

    [Fact]
    public async Task ExportCertificateWithPrivateKey_Always_AuthenticatesATlsClient()
    {
        // ADR-1711: SChannel refuses an ephemeral key, so a caller on Windows loads the certificate into a key store.
        Assert.SkipWhen(
            OperatingSystem.IsWindows(),
            "SChannel refuses an ephemeral key (ADR-1711)."
        );

        var cancellationToken = TestContext.Current.CancellationToken;
        using var serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var serverCertificate = CreateSelfSignedCertificate(
            new CertificateRequest("CN=server", serverKey, HashAlgorithmName.SHA256)
        );
        using var clientKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = CreateSelfSignedCertificate(
            new CertificateRequest("CN=client", clientKey, HashAlgorithmName.SHA256)
        );
        var key = CreateFactory().CreateEcc(new KeyMetadata(), clientKey, certificate);
        using var clientCertificate = key.ExportCertificateWithPrivateKey();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var endpoint = (IPEndPoint)listener.LocalEndpoint;
        using var client = new TcpClient();
        var connect = client.ConnectAsync(endpoint.Address, endpoint.Port, cancellationToken);
        using var server = await listener.AcceptTcpClientAsync(cancellationToken);
        await connect;
        await using var serverStream = new SslStream(server.GetStream());
        await using var clientStream = new SslStream(client.GetStream());
        var serverOptions = new SslServerAuthenticationOptions
        {
            ServerCertificate = serverCertificate,
            ClientCertificateRequired = true,
            RemoteCertificateValidationCallback = (_, presented, _, _) =>
                presented is not null
                && presented.GetRawCertData().SequenceEqual(certificate.RawData),
        };
        var clientOptions = new SslClientAuthenticationOptions
        {
            TargetHost = "server",
            ClientCertificates = [clientCertificate],
            RemoteCertificateValidationCallback = (_, presented, _, _) =>
                presented is not null
                && presented.GetRawCertData().SequenceEqual(serverCertificate.RawData),
        };

        await Task.WhenAll(
            serverStream.AuthenticateAsServerAsync(serverOptions, cancellationToken),
            clientStream.AuthenticateAsClientAsync(clientOptions, cancellationToken)
        );

        Assert.NotNull(serverStream.RemoteCertificate);
        Assert.Equal(certificate.RawData, serverStream.RemoteCertificate.GetRawCertData());
    }

    #endregion

    #region Scaffolding

    private static X509Certificate2 CreateSelfSignedCertificate(CertificateRequest request)
    {
        var notBefore = DateTimeOffset.UtcNow.AddMinutes(-5);
        return request.CreateSelfSigned(notBefore, notBefore.AddHours(1));
    }

    private DefaultSecretKeyFactory CreateFactory() =>
        new(SecretKeyMaterialProtector, new DefaultEccCurveCatalog([]));

    // Issues a certificate for publicKey, signed by issuerKey, for a key that can't sign its own.
    private static X509Certificate2 CreateIssuedCertificate(PublicKey publicKey, ECDsa issuerKey)
    {
        var request = new CertificateRequest(
            new X500DistinguishedName("CN=test"),
            publicKey,
            HashAlgorithmName.SHA256
        );
        var issuer = new X500DistinguishedName("CN=issuer");
        var generator = X509SignatureGenerator.CreateForECDsa(issuerKey);
        var notBefore = DateTimeOffset.UtcNow.AddMinutes(-5);
        return request.Create(issuer, generator, notBefore, notBefore.AddHours(1), [1]);
    }

    // Binds key's certificate to its private half, or skips the test where the platform can't bind the key's family:
    // .NET binds an ML-KEM or SLH-DSA key only with OpenSSL, and throws PlatformNotSupportedException on Windows and
    // macOS (ADR-1711). On Linux the platform is OpenSSL, so the exception there fails the test.
    private static X509Certificate2 ExportCertificateWithPrivateKeyOrSkip(
        AsymmetricSecretKey key,
        string reason
    )
    {
        try
        {
            return key.ExportCertificateWithPrivateKey();
        }
        catch (PlatformNotSupportedException) when (!OperatingSystem.IsLinux())
        {
            // Assert.Skip throws; the throw after it only tells the compiler that no value is returned here.
            Assert.Skip(reason);
            throw;
        }
    }

    // A key of a family that ExportCertificateWithPrivateKey doesn't know: it says it holds a private half and has a
    // certificate, and exports nothing else.
    private sealed class UnboundFamilySecretKey(ReadOnlyMemory<byte> certificateRawData)
        : AsymmetricSecretKey(new KeyMetadata(), 256, certificateRawData)
    {
        public override string KeyType => "unbound";

        public override bool HasPrivateKey => true;

        public override void ExportSubjectPublicKeyInfo<TWriter>(ref TWriter destination) =>
            throw new NotSupportedException();
    }

    #endregion
}
