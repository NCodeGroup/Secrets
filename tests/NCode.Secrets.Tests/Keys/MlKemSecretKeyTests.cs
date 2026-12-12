// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.DependencyInjection;
using NCode.Buffers;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;

namespace NCode.Secrets.Tests.Keys;

// ML-KEM's PKCS#8, SubjectPublicKeyInfo and PEM members are [Experimental] (SYSLIB5006).
// See ADR-1597: a test of the algorithm runs where the platform supports it, and a refusal test asserts
// PlatformNotSupportedException where not.
// The suppression spans the test class, which names [Experimental] post-quantum members throughout, and ends after it.
#pragma warning disable SYSLIB5006

public sealed class MlKemSecretKeyTests : IAsyncDisposable
{
    // The base64 text between the BEGIN and END lines of an ML-KEM-768 private key from OpenSSL 3.5.5, in
    // mcr.microsoft.com/dotnet/sdk:10.0-resolute, never edited: openssl genpkey -algorithm ML-KEM-768 -out key.pem
    // The two armor lines are left out because GitHub's secret scanning and gitleaks flag a private key's header.
    private const string MlKemPrivateKeyBase64 = """
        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
        yEc=
        """;

    // The public key of the private key above, from the same OpenSSL: openssl pkey -in key.pem -pubout
    private const string MlKemPublicKeyPem = """
        -----BEGIN PUBLIC KEY-----
        MIIEsjALBglghkgBZQMEBAIDggShAMyRWb9DN4HLP2vwnkPLr3cAftLyw4lhEFHi
        Dg4cgOAJBr1rfsCBsC1XxaKjpWAIgYRDiLxxC3iltvVUwMaUs+qQbBHZtsngeXf2
        Oqvbo4IZf71moHgDcPVCCpMQFff6vPPTTF9gyAUCr+d6zHqMrWiqZ3jAkae3vvlb
        oUxiNLqLhD+zWt0rhXsqbR9Dxyc6W6Cwj3mHap5SjLwbXY84qoBopgYIzveGkgHX
        b6uabC5cKniyUwI6dhipNltifR8cFEj1cTIpM97Yh+hyxH7nvMMqgElYb5jXULOI
        w7D3yNWmMWTgjIkrQbf8sFIAn1mKciYzmfjZEHxJj7KpHz5MR/AaX67cZ7s8qARL
        OuV7Qc3lvnRRL1kBtN53h8vcOp2AKL+7veF1LtgZHtxKJva5NzdRIh3yNHvyc8Wy
        GMHzEcMCj5umkJ41Er/CEdayONhSiFrmtCnaruLapbl0AqBrS7TQj8LKOBEzKOGo
        slTAPX7gJXTHRr4baUOmoHITbpzJtnwJOWHwLLa6zJBZbnIKmeJMtYNLwwB2wQjS
        AG+LizT5x1wGoDNZiS4ZAANhRBHZXXDEuYpSqQuWr8PCN5X7ylqTYwOgwv93v+b1
        vfK3PyPrLUdrGzTGNmjcOFMDo58BRNBahakiSDgRkR32K/JGB+l8DmT0GrT7T5Yp
        hgEaUWg5MmKSTSCnsjqrJ9GWIFgpsCuqALb8Z6vWEdeJGWaDqavsV7cYE3bxpfr2
        JJA8db4ZNNC6ZJsXIwSQRf4sgkB1QrMZB2kRVXBrwlRylBkDP5FVu5zJJCDmmt1w
        sI44qALGF9IjDaWlQXWkgh8qEYlrR5rTgDYHHFwDa/6HDeEDcTQltIOxCWklkLOb
        kQ7reP+Gw7oVlRvsxT/1FmnSsddXa0rbCSBMGxt6c8DpY8eaWDO0v6K5wqwEqvZc
        yTo8Px6QspwoqfiTqXrFhIIwXtfgElgUh71KEXkyfcrENrFUwQ+5ctH2ooiwI9pA
        RD+7o+bkva4acxF6HrUkJQlHlWULpCmIKy7ybMHRSd7SNOiIcZ+cUATQwrf0uVti
        OSY2y2+mWqqEPbDiWd5AcFwUe4ErblTGmDL8IwNaS6b2ypxrLKPnAwWGO8skKaon
        oCkiNmkIfhlXFP64VqrcAbEFuKyEUMKlIyljNeAlM9WmFPtLvDAXasiVB0FbjExh
        nkL4XsowbOYRe724cxD3a+aYTtDIPUA5U9NLtpaInjN6ZK8ViNG5ti0iVDn8u701
        tkk4LlEgEUp7i16lOlcH0MaATfxFtHTcLHLXoARRjE0DflpgCKIaomEFz7CGuqMj
        fV9HPq9wTm3FvGVHoTMYKpcMF3qEkP7kqqo6ZdUlrEZJGSNZJ1fVIsVCovYiq6NX
        fUaTZXfEdGuQehg4QMqhN+bTirTlghPxI7sBCKgiqqdHnkRUpd9FgkFpc+dZAvhh
        Vg5BlHZBTHXUn/WTt1cixK5GUEaMBio5eZIAAwqMA/SieOUKkP24ME4XTODIrRUl
        yYGXFD23RvAFLx4gSR6mKgkXcCwbWCkjC2RUfDdLPnROn3D0OH6JMozufsRzOJhK
        Ty9V7Uer
        -----END PUBLIC KEY-----
        """;

    private const string Password = "correct horse battery staple";

    public static TheoryData<string> ParameterSetNames { get; } =
    ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];

    // The raw public key of an ML-KEM-768 key, which is 1184 bytes.
    private static byte[] RawPublicKey { get; } = [1, .. new byte[1183]];

    // The DER bytes of the OpenSSL fixtures above.
    private static byte[] MlKemPkcs8 { get; } =
        BinaryTextEncoding.DecodeToArray(MlKemPrivateKeyBase64, BinaryTextFormat.Base64);

    private static byte[] MlKemSpki { get; } = DecodePem(MlKemPublicKeyPem);

    private static PbeParameters Pbe { get; } =
        new(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, iterationCount: 1000);

    private static MLKemAlgorithm GetAlgorithm(string name) =>
        MlKemParameterSets.TryGetByName(name, out var algorithm)
            ? algorithm
            : throw new ArgumentOutOfRangeException(nameof(name));

    // The DER bytes that the base64 text of a PEM fixture encodes.
    private static byte[] DecodePem(string pem)
    {
        var fields = PemEncoding.Find(pem);
        return BinaryTextEncoding.DecodeToArray(pem[fields.Base64Data], BinaryTextFormat.Base64);
    }

    private static PublicMlKemSecretKey CreatePublicKey() =>
        new(new KeyMetadata(), GetAlgorithm("ML-KEM-768"), RawPublicKey, null);

    // A self-signed certificate of a P-256 key: the factory keeps the certificate it is given without matching it to
    // the key, so any certificate shows that the key carries it.
    private static X509Certificate2 CreateCertificate()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=test", ecdsa, HashAlgorithmName.SHA256);
        return request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1)
        );
    }

    private ServiceProvider ServiceProvider { get; }
    private ISecretKeyFactory Factory { get; }
    private ISecretKeyTypeDescriptor Descriptor { get; }

    public MlKemSecretKeyTests()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSecretsLibrary();
        ServiceProvider = serviceCollection.BuildServiceProvider();
        Factory = ServiceProvider.GetRequiredService<ISecretKeyFactory>();
        var catalog = ServiceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        Descriptor = catalog.TryGet(SecretKeyTypes.MlKem, out var descriptor)
            ? descriptor
            : throw new InvalidOperationException();
    }

    public async ValueTask DisposeAsync()
    {
        await ServiceProvider.DisposeAsync();
    }

    private ImportedSecretKeyMaterial Import(string format, string keyMaterial)
    {
        var writer = new ArrayBufferWriter<byte>();
        return Descriptor.ImportPublicKeyMaterial(
            new SecretKeyImportParameters { Format = format, KeyMaterial = keyMaterial },
            ref writer
        );
    }

    private DefaultMlKemSecretKey CreatePrivateKey()
    {
        var protector = ServiceProvider.GetRequiredService<ISecretKeyMaterialProtector>();
        return new DefaultMlKemSecretKey(
            protector,
            new KeyMetadata(),
            GetAlgorithm("ML-KEM-768"),
            protector.Protect(MlKemPkcs8),
            RawPublicKey,
            null
        );
    }

    #region CreateMlKem Tests

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateMlKem_WithAPrivateKey_CreatesAKeyWithAPrivateKey(string name)
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        using var mlKem = MLKem.GenerateKey(GetAlgorithm(name));

        var key = Factory.CreateMlKem(new KeyMetadata(), mlKem);

        Assert.True(key.HasPrivateKey);
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateMlKem_WithAPrivateKey_DescribesTheParameterSet(string name)
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        var algorithm = GetAlgorithm(name);
        using var mlKem = MLKem.GenerateKey(algorithm);

        var key = Factory.CreateMlKem(new KeyMetadata(), mlKem);

        Assert.Equal(SecretKeyTypes.MlKem, key.KeyType);
        Assert.Equal(name, key.AlgorithmName);
        Assert.Equal(algorithm.EncapsulationKeySizeInBytes * 8, key.KeySizeBits);
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateMlKem_WithAPrivateKey_ExportsTheSamePkcs8(string name)
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        using var mlKem = MLKem.GenerateKey(GetAlgorithm(name));
        var key = Factory.CreateMlKem(new KeyMetadata(), mlKem);

        using var exported = key.ExportMLKem();

        Assert.Equal(mlKem.ExportPkcs8PrivateKey(), exported.ExportPkcs8PrivateKey());
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateMlKem_WithAPrivateKey_DecapsulatesWhatThePublicHalfEncapsulated(string name)
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        using var mlKem = MLKem.GenerateKey(GetAlgorithm(name));
        using var publicHalf = MLKem.ImportSubjectPublicKeyInfo(mlKem.ExportSubjectPublicKeyInfo());
        var key = Factory.CreateMlKem(new KeyMetadata(), mlKem);
        publicHalf.Encapsulate(out var ciphertext, out var sharedSecret);

        using var exported = key.ExportMLKem();

        Assert.Equal(sharedSecret, exported.Decapsulate(ciphertext));
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateMlKem_WithAKeyWithNoDecapsulationKey_Throws(string name)
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        using var mlKem = MLKem.GenerateKey(GetAlgorithm(name));
        using var publicOnly = MLKem.ImportSubjectPublicKeyInfo(mlKem.ExportSubjectPublicKeyInfo());

        Assert.ThrowsAny<CryptographicException>(() =>
            Factory.CreateMlKem(new KeyMetadata(), publicOnly)
        );
    }

    [Fact]
    public void CreateMlKem_WithANullKey_Throws()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            Factory.CreateMlKem(new KeyMetadata(), null!)
        );

        Assert.Equal("key", exception.ParamName);
    }

    [Fact]
    public void CreateMlKem_WithACertificate_CreatesAKeyThatCarriesIt()
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        using var mlKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        using var certificate = CreateCertificate();

        var key = Factory.CreateMlKem(new KeyMetadata(), mlKem, certificate);

        Assert.Equal(certificate.RawData, key.CertificateRawData?.ToArray());
    }

    #endregion

    #region CreateMlKemPublicKey Tests

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateMlKemPublicKey_WithAKey_CreatesAKeyWithNoPrivateKey(string name)
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        using var mlKem = MLKem.GenerateKey(GetAlgorithm(name));

        var key = Factory.CreateMlKemPublicKey(new KeyMetadata(), mlKem);

        Assert.False(key.HasPrivateKey);
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateMlKemPublicKey_WithAKey_ExportsTheEncapsulationKey(string name)
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        using var mlKem = MLKem.GenerateKey(GetAlgorithm(name));
        var key = Factory.CreateMlKemPublicKey(new KeyMetadata(), mlKem);
        var rawPublicKey = new ArrayBufferWriter<byte>();

        key.ExportPublicKey(ref rawPublicKey);

        Assert.Equal(mlKem.ExportEncapsulationKey(), rawPublicKey.WrittenSpan.ToArray());
    }

    [Fact]
    public void CreateMlKemPublicKey_WithANullKey_Throws()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            Factory.CreateMlKemPublicKey(new KeyMetadata(), null!)
        );

        Assert.Equal("publicKey", exception.ParamName);
    }

    [Fact]
    public void CreateMlKemPublicKey_WithACertificate_CreatesAKeyThatCarriesIt()
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        using var mlKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        using var certificate = CreateCertificate();

        var key = Factory.CreateMlKemPublicKey(new KeyMetadata(), mlKem, certificate);

        Assert.Equal(certificate.RawData, key.CertificateRawData?.ToArray());
    }

    #endregion

    #region CreateMlKemPem Tests

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateMlKemPem_WithAPrivateKeyPem_CreatesAKeyWithAPrivateKey(string name)
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        using var mlKem = MLKem.GenerateKey(GetAlgorithm(name));

        var key = Factory.CreateMlKemPem(new KeyMetadata(), mlKem.ExportPkcs8PrivateKeyPem());

        Assert.True(key.HasPrivateKey);
    }

    [Fact]
    public void CreateMlKemPem_WhereThePlatformLacksTheAlgorithm_Throws()
    {
        Assert.SkipWhen(MLKem.IsSupported, PostQuantumSkipReasons.MLKemPresent);

        var pem = PemEncoding.WriteString("PRIVATE KEY", MlKemPkcs8);

        Assert.Throws<PlatformNotSupportedException>(() =>
            Factory.CreateMlKemPem(new KeyMetadata(), pem)
        );
    }

    #endregion

    #region CreateMlKemPkcs8 Tests

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateMlKemPkcs8_WithAPrivateKey_CreatesAKeyWithAPrivateKey(string name)
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        using var mlKem = MLKem.GenerateKey(GetAlgorithm(name));

        var key = Factory.CreateMlKemPkcs8(new KeyMetadata(), mlKem.ExportPkcs8PrivateKey());

        Assert.True(key.HasPrivateKey);
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateMlKemPkcs8_WithAPrivateKey_ExportsTheSamePkcs8(string name)
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        using var mlKem = MLKem.GenerateKey(GetAlgorithm(name));
        var pkcs8 = mlKem.ExportPkcs8PrivateKey();
        var key = Factory.CreateMlKemPkcs8(new KeyMetadata(), pkcs8);

        using var exported = key.ExportMLKem();

        Assert.Equal(pkcs8, exported.ExportPkcs8PrivateKey());
    }

    [Fact]
    public void CreateMlKemPkcs8_WhereThePlatformLacksTheAlgorithm_Throws()
    {
        Assert.SkipWhen(MLKem.IsSupported, PostQuantumSkipReasons.MLKemPresent);

        Assert.Throws<PlatformNotSupportedException>(() =>
            Factory.CreateMlKemPkcs8(new KeyMetadata(), MlKemPkcs8)
        );
    }

    #endregion

    #region CreateMlKemEncryptedPem Tests

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateMlKemEncryptedPem_RoundTripsTheKey(string name)
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        using var mlKem = MLKem.GenerateKey(GetAlgorithm(name));
        var pem = mlKem.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe);

        var key = Factory.CreateMlKemEncryptedPem(new KeyMetadata(), pem, Password);

        Assert.Equal(name, key.AlgorithmName);
        using var exported = key.ExportMLKem();
        Assert.Equal(mlKem.ExportPkcs8PrivateKey(), exported.ExportPkcs8PrivateKey());
    }

    [Fact]
    public void CreateMlKemEncryptedPem_WithAnUnencryptedPrivateKey_Throws()
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        using var mlKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        var pem = mlKem.ExportPkcs8PrivateKeyPem();

        var exception = Assert.Throws<ArgumentException>(() =>
            Factory.CreateMlKemEncryptedPem(new KeyMetadata(), pem, Password)
        );

        Assert.Equal("chars", exception.ParamName);
    }

    [Fact]
    public void CreateMlKemEncryptedPem_WithAWrongPassword_Throws()
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        using var mlKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        var pem = mlKem.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe);

        Assert.ThrowsAny<CryptographicException>(() =>
            Factory.CreateMlKemEncryptedPem(new KeyMetadata(), pem, "wrong password")
        );
    }

    [Fact]
    public void CreateMlKemEncryptedPem_WhereThePlatformLacksTheAlgorithm_Throws()
    {
        Assert.SkipWhen(MLKem.IsSupported, PostQuantumSkipReasons.MLKemPresent);

        // The BCL refuses the platform before it decrypts, so any encrypted block shows the refusal.
        var pem = PemEncoding.WriteString("ENCRYPTED PRIVATE KEY", [0x30, 0x00]);

        Assert.Throws<PlatformNotSupportedException>(() =>
            Factory.CreateMlKemEncryptedPem(new KeyMetadata(), pem, Password)
        );
    }

    #endregion

    #region CreateMlKemEncryptedPkcs8 Tests

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateMlKemEncryptedPkcs8_RoundTripsTheKey(string name)
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        using var mlKem = MLKem.GenerateKey(GetAlgorithm(name));
        var encrypted = mlKem.ExportEncryptedPkcs8PrivateKey(Password, Pbe);

        var key = Factory.CreateMlKemEncryptedPkcs8(new KeyMetadata(), encrypted, Password);

        Assert.Equal(name, key.AlgorithmName);
        using var exported = key.ExportMLKem();
        Assert.Equal(mlKem.ExportPkcs8PrivateKey(), exported.ExportPkcs8PrivateKey());
    }

    [Fact]
    public void CreateMlKemEncryptedPkcs8_WithAWrongPassword_Throws()
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        using var mlKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        var encrypted = mlKem.ExportEncryptedPkcs8PrivateKey(Password, Pbe);

        Assert.ThrowsAny<CryptographicException>(() =>
            Factory.CreateMlKemEncryptedPkcs8(new KeyMetadata(), encrypted, "wrong password")
        );
    }

    [Fact]
    public void CreateMlKemEncryptedPkcs8_WhereThePlatformLacksTheAlgorithm_Throws()
    {
        Assert.SkipWhen(MLKem.IsSupported, PostQuantumSkipReasons.MLKemPresent);

        // The BCL refuses the platform before it decrypts, so any bytes show the refusal.
        Assert.Throws<PlatformNotSupportedException>(() =>
            Factory.CreateMlKemEncryptedPkcs8(new KeyMetadata(), [0x30, 0x00], Password)
        );
    }

    #endregion

    #region CreateMlKemSpki Tests

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateMlKemSpki_WithASubjectPublicKeyInfo_CreatesAKeyWithNoPrivateKey(string name)
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        using var mlKem = MLKem.GenerateKey(GetAlgorithm(name));

        var key = Factory.CreateMlKemSpki(new KeyMetadata(), mlKem.ExportSubjectPublicKeyInfo());

        Assert.False(key.HasPrivateKey);
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateMlKemSpki_WithASubjectPublicKeyInfo_ExportsTheSamePublicKey(string name)
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        using var mlKem = MLKem.GenerateKey(GetAlgorithm(name));
        var key = Factory.CreateMlKemSpki(new KeyMetadata(), mlKem.ExportSubjectPublicKeyInfo());

        using var exported = key.ExportMLKem();

        Assert.Equal(
            mlKem.ExportSubjectPublicKeyInfoPem(),
            exported.ExportSubjectPublicKeyInfoPem()
        );
    }

    [Fact]
    public void CreateMlKemSpki_WhereThePlatformLacksTheAlgorithm_Throws()
    {
        Assert.SkipWhen(MLKem.IsSupported, PostQuantumSkipReasons.MLKemPresent);

        Assert.Throws<PlatformNotSupportedException>(() =>
            Factory.CreateMlKemSpki(new KeyMetadata(), MlKemSpki)
        );
    }

    #endregion

    #region DeserializeKeyMaterial Tests

    [Fact]
    public void DeserializeKeyMaterial_WithPkcs8_ReturnsAKeyWithAPrivateKey()
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        var key = Descriptor.DeserializeKeyMaterial(
            new KeyMetadata(),
            SecretEncodings.Pkcs8,
            MlKemPkcs8
        );

        Assert.True(Assert.IsAssignableFrom<MlKemSecretKey>(key).HasPrivateKey);
    }

    [Fact]
    public void DeserializeKeyMaterial_WithPkcs8_ReturnsTheKeyOfTheEncodedParameterSet()
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        var key = Descriptor.DeserializeKeyMaterial(
            new KeyMetadata(),
            SecretEncodings.Pkcs8,
            MlKemPkcs8
        );

        var mlKemKey = Assert.IsAssignableFrom<MlKemSecretKey>(key);
        Assert.Equal("ML-KEM-768", mlKemKey.AlgorithmName);
        Assert.Equal(1184 * 8, mlKemKey.KeySizeBits);
    }

    [Fact]
    public void DeserializeKeyMaterial_WithPkcs8_ExportsTheSubjectPublicKeyInfoOfTheKey()
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        var key = Descriptor.DeserializeKeyMaterial(
            new KeyMetadata(),
            SecretEncodings.Pkcs8,
            MlKemPkcs8
        );

        Assert.Equal(MlKemSpki, Descriptor.ExportPublicKey(key)?.SubjectPublicKeyInfo.ToArray());
    }

    [Fact]
    public void DeserializeKeyMaterial_WithSpki_ReturnsAKeyWithNoPrivateKey()
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        var key = Descriptor.DeserializeKeyMaterial(
            new KeyMetadata(),
            SecretEncodings.Spki,
            MlKemSpki
        );

        Assert.False(Assert.IsAssignableFrom<MlKemSecretKey>(key).HasPrivateKey);
    }

    [Fact]
    public void DeserializeKeyMaterial_WithSpki_ReturnsTheKeyOfTheEncodedParameterSet()
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        var key = Descriptor.DeserializeKeyMaterial(
            new KeyMetadata(),
            SecretEncodings.Spki,
            MlKemSpki
        );

        var mlKemKey = Assert.IsAssignableFrom<MlKemSecretKey>(key);
        Assert.Equal("ML-KEM-768", mlKemKey.AlgorithmName);
        Assert.Equal(1184 * 8, mlKemKey.KeySizeBits);
    }

    [Fact]
    public void DeserializeKeyMaterial_WithPkcs8_WhereThePlatformLacksTheAlgorithm_Throws()
    {
        Assert.SkipWhen(MLKem.IsSupported, PostQuantumSkipReasons.MLKemPresent);

        Assert.Throws<PlatformNotSupportedException>(() =>
            Descriptor.DeserializeKeyMaterial(new KeyMetadata(), SecretEncodings.Pkcs8, MlKemPkcs8)
        );
    }

    [Fact]
    public void DeserializeKeyMaterial_WithAnUnsupportedEncoding_Throws()
    {
        var exception = Assert.Throws<InvalidOperationException>(() =>
            Descriptor.DeserializeKeyMaterial(new KeyMetadata(), SecretEncodings.SymmetricRaw, [1])
        );

        Assert.Equal(
            $"The '{SecretEncodings.SymmetricRaw}' encoding is not supported for an ML-KEM secret.",
            exception.Message
        );
    }

    #endregion

    #region ExportPublicKey Tests

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void ExportPublicKey_WithAnMlKemKey_ReturnsItsSubjectPublicKeyInfo(string name)
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        using var mlKem = MLKem.GenerateKey(GetAlgorithm(name));
        var key = Factory.CreateMlKem(new KeyMetadata(), mlKem);

        var exported = Descriptor.ExportPublicKey(key);

        Assert.Equal(mlKem.ExportSubjectPublicKeyInfo(), exported?.SubjectPublicKeyInfo.ToArray());
    }

    [Fact]
    public void ExportPublicKey_WithAnotherKeyType_ReturnsNull()
    {
        var symmetricKey = Factory.CreateSymmetric(new KeyMetadata(), [1, 2, 3, 4]);

        Assert.Null(Descriptor.ExportPublicKey(symmetricKey));
    }

    #endregion

    #region ImportPublicKeyMaterial Tests

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void ImportPublicKeyMaterial_WithAPublicKeyPem_Imports(string name)
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        var algorithm = GetAlgorithm(name);
        using var mlKem = MLKem.GenerateKey(algorithm);

        var imported = Import(SecretKeyImportFormats.Pem, mlKem.ExportSubjectPublicKeyInfoPem());

        Assert.Equal(algorithm.EncapsulationKeySizeInBytes * 8, imported.KeySizeBits);
    }

    [Fact]
    public void ImportPublicKeyMaterial_WhereThePlatformLacksTheAlgorithm_Throws()
    {
        Assert.SkipWhen(MLKem.IsSupported, PostQuantumSkipReasons.MLKemPresent);

        Assert.Throws<PlatformNotSupportedException>(() =>
            Import(SecretKeyImportFormats.Pem, MlKemPublicKeyPem)
        );
    }

    [Fact]
    public void ImportPublicKeyMaterial_WithAnUnsupportedFormat_Throws()
    {
        var privateKeyPem = PemEncoding.WriteString("PRIVATE KEY", [1, 2, 3, 4]);

        var exception = Assert.Throws<ArgumentException>(() =>
            Import(SecretKeyImportFormats.Certificate, privateKeyPem)
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.Contains(
            $"The import format '{SecretKeyImportFormats.Certificate}' is not supported for ML-KEM keys.",
            exception.Message
        );
    }

    [Fact]
    public void ImportPublicKeyMaterial_WithTextThatIsNotPem_Throws()
    {
        var exception = Assert.Throws<ArgumentException>(() =>
            Import(SecretKeyImportFormats.Pem, "not PEM")
        );

        Assert.Contains("The supplied PEM material is malformed.", exception.Message);
    }

    [Fact]
    public void ImportPublicKeyMaterial_WithAPrivateKeyPem_Throws()
    {
        var privateKeyPem = PemEncoding.WriteString("PRIVATE KEY", [1, 2, 3, 4]);

        var exception = Assert.Throws<ArgumentException>(() =>
            Import(SecretKeyImportFormats.Pem, privateKeyPem)
        );

        Assert.Contains(
            "Only 'PUBLIC KEY' PEM material may be imported for ML-KEM keys; got 'PRIVATE KEY'.",
            exception.Message
        );
    }

    [Fact]
    public void ImportPublicKeyMaterial_WithThePublicKeyPemOfAnotherAlgorithm_Throws()
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pem = ecdsa.ExportSubjectPublicKeyInfoPem();

        var exception = Assert.Throws<ArgumentException>(() =>
            Import(SecretKeyImportFormats.Pem, pem)
        );

        Assert.Equal("The supplied PEM is not a supported ML-KEM public key.", exception.Message);
        Assert.IsAssignableFrom<CryptographicException>(exception.InnerException);
    }

    #endregion

    #region GenerateKey Tests

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void GenerateKey_WithAParameterSet_CreatesAKeyWithAPrivateKey(string name)
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        var catalog = ServiceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        var parameters = new SecretKeyGenerationParameters
        {
            KeySizeBits = GetAlgorithm(name).EncapsulationKeySizeInBytes * 8,
            Curve = name,
        };

        var key = catalog.GenerateKey(SecretKeyTypes.MlKem, new KeyMetadata(), parameters);

        Assert.True(Assert.IsAssignableFrom<MlKemSecretKey>(key).HasPrivateKey);
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void GenerateKey_WithAParameterSet_CreatesAKeyOfThatParameterSet(string name)
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        var catalog = ServiceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        var parameters = new SecretKeyGenerationParameters
        {
            KeySizeBits = GetAlgorithm(name).EncapsulationKeySizeInBytes * 8,
            Curve = name,
        };

        var key = catalog.GenerateKey(SecretKeyTypes.MlKem, new KeyMetadata(), parameters);

        Assert.Equal(name, Assert.IsAssignableFrom<MlKemSecretKey>(key).AlgorithmName);
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void GenerateKey_WhereThePlatformLacksTheAlgorithm_Throws(string name)
    {
        Assert.SkipWhen(MLKem.IsSupported, PostQuantumSkipReasons.MLKemPresent);

        var catalog = ServiceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        var parameters = new SecretKeyGenerationParameters
        {
            KeySizeBits = GetAlgorithm(name).EncapsulationKeySizeInBytes * 8,
            Curve = name,
        };

        Assert.Throws<PlatformNotSupportedException>(() =>
            catalog.GenerateKey(SecretKeyTypes.MlKem, new KeyMetadata(), parameters)
        );
    }

    #endregion

    #region GenerateKeyMaterial Tests

    [Fact]
    public void GenerateKeyMaterial_WithInvalidParameters_Throws()
    {
        var keyWriter = new ArrayBufferWriter<byte>();
        var parameters = new SecretKeyGenerationParameters { KeySizeBits = 1 };
        var expected = Descriptor.ValidateGeneration(parameters);

        var exception = Assert.Throws<ArgumentException>(() =>
            Descriptor.GenerateKeyMaterial(parameters, ref keyWriter)
        );

        Assert.Equal("parameters", exception.ParamName);
        Assert.NotNull(expected);
        Assert.StartsWith(expected, exception.Message);
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void GenerateKeyMaterial_WithAParameterSet_ReturnsThePkcs8Encoding(string name)
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        var keyWriter = new ArrayBufferWriter<byte>();
        var parameters = new SecretKeyGenerationParameters
        {
            KeySizeBits = GetAlgorithm(name).EncapsulationKeySizeInBytes * 8,
            Curve = name,
        };

        using var material = Descriptor.GenerateKeyMaterial(parameters, ref keyWriter);

        Assert.Equal(SecretEncodings.Pkcs8, material.SecretEncoding);
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void GenerateKeyMaterial_WithAParameterSet_ReturnsThePublicKeyOfTheWrittenKey(
        string name
    )
    {
        Assert.SkipUnless(MLKem.IsSupported, PostQuantumSkipReasons.MLKemMissing);

        var keyWriter = new ArrayBufferWriter<byte>();
        var parameters = new SecretKeyGenerationParameters
        {
            KeySizeBits = GetAlgorithm(name).EncapsulationKeySizeInBytes * 8,
            Curve = name,
        };

        using var material = Descriptor.GenerateKeyMaterial(parameters, ref keyWriter);

        using var written = MLKem.ImportPkcs8PrivateKey(keyWriter.WrittenSpan);
        Assert.NotNull(material.PublicKey);
        Assert.Equal(
            written.ExportSubjectPublicKeyInfo(),
            BinaryTextEncoding.DecodeToArray(material.PublicKey, BinaryTextFormat.Base64UrlStrict)
        );
    }

    #endregion

    #region ValidateGeneration Tests

    [Theory]
    [InlineData(
        6400,
        "ML-KEM-768",
        "The ML-KEM key size '6400' bits is invalid for the parameter set 'ML-KEM-768', whose keys are 9472 bits."
    )]
    [InlineData(
        6400,
        "ML-KEM-2048",
        "The ML-KEM parameter set 'ML-KEM-2048' is not supported; expected 'ML-KEM-512', 'ML-KEM-768', or 'ML-KEM-1024'."
    )]
    [InlineData(
        1024,
        null,
        "The ML-KEM key size '1024' bits does not match a supported parameter set."
    )]
    [InlineData(9472, null, null)]
    public void ValidateGeneration_WithTheParameters_ReturnsTheReasonOrNull(
        int keySizeBits,
        string? curve,
        string? expected
    )
    {
        var parameters = new SecretKeyGenerationParameters
        {
            KeySizeBits = keySizeBits,
            Curve = curve,
        };

        Assert.Equal(expected, Descriptor.ValidateGeneration(parameters));
    }

    #endregion

    #region HasPrivateKey Property Tests

    [Fact]
    public void HasPrivateKey_OfADefaultKey_IsTrue()
    {
        Assert.True(CreatePrivateKey().HasPrivateKey);
    }

    [Fact]
    public void HasPrivateKey_OfAPublicKey_IsFalse()
    {
        Assert.False(CreatePublicKey().HasPrivateKey);
    }

    #endregion

    #region KeyType Property Tests

    [Fact]
    public void KeyType_OfADefaultKey_IsMlKem()
    {
        Assert.Equal(SecretKeyTypes.MlKem, CreatePrivateKey().KeyType);
    }

    [Fact]
    public void KeyType_OfAPublicKey_IsMlKem()
    {
        Assert.Equal(SecretKeyTypes.MlKem, CreatePublicKey().KeyType);
    }

    #endregion

    #region KeySizeBits Property Tests

    [Fact]
    public void KeySizeBits_OfADefaultKey_IsThePublicKeySizeInBits()
    {
        Assert.Equal(1184 * 8, CreatePrivateKey().KeySizeBits);
    }

    [Fact]
    public void KeySizeBits_OfAPublicKey_IsThePublicKeySizeInBits()
    {
        Assert.Equal(1184 * 8, CreatePublicKey().KeySizeBits);
    }

    #endregion

    #region AlgorithmName Property Tests

    [Fact]
    public void AlgorithmName_OfAPublicKey_IsTheParameterSetName()
    {
        Assert.Equal("ML-KEM-768", CreatePublicKey().AlgorithmName);
    }

    #endregion

    #region MlKemSecretKey ExportPublicKey Tests

    [Fact]
    public void ExportPublicKey_OfAPublicKey_WritesTheRawPublicKey()
    {
        var writer = new ArrayBufferWriter<byte>();

        CreatePublicKey().ExportPublicKey(ref writer);

        Assert.Equal(RawPublicKey, writer.WrittenSpan.ToArray());
    }

    #endregion

    #region Descriptor Property Tests

    [Fact]
    public void KeyClrType_OfTheDescriptor_IsMlKemSecretKey()
    {
        Assert.Equal(typeof(MlKemSecretKey), Descriptor.KeyClrType);
    }

    [Fact]
    public void IsAsymmetric_OfTheDescriptor_IsTrue()
    {
        Assert.True(Descriptor.IsAsymmetric);
    }

    [Fact]
    public void SupportsPublicKeyExport_OfTheDescriptor_IsTrue()
    {
        Assert.True(Descriptor.SupportsPublicKeyExport);
    }

    [Fact]
    public void PublicKeyImportFormats_OfTheDescriptor_IsPem()
    {
        Assert.Equal([SecretKeyImportFormats.Pem], Descriptor.PublicKeyImportFormats);
    }

    #endregion
}
#pragma warning restore SYSLIB5006
