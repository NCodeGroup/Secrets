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

// .NET 10's SlhDsa type is [Experimental] (SYSLIB5006).
// See ADR-1597: a test of the algorithm runs where the platform supports it, and a refusal test asserts
// PlatformNotSupportedException where not.
// The suppression spans the test class, which names [Experimental] post-quantum members throughout, and ends after it.
#pragma warning disable SYSLIB5006

public sealed class SlhDsaSecretKeyTests : IAsyncDisposable
{
    // The base64 text between the BEGIN and END lines of an SLH-DSA-SHA2-128s private key from OpenSSL 3.5.5, in
    // mcr.microsoft.com/dotnet/sdk:10.0-resolute, never edited:
    // openssl genpkey -algorithm SLH-DSA-SHA2-128s -out key.pem
    // The two armor lines are left out because GitHub's secret scanning and gitleaks flag a private key's header.
    private const string SlhDsaPrivateKeyBase64 = """
        MFICAQAwCwYJYIZIAWUDBAMUBEB1uShiYbuoUfW4qjWw9t2bHYo8H2SvRPyzecuz
        PgYWDjwvUoeu/VwbISAHdPPzpAtUDMbG9wvNg6Wlc5lc2tH5
        """;

    // The public key of the private key above, from the same OpenSSL: openssl pkey -in key.pem -pubout
    private const string SlhDsaPublicKeyPem = """
        -----BEGIN PUBLIC KEY-----
        MDAwCwYJYIZIAWUDBAMUAyEAPC9Sh679XBshIAd08/OkC1QMxsb3C82DpaVzmVza
        0fk=
        -----END PUBLIC KEY-----
        """;

    private const string Password = "correct horse battery staple";

    public static TheoryData<string> ParameterSetNames { get; } =
    [
        "SLH-DSA-SHA2-128s",
        "SLH-DSA-SHAKE-128s",
        "SLH-DSA-SHA2-128f",
        "SLH-DSA-SHAKE-128f",
        "SLH-DSA-SHA2-192s",
        "SLH-DSA-SHAKE-192s",
        "SLH-DSA-SHA2-192f",
        "SLH-DSA-SHAKE-192f",
        "SLH-DSA-SHA2-256s",
        "SLH-DSA-SHAKE-256s",
        "SLH-DSA-SHA2-256f",
        "SLH-DSA-SHAKE-256f",
    ];

    // The raw public key of an SLH-DSA-SHA2-128s key, which is 32 bytes.
    private static byte[] RawPublicKey { get; } = [1, .. new byte[31]];

    // The DER bytes of the OpenSSL fixtures above.
    private static byte[] SlhDsaPkcs8 { get; } =
        BinaryTextEncoding.DecodeToArray(SlhDsaPrivateKeyBase64, BinaryTextFormat.Base64);

    private static byte[] SlhDsaSpki { get; } = DecodePem(SlhDsaPublicKeyPem);

    private static PbeParameters Pbe { get; } =
        new(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, iterationCount: 1000);

    private static SlhDsaAlgorithm GetAlgorithm(string name) =>
        SlhDsaParameterSets.TryGetByName(name, out var algorithm)
            ? algorithm
            : throw new ArgumentOutOfRangeException(nameof(name));

    // The DER bytes that the base64 text of a PEM fixture encodes.
    private static byte[] DecodePem(string pem)
    {
        var fields = PemEncoding.Find(pem);
        return BinaryTextEncoding.DecodeToArray(pem[fields.Base64Data], BinaryTextFormat.Base64);
    }

    private static PublicSlhDsaSecretKey CreatePublicKey() =>
        new(new KeyMetadata(), GetAlgorithm("SLH-DSA-SHA2-128s"), RawPublicKey, null);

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

    public SlhDsaSecretKeyTests()
    {
        var serviceCollection = new ServiceCollection();
        serviceCollection.AddSecretsLibrary();
        ServiceProvider = serviceCollection.BuildServiceProvider();
        Factory = ServiceProvider.GetRequiredService<ISecretKeyFactory>();
        var catalog = ServiceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        Descriptor = catalog.TryGet(SecretKeyTypes.SlhDsa, out var descriptor)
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

    private DefaultSlhDsaSecretKey CreatePrivateKey()
    {
        var protector = ServiceProvider.GetRequiredService<ISecretKeyMaterialProtector>();
        return new DefaultSlhDsaSecretKey(
            protector,
            new KeyMetadata(),
            GetAlgorithm("SLH-DSA-SHA2-128s"),
            protector.Protect(SlhDsaPkcs8),
            RawPublicKey,
            null
        );
    }

    #region CreateSlhDsa Tests

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateSlhDsa_WithAPrivateKey_CreatesAKeyWithAPrivateKey(string name)
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        using var slhDsa = SlhDsa.GenerateKey(GetAlgorithm(name));

        var key = Factory.CreateSlhDsa(new KeyMetadata(), slhDsa);

        Assert.True(key.HasPrivateKey);
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateSlhDsa_WithAPrivateKey_DescribesTheParameterSet(string name)
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        var algorithm = GetAlgorithm(name);
        using var slhDsa = SlhDsa.GenerateKey(algorithm);

        var key = Factory.CreateSlhDsa(new KeyMetadata(), slhDsa);

        Assert.Equal(SecretKeyTypes.SlhDsa, key.KeyType);
        Assert.Equal(name, key.AlgorithmName);
        Assert.Equal(algorithm.PublicKeySizeInBytes * 8, key.KeySizeBits);
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateSlhDsa_WithAPrivateKey_ExportsTheSamePkcs8(string name)
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        using var slhDsa = SlhDsa.GenerateKey(GetAlgorithm(name));
        var key = Factory.CreateSlhDsa(new KeyMetadata(), slhDsa);

        using var exported = key.ExportSlhDsa();

        Assert.Equal(slhDsa.ExportPkcs8PrivateKey(), exported.ExportPkcs8PrivateKey());
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateSlhDsa_WithAPrivateKey_SignsWhatThePublicHalfVerifies(string name)
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        using var slhDsa = SlhDsa.GenerateKey(GetAlgorithm(name));
        using var publicHalf = SlhDsa.ImportSubjectPublicKeyInfo(
            slhDsa.ExportSubjectPublicKeyInfo()
        );
        var key = Factory.CreateSlhDsa(new KeyMetadata(), slhDsa);
        byte[] data = [1, 2, 3, 4, 5];

        using var exported = key.ExportSlhDsa();
        var signature = exported.SignData(data);

        Assert.True(publicHalf.VerifyData(data, signature));
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateSlhDsa_WithAKeyWithNoPrivateKey_Throws(string name)
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        using var slhDsa = SlhDsa.GenerateKey(GetAlgorithm(name));
        using var publicOnly = SlhDsa.ImportSubjectPublicKeyInfo(
            slhDsa.ExportSubjectPublicKeyInfo()
        );

        Assert.ThrowsAny<CryptographicException>(() =>
            Factory.CreateSlhDsa(new KeyMetadata(), publicOnly)
        );
    }

    [Fact]
    public void CreateSlhDsa_WithANullKey_Throws()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            Factory.CreateSlhDsa(new KeyMetadata(), null!)
        );

        Assert.Equal("key", exception.ParamName);
    }

    [Fact]
    public void CreateSlhDsa_WithACertificate_CreatesAKeyThatCarriesIt()
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        using var slhDsa = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);
        using var certificate = CreateCertificate();

        var key = Factory.CreateSlhDsa(new KeyMetadata(), slhDsa, certificate);

        Assert.Equal(certificate.RawData, key.CertificateRawData?.ToArray());
    }

    #endregion

    #region CreateSlhDsaPublicKey Tests

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateSlhDsaPublicKey_WithAKey_CreatesAKeyWithNoPrivateKey(string name)
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        using var slhDsa = SlhDsa.GenerateKey(GetAlgorithm(name));

        var key = Factory.CreateSlhDsaPublicKey(new KeyMetadata(), slhDsa);

        Assert.False(key.HasPrivateKey);
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateSlhDsaPublicKey_WithAKey_ExportsThePublicKey(string name)
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        using var slhDsa = SlhDsa.GenerateKey(GetAlgorithm(name));
        var key = Factory.CreateSlhDsaPublicKey(new KeyMetadata(), slhDsa);
        var rawPublicKey = new ArrayBufferWriter<byte>();

        key.ExportPublicKey(ref rawPublicKey);

        Assert.Equal(slhDsa.ExportSlhDsaPublicKey(), rawPublicKey.WrittenSpan.ToArray());
    }

    [Fact]
    public void CreateSlhDsaPublicKey_WithANullKey_Throws()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            Factory.CreateSlhDsaPublicKey(new KeyMetadata(), null!)
        );

        Assert.Equal("publicKey", exception.ParamName);
    }

    [Fact]
    public void CreateSlhDsaPublicKey_WithACertificate_CreatesAKeyThatCarriesIt()
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        using var slhDsa = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);
        using var certificate = CreateCertificate();

        var key = Factory.CreateSlhDsaPublicKey(new KeyMetadata(), slhDsa, certificate);

        Assert.Equal(certificate.RawData, key.CertificateRawData?.ToArray());
    }

    #endregion

    #region CreateSlhDsaPem Tests

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateSlhDsaPem_WithAPrivateKeyPem_CreatesAKeyWithAPrivateKey(string name)
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        using var slhDsa = SlhDsa.GenerateKey(GetAlgorithm(name));

        var key = Factory.CreateSlhDsaPem(new KeyMetadata(), slhDsa.ExportPkcs8PrivateKeyPem());

        Assert.True(key.HasPrivateKey);
    }

    [Fact]
    public void CreateSlhDsaPem_WhereThePlatformLacksTheAlgorithm_Throws()
    {
        Assert.SkipWhen(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaPresent);

        var pem = PemEncoding.WriteString("PRIVATE KEY", SlhDsaPkcs8);

        Assert.Throws<PlatformNotSupportedException>(() =>
            Factory.CreateSlhDsaPem(new KeyMetadata(), pem)
        );
    }

    #endregion

    #region CreateSlhDsaPkcs8 Tests

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateSlhDsaPkcs8_WithAPrivateKey_CreatesAKeyWithAPrivateKey(string name)
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        using var slhDsa = SlhDsa.GenerateKey(GetAlgorithm(name));

        var key = Factory.CreateSlhDsaPkcs8(new KeyMetadata(), slhDsa.ExportPkcs8PrivateKey());

        Assert.True(key.HasPrivateKey);
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateSlhDsaPkcs8_WithAPrivateKey_ExportsTheSamePkcs8(string name)
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        using var slhDsa = SlhDsa.GenerateKey(GetAlgorithm(name));
        var pkcs8 = slhDsa.ExportPkcs8PrivateKey();
        var key = Factory.CreateSlhDsaPkcs8(new KeyMetadata(), pkcs8);

        using var exported = key.ExportSlhDsa();

        Assert.Equal(pkcs8, exported.ExportPkcs8PrivateKey());
    }

    [Fact]
    public void CreateSlhDsaPkcs8_WhereThePlatformLacksTheAlgorithm_Throws()
    {
        Assert.SkipWhen(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaPresent);

        Assert.Throws<PlatformNotSupportedException>(() =>
            Factory.CreateSlhDsaPkcs8(new KeyMetadata(), SlhDsaPkcs8)
        );
    }

    #endregion

    #region CreateSlhDsaEncryptedPem Tests

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateSlhDsaEncryptedPem_RoundTripsTheKey(string name)
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        using var slhDsa = SlhDsa.GenerateKey(GetAlgorithm(name));
        var pem = slhDsa.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe);

        var key = Factory.CreateSlhDsaEncryptedPem(new KeyMetadata(), pem, Password);

        Assert.Equal(name, key.AlgorithmName);
        using var exported = key.ExportSlhDsa();
        Assert.Equal(slhDsa.ExportPkcs8PrivateKey(), exported.ExportPkcs8PrivateKey());
    }

    [Fact]
    public void CreateSlhDsaEncryptedPem_WithAnUnencryptedPrivateKey_Throws()
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        using var slhDsa = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);
        var pem = slhDsa.ExportPkcs8PrivateKeyPem();

        var exception = Assert.Throws<ArgumentException>(() =>
            Factory.CreateSlhDsaEncryptedPem(new KeyMetadata(), pem, Password)
        );

        Assert.Equal("chars", exception.ParamName);
    }

    [Fact]
    public void CreateSlhDsaEncryptedPem_WithAWrongPassword_Throws()
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        using var slhDsa = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);
        var pem = slhDsa.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe);

        Assert.ThrowsAny<CryptographicException>(() =>
            Factory.CreateSlhDsaEncryptedPem(new KeyMetadata(), pem, "wrong password")
        );
    }

    [Fact]
    public void CreateSlhDsaEncryptedPem_WhereThePlatformLacksTheAlgorithm_Throws()
    {
        Assert.SkipWhen(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaPresent);

        // The BCL refuses the platform before it decrypts, so any encrypted block shows the refusal.
        var pem = PemEncoding.WriteString("ENCRYPTED PRIVATE KEY", [0x30, 0x00]);

        Assert.Throws<PlatformNotSupportedException>(() =>
            Factory.CreateSlhDsaEncryptedPem(new KeyMetadata(), pem, Password)
        );
    }

    #endregion

    #region CreateSlhDsaEncryptedPkcs8 Tests

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateSlhDsaEncryptedPkcs8_RoundTripsTheKey(string name)
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        using var slhDsa = SlhDsa.GenerateKey(GetAlgorithm(name));
        var encrypted = slhDsa.ExportEncryptedPkcs8PrivateKey(Password, Pbe);

        var key = Factory.CreateSlhDsaEncryptedPkcs8(new KeyMetadata(), encrypted, Password);

        Assert.Equal(name, key.AlgorithmName);
        using var exported = key.ExportSlhDsa();
        Assert.Equal(slhDsa.ExportPkcs8PrivateKey(), exported.ExportPkcs8PrivateKey());
    }

    [Fact]
    public void CreateSlhDsaEncryptedPkcs8_WithAWrongPassword_Throws()
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        using var slhDsa = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);
        var encrypted = slhDsa.ExportEncryptedPkcs8PrivateKey(Password, Pbe);

        Assert.ThrowsAny<CryptographicException>(() =>
            Factory.CreateSlhDsaEncryptedPkcs8(new KeyMetadata(), encrypted, "wrong password")
        );
    }

    [Fact]
    public void CreateSlhDsaEncryptedPkcs8_WhereThePlatformLacksTheAlgorithm_Throws()
    {
        Assert.SkipWhen(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaPresent);

        // The BCL refuses the platform before it decrypts, so any bytes show the refusal.
        Assert.Throws<PlatformNotSupportedException>(() =>
            Factory.CreateSlhDsaEncryptedPkcs8(new KeyMetadata(), [0x30, 0x00], Password)
        );
    }

    #endregion

    #region CreateSlhDsaSpki Tests

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateSlhDsaSpki_WithASubjectPublicKeyInfo_CreatesAKeyWithNoPrivateKey(string name)
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        using var slhDsa = SlhDsa.GenerateKey(GetAlgorithm(name));

        var key = Factory.CreateSlhDsaSpki(new KeyMetadata(), slhDsa.ExportSubjectPublicKeyInfo());

        Assert.False(key.HasPrivateKey);
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void CreateSlhDsaSpki_WithASubjectPublicKeyInfo_ExportsTheSamePublicKey(string name)
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        using var slhDsa = SlhDsa.GenerateKey(GetAlgorithm(name));
        var key = Factory.CreateSlhDsaSpki(new KeyMetadata(), slhDsa.ExportSubjectPublicKeyInfo());

        using var exported = key.ExportSlhDsa();

        Assert.Equal(
            slhDsa.ExportSubjectPublicKeyInfoPem(),
            exported.ExportSubjectPublicKeyInfoPem()
        );
    }

    [Fact]
    public void CreateSlhDsaSpki_WhereThePlatformLacksTheAlgorithm_Throws()
    {
        Assert.SkipWhen(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaPresent);

        Assert.Throws<PlatformNotSupportedException>(() =>
            Factory.CreateSlhDsaSpki(new KeyMetadata(), SlhDsaSpki)
        );
    }

    #endregion

    #region DeserializeKeyMaterial Tests

    [Fact]
    public void DeserializeKeyMaterial_WithPkcs8_ReturnsAKeyWithAPrivateKey()
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        var key = Descriptor.DeserializeKeyMaterial(
            new KeyMetadata(),
            SecretEncodings.Pkcs8,
            SlhDsaPkcs8
        );

        Assert.True(Assert.IsAssignableFrom<SlhDsaSecretKey>(key).HasPrivateKey);
    }

    [Fact]
    public void DeserializeKeyMaterial_WithPkcs8_ReturnsTheKeyOfTheEncodedParameterSet()
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        var key = Descriptor.DeserializeKeyMaterial(
            new KeyMetadata(),
            SecretEncodings.Pkcs8,
            SlhDsaPkcs8
        );

        var slhDsaKey = Assert.IsAssignableFrom<SlhDsaSecretKey>(key);
        Assert.Equal("SLH-DSA-SHA2-128s", slhDsaKey.AlgorithmName);
        Assert.Equal(32 * 8, slhDsaKey.KeySizeBits);
    }

    [Fact]
    public void DeserializeKeyMaterial_WithPkcs8_ExportsTheSubjectPublicKeyInfoOfTheKey()
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        var key = Descriptor.DeserializeKeyMaterial(
            new KeyMetadata(),
            SecretEncodings.Pkcs8,
            SlhDsaPkcs8
        );

        Assert.Equal(SlhDsaSpki, Descriptor.ExportPublicKey(key)?.SubjectPublicKeyInfo.ToArray());
    }

    [Fact]
    public void DeserializeKeyMaterial_WithSpki_ReturnsAKeyWithNoPrivateKey()
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        var key = Descriptor.DeserializeKeyMaterial(
            new KeyMetadata(),
            SecretEncodings.Spki,
            SlhDsaSpki
        );

        Assert.False(Assert.IsAssignableFrom<SlhDsaSecretKey>(key).HasPrivateKey);
    }

    [Fact]
    public void DeserializeKeyMaterial_WithSpki_ReturnsTheKeyOfTheEncodedParameterSet()
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        var key = Descriptor.DeserializeKeyMaterial(
            new KeyMetadata(),
            SecretEncodings.Spki,
            SlhDsaSpki
        );

        var slhDsaKey = Assert.IsAssignableFrom<SlhDsaSecretKey>(key);
        Assert.Equal("SLH-DSA-SHA2-128s", slhDsaKey.AlgorithmName);
        Assert.Equal(32 * 8, slhDsaKey.KeySizeBits);
    }

    [Fact]
    public void DeserializeKeyMaterial_WithPkcs8_WhereThePlatformLacksTheAlgorithm_Throws()
    {
        Assert.SkipWhen(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaPresent);

        Assert.Throws<PlatformNotSupportedException>(() =>
            Descriptor.DeserializeKeyMaterial(new KeyMetadata(), SecretEncodings.Pkcs8, SlhDsaPkcs8)
        );
    }

    [Fact]
    public void DeserializeKeyMaterial_WithAnUnsupportedEncoding_Throws()
    {
        var exception = Assert.Throws<InvalidOperationException>(() =>
            Descriptor.DeserializeKeyMaterial(new KeyMetadata(), SecretEncodings.SymmetricRaw, [1])
        );

        Assert.Equal(
            $"The '{SecretEncodings.SymmetricRaw}' encoding is not supported for an SLH-DSA secret.",
            exception.Message
        );
    }

    #endregion

    #region ExportPublicKey Tests

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void ExportPublicKey_WithAnSlhDsaKey_ReturnsItsSubjectPublicKeyInfo(string name)
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        using var slhDsa = SlhDsa.GenerateKey(GetAlgorithm(name));
        var key = Factory.CreateSlhDsa(new KeyMetadata(), slhDsa);

        var exported = Descriptor.ExportPublicKey(key);

        Assert.Equal(slhDsa.ExportSubjectPublicKeyInfo(), exported?.SubjectPublicKeyInfo.ToArray());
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
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        var algorithm = GetAlgorithm(name);
        using var slhDsa = SlhDsa.GenerateKey(algorithm);

        var imported = Import(SecretKeyImportFormats.Pem, slhDsa.ExportSubjectPublicKeyInfoPem());

        Assert.Equal(algorithm.PublicKeySizeInBytes * 8, imported.KeySizeBits);
    }

    [Fact]
    public void ImportPublicKeyMaterial_WhereThePlatformLacksTheAlgorithm_Throws()
    {
        Assert.SkipWhen(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaPresent);

        Assert.Throws<PlatformNotSupportedException>(() =>
            Import(SecretKeyImportFormats.Pem, SlhDsaPublicKeyPem)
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
            $"The import format '{SecretKeyImportFormats.Certificate}' is not supported for SLH-DSA keys.",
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
            "Only 'PUBLIC KEY' PEM material may be imported for SLH-DSA keys; got 'PRIVATE KEY'.",
            exception.Message
        );
    }

    [Fact]
    public void ImportPublicKeyMaterial_WithThePublicKeyPemOfAnotherAlgorithm_Throws()
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pem = ecdsa.ExportSubjectPublicKeyInfoPem();

        var exception = Assert.Throws<ArgumentException>(() =>
            Import(SecretKeyImportFormats.Pem, pem)
        );

        Assert.Equal("The supplied PEM is not a supported SLH-DSA public key.", exception.Message);
        Assert.IsAssignableFrom<CryptographicException>(exception.InnerException);
    }

    #endregion

    #region GenerateKey Tests

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void GenerateKey_WithAParameterSet_CreatesAKeyWithAPrivateKey(string name)
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        var catalog = ServiceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        var parameters = new SecretKeyGenerationParameters
        {
            KeySizeBits = GetAlgorithm(name).PublicKeySizeInBytes * 8,
            Curve = name,
        };

        var key = catalog.GenerateKey(SecretKeyTypes.SlhDsa, new KeyMetadata(), parameters);

        Assert.True(Assert.IsAssignableFrom<SlhDsaSecretKey>(key).HasPrivateKey);
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void GenerateKey_WithAParameterSet_CreatesAKeyOfThatParameterSet(string name)
    {
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        var catalog = ServiceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        var parameters = new SecretKeyGenerationParameters
        {
            KeySizeBits = GetAlgorithm(name).PublicKeySizeInBytes * 8,
            Curve = name,
        };

        var key = catalog.GenerateKey(SecretKeyTypes.SlhDsa, new KeyMetadata(), parameters);

        Assert.Equal(name, Assert.IsAssignableFrom<SlhDsaSecretKey>(key).AlgorithmName);
    }

    [Theory]
    [MemberData(nameof(ParameterSetNames))]
    public void GenerateKey_WhereThePlatformLacksTheAlgorithm_Throws(string name)
    {
        Assert.SkipWhen(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaPresent);

        var catalog = ServiceProvider.GetRequiredService<ISecretKeyTypeCatalog>();
        var parameters = new SecretKeyGenerationParameters
        {
            KeySizeBits = GetAlgorithm(name).PublicKeySizeInBytes * 8,
            Curve = name,
        };

        Assert.Throws<PlatformNotSupportedException>(() =>
            catalog.GenerateKey(SecretKeyTypes.SlhDsa, new KeyMetadata(), parameters)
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
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        var keyWriter = new ArrayBufferWriter<byte>();
        var parameters = new SecretKeyGenerationParameters
        {
            KeySizeBits = GetAlgorithm(name).PublicKeySizeInBytes * 8,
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
        Assert.SkipUnless(SlhDsa.IsSupported, PostQuantumSkipReasons.SlhDsaMissing);

        var keyWriter = new ArrayBufferWriter<byte>();
        var parameters = new SecretKeyGenerationParameters
        {
            KeySizeBits = GetAlgorithm(name).PublicKeySizeInBytes * 8,
            Curve = name,
        };

        using var material = Descriptor.GenerateKeyMaterial(parameters, ref keyWriter);

        using var written = SlhDsa.ImportPkcs8PrivateKey(keyWriter.WrittenSpan);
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
        384,
        "SLH-DSA-SHA2-128s",
        "The SLH-DSA key size '384' bits is invalid for the parameter set 'SLH-DSA-SHA2-128s', whose keys are 256 bits."
    )]
    [InlineData(
        256,
        "SLH-DSA-SHA2-128x",
        "The SLH-DSA parameter set 'SLH-DSA-SHA2-128x' is not supported; expected a SHA2 or SHAKE parameter set, such as 'SLH-DSA-SHA2-128s'."
    )]
    [InlineData(
        256,
        null,
        "The SLH-DSA key size '256' bits does not select a parameter set; name the parameter set, such as 'SLH-DSA-SHA2-128s'."
    )]
    [InlineData(512, "SLH-DSA-SHAKE-256f", null)]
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
    public void KeyType_OfADefaultKey_IsSlhDsa()
    {
        Assert.Equal(SecretKeyTypes.SlhDsa, CreatePrivateKey().KeyType);
    }

    [Fact]
    public void KeyType_OfAPublicKey_IsSlhDsa()
    {
        Assert.Equal(SecretKeyTypes.SlhDsa, CreatePublicKey().KeyType);
    }

    #endregion

    #region KeySizeBits Property Tests

    [Fact]
    public void KeySizeBits_OfADefaultKey_IsThePublicKeySizeInBits()
    {
        Assert.Equal(32 * 8, CreatePrivateKey().KeySizeBits);
    }

    [Fact]
    public void KeySizeBits_OfAPublicKey_IsThePublicKeySizeInBits()
    {
        Assert.Equal(32 * 8, CreatePublicKey().KeySizeBits);
    }

    #endregion

    #region AlgorithmName Property Tests

    [Fact]
    public void AlgorithmName_OfAPublicKey_IsTheParameterSetName()
    {
        Assert.Equal("SLH-DSA-SHA2-128s", CreatePublicKey().AlgorithmName);
    }

    #endregion

    #region SlhDsaSecretKey ExportPublicKey Tests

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
    public void KeyClrType_OfTheDescriptor_IsSlhDsaSecretKey()
    {
        Assert.Equal(typeof(SlhDsaSecretKey), Descriptor.KeyClrType);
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
