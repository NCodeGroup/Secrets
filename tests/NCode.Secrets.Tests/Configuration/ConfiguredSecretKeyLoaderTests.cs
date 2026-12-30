// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NCode.Buffers;
using NCode.Secrets.Configuration;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.Configuration;

// See ADR-1598 decisions 2 and 4.
public class ConfiguredSecretKeyLoaderTests : BaseTests
{
    private const string Password = "correct horse battery staple";

    private static PbeParameters Pbe { get; } =
        new(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, iterationCount: 1000);

    private string Folder { get; } =
        Directory.CreateTempSubdirectory("ncode-secrets-configured-keys-").FullName;

    protected override void Dispose(bool disposing)
    {
        if (disposing)
            Directory.Delete(Folder, recursive: true);
        base.Dispose(disposing);
    }

    private DefaultSecretKeyFactory CreateSecretKeyFactory() =>
        new(SecretKeyMaterialProtector, new DefaultEccCurveCatalog([]));

    private ConfiguredSecretKeyLoader CreateLoader(IRemoteKeyResolver? remoteKeyResolver = null)
    {
        var resolver = remoteKeyResolver ?? CreateStrictMock<IRemoteKeyResolver>().Object;
        var factory = CreateSecretKeyFactory();
        return new ConfiguredSecretKeyLoader(factory, resolver);
    }

    private string WriteFile(string name, string text)
    {
        var path = Path.Combine(Folder, name);
        File.WriteAllText(path, text, SecureEncoding.UTF8);
        return path;
    }

    private string WriteFile(string name, byte[] bytes)
    {
        var path = Path.Combine(Folder, name);
        File.WriteAllBytes(path, bytes);
        return path;
    }

    private static async ValueTask<InvalidOperationException> LoadRefusedAsync(
        ConfiguredSecretKeyLoader loader,
        ConfiguredSecretKeyOptions entry,
        CancellationToken cancellationToken
    ) =>
        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await loader.LoadAsync([entry], cancellationToken)
        );

    private static string E(int index, string keyId) =>
        $"The secret key entry SecretProtection:Keys:{index} with the key id '{keyId}'";

    private static ConfiguredSecretKeyOptions CreateRemoteEntry(
        string reference,
        string algorithm = "RS256",
        string keyType = "rsa",
        int keySizeBits = 2048,
        string? curve = null
    ) =>
        new()
        {
            KeyId = "kms-1",
            Algorithm = algorithm,
            RemoteKey = new ConfiguredRemoteKeyOptions
            {
                Reference = reference,
                KeyType = keyType,
                KeySizeBits = keySizeBits,
                Curve = curve,
            },
        };

    #region LoadAsync Tests

    [Fact]
    public async Task LoadAsync_WithAPemFile_LoadsTheKeyWithItsMetadata()
    {
        using var rsa = RSA.Create(2048);
        var pem = rsa.ExportPkcs8PrivateKeyPem();
        var path = WriteFile("rsa.pem", pem);
        var activatesWhen = new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var retiresWhen = activatesWhen.AddDays(365);
        var expiresWhen = activatesWhen.AddDays(395);
        var entry = new ConfiguredSecretKeyOptions
        {
            KeyId = "signing-2027",
            Use = "sig",
            Algorithm = "RS256",
            ActivatesWhen = activatesWhen,
            RetiresWhen = retiresWhen,
            ExpiresWhen = expiresWhen,
            PemFile = path,
        };

        var keys = await CreateLoader().LoadAsync([entry], CancellationToken.None);

        var single = Assert.Single(keys);
        var key = Assert.IsAssignableFrom<RsaSecretKey>(single);
        Assert.True(key.HasPrivateKey);
        var expected = new KeyMetadata
        {
            KeyId = "signing-2027",
            Use = "sig",
            Algorithm = "RS256",
            ActivatesWhen = activatesWhen,
            RetiresWhen = retiresWhen,
            ExpiresWhen = expiresWhen,
        };
        Assert.Equal(expected, key.Metadata);
    }

    [Fact]
    public async Task LoadAsync_WithARelativePemFile_ReadsItFromTheBaseDirectory()
    {
        using var rsa = RSA.Create(2048);
        var pem = rsa.ExportPkcs8PrivateKeyPem();
        var name = $"ncode-secrets-{Guid.NewGuid():N}.pem";
        var path = Path.Combine(AppContext.BaseDirectory, name);
        File.WriteAllText(path, pem, SecureEncoding.UTF8);
        try
        {
            var entry = new ConfiguredSecretKeyOptions { KeyId = "relative", PemFile = name };

            var keys = await CreateLoader().LoadAsync([entry], CancellationToken.None);

            var single = Assert.Single(keys);
            Assert.Equal("relative", single.KeyId);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task LoadAsync_WithAnEncryptedPemFileAndItsPassword_LoadsTheKey()
    {
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
        var pem = ecdh.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe);
        var path = WriteFile("ecc.pem", pem);
        var entry = new ConfiguredSecretKeyOptions
        {
            KeyId = "ecc-1",
            PemFile = path,
            Password = Password,
        };

        var keys = await CreateLoader().LoadAsync([entry], CancellationToken.None);

        var single = Assert.Single(keys);
        var key = Assert.IsAssignableFrom<EccSecretKey>(single);
        Assert.True(key.HasPrivateKey);
        Assert.Equal("ecc-1", key.KeyId);
    }

    [Fact]
    public async Task LoadAsync_WithAPkcs12FileAndItsPassword_LoadsTheKey()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=test",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        var now = DateTimeOffset.UtcNow;
        var notBefore = now.AddDays(-1);
        var notAfter = now.AddDays(1);
        using var certificate = request.CreateSelfSigned(notBefore, notAfter);
        var pfx = certificate.Export(X509ContentType.Pkcs12, Password);
        var path = WriteFile("rsa.pfx", pfx);
        var entry = new ConfiguredSecretKeyOptions
        {
            KeyId = "pfx-1",
            Pkcs12File = path,
            Password = Password,
        };

        var keys = await CreateLoader().LoadAsync([entry], CancellationToken.None);

        var single = Assert.Single(keys);
        var key = Assert.IsAssignableFrom<RsaSecretKey>(single);
        Assert.True(key.HasPrivateKey);
        Assert.Equal("pfx-1", key.KeyId);
    }

    [Fact]
    public async Task LoadAsync_WithASymmetricKey_LoadsTheKey()
    {
        var entry = new ConfiguredSecretKeyOptions
        {
            KeyId = "oct-1",
            SymmetricKey = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
        };

        var keys = await CreateLoader().LoadAsync([entry], CancellationToken.None);

        var single = Assert.Single(keys);
        var key = Assert.IsAssignableFrom<SymmetricSecretKey>(single);
        Assert.Equal(256, key.KeySizeBits);
        Assert.Equal("oct-1", key.KeyId);
    }

    [Fact]
    public async Task LoadAsync_ReturnsAnImmutableArray()
    {
        var entry = new ConfiguredSecretKeyOptions { KeyId = "oct-1", SymmetricKey = "AQID" };

        var keys = await CreateLoader().LoadAsync([entry], CancellationToken.None);

        Assert.IsType<ImmutableArray<SecretKey>>(keys);
    }

    [Fact]
    public async Task LoadAsync_WithARemoteKey_ReadsItThroughTheResolver()
    {
        var services = RemoteKeyServices.Create(
            RemoteKeyProviderNames.AwsKms,
            isDescribed: true,
            [new(typeof(IRemotePublicKeyReader), CreateStrictMock<IRemotePublicKeyReader>().Object)]
        );

        var row = new RemoteSigningAlgorithm
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "ES256",
            SecretType = SecretKeyTypes.Ecc,
            KeySizeBits = 256,
            Curve = "P-256",
            KeySpec = "ECC_NIST_P256",
            SigningAlgorithm = "ECDSA_SHA_256",
        };

        var metadata = new KeyMetadata { KeyId = "kms-1", Algorithm = "ES256" };
        var expected = CreateSecretKeyFactory().CreateSymmetric(metadata, [1, 2, 3]);

        var resolver = CreateStrictMock<IRemoteKeyResolver>();
        resolver
            .Setup(x => x.Resolve(row.Selector))
            .Returns(new RemoteKeyResolution { Services = services, Algorithm = row })
            .Verifiable();
        resolver
            .Setup(x =>
                x.ReadKeyAsync(
                    It.Is<RemoteKeyBinding>(binding =>
                        binding.Reference.KeyId == "alias/signing" && binding.Algorithm == row
                    ),
                    metadata,
                    It.IsAny<CancellationToken>()
                )
            )
            .ReturnsAsync(expected)
            .Verifiable();

        var entry = CreateRemoteEntry(
            "aws-kms:alias/signing",
            algorithm: "ES256",
            keyType: "ecc",
            keySizeBits: 256,
            curve: "P-256"
        );

        var keys = await CreateLoader(resolver.Object).LoadAsync([entry], CancellationToken.None);

        var single = Assert.Single(keys);
        Assert.Same(expected, single);
    }

    [Fact]
    public async Task LoadAsync_WithAMissingFile_FailsNamingTheEntryOnly()
    {
        var entry = new ConfiguredSecretKeyOptions
        {
            KeyId = "missing",
            PemFile = Path.Combine(Folder, "missing.pem"),
        };

        var loader = CreateLoader();
        var exception = await LoadRefusedAsync(loader, entry, CancellationToken.None);

        var prefix = E(0, "missing");
        Assert.Equal($"{prefix} is refused: its file does not exist.", exception.Message);
        Assert.Null(exception.InnerException);
    }

    [Fact]
    public async Task LoadAsync_WithAWrongPassword_FailsWithoutQuotingThePassword()
    {
        using var rsa = RSA.Create(2048);
        var pem = rsa.ExportEncryptedPkcs8PrivateKeyPem(Password, Pbe);
        var path = WriteFile("rsa.pem", pem);
        var entry = new ConfiguredSecretKeyOptions
        {
            KeyId = "rsa-1",
            PemFile = path,
            Password = "wrong password",
        };

        var loader = CreateLoader();
        var exception = await LoadRefusedAsync(loader, entry, CancellationToken.None);

        var prefix = E(0, "rsa-1");
        Assert.Equal(
            $"{prefix} is refused: its material is not a key the key model reads, or its password is wrong.",
            exception.Message
        );
        Assert.Null(exception.InnerException);
    }

    [Fact]
    public async Task LoadAsync_WithAFileThatHoldsNoKey_FailsWithoutQuotingIt()
    {
        var path = WriteFile("not-a-key.pem", "not a key");
        var entry = new ConfiguredSecretKeyOptions { KeyId = "text", PemFile = path };

        var loader = CreateLoader();
        var exception = await LoadRefusedAsync(loader, entry, CancellationToken.None);

        var prefix = E(0, "text");
        Assert.Equal(
            $"{prefix} is refused: its material is not a key the key model reads.",
            exception.Message
        );
    }

    [Fact]
    public async Task LoadAsync_WithAFolderAsItsFile_FailsAsAFileThatCannotBeRead()
    {
        var entry = new ConfiguredSecretKeyOptions { KeyId = "folder", Pkcs12File = Folder };

        var loader = CreateLoader();
        var exception = await LoadRefusedAsync(loader, entry, CancellationToken.None);

        var prefix = E(0, "folder");
        Assert.Equal($"{prefix} is refused: its file cannot be read.", exception.Message);
    }

    [Fact]
    public async Task LoadAsync_WithASymmetricKeyThatIsNotBase64Url_FailsWithoutQuotingIt()
    {
        var entry = new ConfiguredSecretKeyOptions
        {
            KeyId = "oct-1",
            SymmetricKey = "not base64url!",
        };

        var loader = CreateLoader();
        var exception = await LoadRefusedAsync(loader, entry, CancellationToken.None);

        var prefix = E(0, "oct-1");
        Assert.Equal(
            $"{prefix} is refused: its material is not a key the key model reads.",
            exception.Message
        );
        Assert.DoesNotContain("base64url!", exception.Message);
    }

    [Fact]
    public async Task LoadAsync_WithARemoteKeyTheResolverRefuses_KeepsTheRefusalAsItsInnerException()
    {
        var refusal = new RemoteKeyRefusedException(
            "The remote key provider 'aws-kms' is not registered."
        );
        var resolver = CreateStrictMock<IRemoteKeyResolver>();
        resolver
            .Setup(x => x.Resolve(It.IsAny<RemoteKeyAlgorithmSelector>()))
            .Throws(refusal)
            .Verifiable();
        var entry = CreateRemoteEntry("aws-kms:key-1");

        var loader = CreateLoader(resolver.Object);
        var exception = await LoadRefusedAsync(loader, entry, CancellationToken.None);

        var prefix = E(0, "kms-1");
        Assert.Equal(
            $"{prefix} is refused: the remote key resolver refuses it.",
            exception.Message
        );
        Assert.Same(refusal, exception.InnerException);
    }

    [Fact]
    public async Task LoadAsync_WithACancelledToken_ThrowsTheCancellationUnwrapped()
    {
        using var cancellationTokenSource = new CancellationTokenSource();
        await cancellationTokenSource.CancelAsync();
        var cancellationToken = cancellationTokenSource.Token;
        var entry = new ConfiguredSecretKeyOptions { KeyId = "oct-1", SymmetricKey = "AQID" };
        var loader = CreateLoader();

        var exception = await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await loader.LoadAsync([entry], cancellationToken)
        );

        Assert.Equal(cancellationToken, exception.CancellationToken);
    }

    [Fact]
    public async Task LoadAsync_WhenTheCallerCancels_DoesNotWrapTheCancellation()
    {
        using var cancellationTokenSource = new CancellationTokenSource();
        var cancellationToken = cancellationTokenSource.Token;
        var cancellation = new OperationCanceledException(cancellationToken);
        var resolver = CreateStrictMock<IRemoteKeyResolver>();
        resolver
            .Setup(x => x.Resolve(It.IsAny<RemoteKeyAlgorithmSelector>()))
            .Callback(cancellationTokenSource.Cancel)
            .Throws(cancellation)
            .Verifiable();
        var loader = CreateLoader(resolver.Object);
        var entry = CreateRemoteEntry("aws-kms:key-1");

        var exception = await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await loader.LoadAsync([entry], cancellationToken)
        );

        Assert.Same(cancellation, exception);
    }

    [Fact]
    public async Task LoadAsync_WhenTheRemoteKeyTimesOut_RefusesTheEntry()
    {
        var timeout = new TaskCanceledException("The service did not answer in time.");
        var resolver = CreateStrictMock<IRemoteKeyResolver>();
        resolver
            .Setup(x => x.Resolve(It.IsAny<RemoteKeyAlgorithmSelector>()))
            .Throws(timeout)
            .Verifiable();
        var loader = CreateLoader(resolver.Object);
        var entry = CreateRemoteEntry("aws-kms:key-1");

        var exception = await LoadRefusedAsync(loader, entry, CancellationToken.None);

        var prefix = E(0, "kms-1");
        Assert.Equal(
            $"{prefix} is refused: its read was cancelled or timed out.",
            exception.Message
        );
        Assert.Same(timeout, exception.InnerException);
    }

    [Fact]
    public async Task LoadAsync_WithAnInvalidRemoteReference_Fails()
    {
        var entry = CreateRemoteEntry("no-colon");

        var loader = CreateLoader();
        var exception = await LoadRefusedAsync(loader, entry, CancellationToken.None);

        var prefix = E(0, "kms-1");
        Assert.Equal(
            $"{prefix} is refused: the remote key resolver refuses it.",
            exception.Message
        );
    }

    [Fact]
    public async Task LoadAsync_WithoutASource_Fails()
    {
        var entry = new ConfiguredSecretKeyOptions { KeyId = "empty" };

        var loader = CreateLoader();
        var exception = await LoadRefusedAsync(loader, entry, CancellationToken.None);

        var prefix = E(0, "empty");
        Assert.Equal($"{prefix} is refused: it cannot be loaded.", exception.Message);
    }

    [Fact]
    public async Task LoadAsync_WhenTheSecondEntryIsRefused_NamesItsIndex()
    {
        var first = new ConfiguredSecretKeyOptions { KeyId = "oct-1", SymmetricKey = "AQID" };
        var second = new ConfiguredSecretKeyOptions
        {
            KeyId = "missing",
            PemFile = Path.Combine(Folder, "missing.pem"),
        };

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await CreateLoader().LoadAsync([first, second], CancellationToken.None)
        );

        var prefix = E(1, "missing");
        Assert.StartsWith(prefix, exception.Message);
    }

    #endregion
}
