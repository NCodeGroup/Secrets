// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using NCode.Buffers;
using NCode.Secrets.KeyMaterial;
using NCode.Secrets.Keys;
using NCode.Secrets.KeyTypes;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Site;

// The samples of docs/site/guides/extend-the-model.mdx.
public class ExtendTheModelSamples
{
    [Fact]
    public async Task SiteRegisterKeyTypeSample_Runs()
    {
        // begin-snippet: SiteRegisterKeyType
        var services = new ServiceCollection();
        services.AddSecretsLibrary();
        var otpSeedDescriptor = ServiceDescriptor.Singleton<
            ISecretKeyTypeDescriptor,
            OtpSeedKeyTypeDescriptor
        >();
        services.TryAddEnumerable(otpSeedDescriptor);
        await using var provider = services.BuildServiceProvider();

        var catalog = provider.GetRequiredService<ISecretKeyTypeCatalog>();
        var seed = catalog.GenerateKey(
            OtpSeedKeyTypeDescriptor.OtpSeed,
            new KeyMetadata { KeyId = "otp-2027" },
            new SecretKeyGenerationParameters { KeySizeBits = 160 }
        );
        // end-snippet

        var otpSeed = Assert.IsType<OtpSeedKey>(seed);
        Assert.Equal(OtpSeedKeyTypeDescriptor.OtpSeed, otpSeed.KeyType);
        Assert.Equal(160, otpSeed.KeySizeBits);
    }

    [Fact]
    public async Task SiteUseRemoteKeyProviderSample_Runs()
    {
        var services = new ServiceCollection();
        // The stand-in for the key management service, which a real provider reaches through its client.
        services.AddSingleton<ExampleKmsService>();

        // begin-snippet: SiteUseRemoteKeyProvider
        services.AddSecretsLibrary();
        var providerDescriptor = ServiceDescriptor.Singleton<
            IRemoteKeyProvider,
            ExampleKmsProvider
        >();
        services.TryAddEnumerable(providerDescriptor);
        var sourceDescriptor = ServiceDescriptor.Singleton<
            IRemoteKeyDescriptorSource,
            ExampleKmsDescriptors
        >();
        services.TryAddEnumerable(sourceDescriptor);
        await using var provider = services.BuildServiceProvider();

        // Find the provider and its row, then read the key's public half from the service.
        var resolver = provider.GetRequiredService<IRemoteKeyResolver>();
        var resolution = resolver.Resolve(
            new RemoteKeyAlgorithmSelector
            {
                Provider = ExampleKmsProvider.ProviderName,
                Algorithm = "ES256",
                SecretType = SecretKeyTypes.Ecc,
                KeySizeBits = 256,
                Curve = "P-256",
            }
        );
        var binding = resolution.Bind(ExampleKmsService.KeyId);
        var key = await resolver.ReadKeyAsync(
            binding,
            new KeyMetadata { KeyId = "signing-2027" },
            CancellationToken.None
        );

        // Sign through the service: the private half never leaves it.
        var remoteKey = (IRemoteSecretKey)key;
        var data = SecureEncoding.UTF8.GetBytes("Hello, NCode.Secrets");
        var signature = new byte[64];
        var written = await remoteKey.SignAsync("ES256", data, signature, CancellationToken.None);
        // end-snippet

        var eccKey = Assert.IsAssignableFrom<EccSecretKey>(key);
        using var verifier = eccKey.ExportECDsa();
        var signed = signature[..written];
        var valid = verifier.VerifyData(data, signed, HashAlgorithmName.SHA256);
        Assert.True(valid);
        Assert.False(eccKey.HasPrivateKey);
    }
}

// begin-snippet: SiteCustomKeyType
// The seed of a one-time password generator (RFC 6238): a key type of its own, its material encrypted in memory.
public sealed class OtpSeedKey(
    ISecretKeyMaterialProtector protector,
    KeyMetadata metadata,
    int keySizeBytes,
    ReadOnlyMemory<byte> protectedSeed
) : SymmetricSecretKey
{
    private ISecretKeyMaterialProtector Protector { get; } = protector;

    private ReadOnlyMemory<byte> ProtectedSeed { get; } = protectedSeed;

    public override string KeyType => OtpSeedKeyTypeDescriptor.OtpSeed;

    public override KeyMetadata Metadata { get; } = metadata;

    public override int KeySizeBits => KeySizeBytes * 8;

    public override int KeySizeBytes { get; } = keySizeBytes;

    // Writes the seed in plaintext into the caller's writer, which the caller clears after use.
    public override void ExportPrivateKey<TWriter>(ref TWriter destination) =>
        Protector.Unprotect(ProtectedSeed.Span, ref destination);
}

// The descriptor that registers the key type: it validates, generates and reads back an otp-seed key.
public sealed class OtpSeedKeyTypeDescriptor(ISecretKeyMaterialProtector protector)
    : SecretKeyTypeDescriptor
{
    public const string OtpSeed = "otp-seed";

    private const int SeedSizeBytes = 20;

    private ISecretKeyMaterialProtector Protector { get; } = protector;

    public override string KeyType => OtpSeed;

    public override Type KeyClrType => typeof(OtpSeedKey);

    public override string? ValidateGeneration(SecretKeyGenerationParameters parameters) =>
        RejectCurveIfPresent(parameters)
        ?? (parameters.KeySizeBits == SeedSizeBytes * 8 ? null : "An otp-seed key is 160 bits.");

    public override GeneratedSecretKeyMaterial GenerateKeyMaterial<TWriter>(
        SecretKeyGenerationParameters parameters,
        ref TWriter keyMaterial
    )
    {
        var span = keyMaterial.GetSpan(SeedSizeBytes);
        RandomNumberGenerator.Fill(span[..SeedSizeBytes]);
        keyMaterial.Advance(SeedSizeBytes);
        return new GeneratedSecretKeyMaterial
        {
            KeySizeBits = SeedSizeBytes * 8,
            SecretEncoding = SecretEncodings.SymmetricRaw,
            SecretMaterial = null,
            PublicKey = null,
        };
    }

    public override SecretKey DeserializeKeyMaterial(
        KeyMetadata metadata,
        string secretEncoding,
        ReadOnlySpan<byte> keyMaterial
    )
    {
        if (secretEncoding != SecretEncodings.SymmetricRaw)
            throw new InvalidOperationException(
                $"An otp-seed key is stored as '{SecretEncodings.SymmetricRaw}', not '{secretEncoding}'."
            );

        var protectedSeed = Protector.Protect(keyMaterial);
        return new OtpSeedKey(Protector, metadata, keyMaterial.Length, protectedSeed);
    }
}

// end-snippet

// begin-snippet: SiteRemoteKeyProvider
// The provider of a key management service that no package of the library reaches. It reads a key's public half and
// signs through the service; its other members are in the second part of the class, below.
public sealed partial class ExampleKmsProvider(ExampleKmsService service) : IRemoteKeyProvider
{
    public const string ProviderName = "example-kms";

    private ExampleKmsService Service { get; } = service;

    public string Name => ProviderName;

    public ValueTask GetPublicKeyAsync(
        RemotePublicKeyRequest request,
        IBufferWriter<byte> subjectPublicKeyInfo,
        CancellationToken cancellationToken
    )
    {
        var publicKey = Service.GetPublicKey(request.KeyId);
        subjectPublicKeyInfo.Write(publicKey);
        return ValueTask.CompletedTask;
    }

    public ValueTask<int> SignAsync(
        RemoteSignatureRequest request,
        Memory<byte> signature,
        CancellationToken cancellationToken
    )
    {
        var written = Service.Sign(request.KeyId, request.Data.Span, signature.Span);
        return ValueTask.FromResult(written);
    }
}

// Describes the provider, which creates no keys, and its one row: ES256 with a P-256 key.
public sealed class ExampleKmsDescriptors : IRemoteKeyDescriptorSource
{
    public IEnumerable<RemoteKeyProviderDescriptor> Providers { get; } =
    [new() { Name = ExampleKmsProvider.ProviderName, CreatesKeys = false }];

    public IEnumerable<RemoteKeyAlgorithm> Algorithms { get; } =
    [
        new RemoteSigningAlgorithm
        {
            Provider = ExampleKmsProvider.ProviderName,
            Algorithm = "ES256",
            SecretType = SecretKeyTypes.Ecc,
            KeySizeBits = 256,
            Curve = "P-256",
            KeySpec = "EC_P256",
            SigningAlgorithm = "ECDSA_SHA_256",
        },
    ];
}

// end-snippet

// The members of the sample provider that its service doesn't offer.
public sealed partial class ExampleKmsProvider
{
    public bool IsInLocation(string keyId) => false;

    public ValueTask<RemoteKeyCreationResult> CreateKeyAsync(
        RemoteKeyCreationRequest request,
        CancellationToken cancellationToken
    ) => throw new InvalidOperationException("The example-kms provider creates no keys.");

    public IAsyncEnumerable<RemoteKeyListing> ListKeysAsync(
        RemoteKeyListRequest request,
        CancellationToken cancellationToken
    ) => throw new InvalidOperationException("The example-kms provider creates no keys to list.");

    public ValueTask RetagKeyAsync(
        string keyId,
        string deployment,
        CancellationToken cancellationToken
    ) => throw new InvalidOperationException("The example-kms provider tags no keys.");

    public ValueTask DestroyKeyAsync(string keyId, CancellationToken cancellationToken) =>
        throw new InvalidOperationException("The example-kms provider destroys no keys.");

    public ValueTask<int> DecryptAsync(
        RemoteDecryptionRequest request,
        Memory<byte> plaintext,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException("The example-kms service does not decrypt.");

    public ValueTask<int> DeriveSharedSecretAsync(
        RemoteKeyAgreementRequest request,
        Memory<byte> sharedSecret,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException("The example-kms service does not agree keys.");
}

// The stand-in for the key management service: one P-256 key whose private half stays in it.
public sealed class ExampleKmsService : IDisposable
{
    public const string KeyId = "example-key-1";

    private ECDsa Key { get; } = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public byte[] GetPublicKey(string keyId)
    {
        CheckKeyId(keyId);
        return Key.ExportSubjectPublicKeyInfo();
    }

    public int Sign(string keyId, ReadOnlySpan<byte> data, Span<byte> signature)
    {
        CheckKeyId(keyId);
        return Key.SignData(data, signature, HashAlgorithmName.SHA256);
    }

    public void Dispose() => Key.Dispose();

    private static void CheckKeyId(string keyId)
    {
        if (keyId != KeyId)
            throw new CryptographicException($"The service holds no key '{keyId}'.");
    }
}
