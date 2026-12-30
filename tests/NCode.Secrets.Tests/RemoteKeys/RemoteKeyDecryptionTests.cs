// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Security.Cryptography;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.RemoteKeys;

// See ADR-1575.
public class RemoteKeyDecryptionTests : BaseTests
{
    private const string KeyId = "key-1";

    private const string RefusedBufferNotCleared =
        "The refused result's buffer still holds the provider's bytes.";

    private static byte[] Ciphertext { get; } = [1, 2, 3, 4];

    private static byte[] PeerPublicKey { get; } = [5, 6, 7, 8];

    private static RemoteDecryptionAlgorithm DecryptionRow { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "RSA-OAEP-256",
            SecretType = "rsa",
            KeySizeBits = 2048,
            KeySpec = "RSA_2048",
            EncryptionAlgorithm = "RSAES_OAEP_SHA_256",
        };

    private static RemoteKeyAgreementAlgorithm AgreementRow { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "ECDH-ES",
            SecretType = "ecc",
            KeySizeBits = 256,
            Curve = "P-256",
            KeySpec = "ECC_NIST_P256",
            KeyAgreementAlgorithm = "ECDH",
        };

    private static RemoteSigningAlgorithm SigningRow { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "PS256",
            SecretType = "rsa",
            KeySizeBits = 2048,
            KeySpec = "RSA_2048",
            SigningAlgorithm = "RSASSA_PSS_SHA_256",
        };

    private static RemoteKeyEncapsulationAlgorithm EncapsulationRow { get; } =
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "ML-KEM-768",
            SecretType = "ml-kem",
            KeySizeBits = 9472,
            Curve = "ML-KEM-768",
            KeySpec = "ML_KEM_768",
            KeyEncapsulationAlgorithm = "ML_KEM",
        };

    private Mock<IRemotePublicKeyReader> PublicKeyReader { get; }

    private Mock<IRemoteKeyDecryptor> Decryptor { get; }

    private Mock<IRemoteKeyAgreement> KeyAgreement { get; }

    private Mock<IRemoteKeyDecapsulator> Decapsulator { get; }

    public RemoteKeyDecryptionTests()
    {
        PublicKeyReader = CreateStrictMock<IRemotePublicKeyReader>();
        Decryptor = PublicKeyReader.As<IRemoteKeyDecryptor>();
        KeyAgreement = PublicKeyReader.As<IRemoteKeyAgreement>();
        Decapsulator = PublicKeyReader.As<IRemoteKeyDecapsulator>();
    }

    private RemoteKeyServices CreateServices() =>
        RemoteKeyServices.Create(
            RemoteKeyProviderNames.AwsKms,
            isDescribed: true,
            [
                new(typeof(IRemotePublicKeyReader), PublicKeyReader.Object),
                new(typeof(IRemoteKeyDecryptor), Decryptor.Object),
                new(typeof(IRemoteKeyAgreement), KeyAgreement.Object),
                new(typeof(IRemoteKeyDecapsulator), Decapsulator.Object),
            ]
        );

    // A service that has only the public-key reader.
    private RemoteKeyServices CreateReaderOnlyServices() =>
        RemoteKeyServices.Create(
            RemoteKeyProviderNames.AwsKms,
            isDescribed: true,
            [new(typeof(IRemotePublicKeyReader), PublicKeyReader.Object)]
        );

    private RemoteKeyBinding CreateBinding(
        RemoteKeyAlgorithm algorithm,
        RemoteKeyAccess? access = null
    ) =>
        new()
        {
            Services = CreateServices(),
            Access = access,
            Reference = new RemoteKeyReference(RemoteKeyProviderNames.AwsKms, KeyId),
            Algorithm = algorithm,
        };

    // A provider name of its own keeps the calls of tests that run at the same time out of the recorder.
    private RemoteKeyBinding CreateTelemetryBinding(
        RemoteKeyAlgorithm algorithm,
        bool readerOnly = false
    ) =>
        new()
        {
            Services = readerOnly ? CreateReaderOnlyServices() : CreateServices(),
            Reference = new RemoteKeyReference("decryption-telemetry-kms", KeyId),
            Algorithm = algorithm,
        };

    private static RemoteKeyAccess CreateAccess() =>
        new() { Identity = "arn:aws:iam::123456789012:role/reader", SessionName = "reader" };

    #region DecryptAsync Tests

    [Fact]
    public async Task DecryptAsync_WhenRowDecrypts_CallsTheProviderWithTheKeyAndRow()
    {
        byte[] providerPlaintext = [9, 8, 7];
        Decryptor
            .Setup(x =>
                x.DecryptAsync(
                    It.Is<RemoteDecryptionRequest>(r =>
                        r.KeyId == KeyId
                        && ReferenceEquals(r.Algorithm, DecryptionRow)
                        && r.Ciphertext.ToArray().SequenceEqual(Ciphertext)
                    ),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(
                (RemoteDecryptionRequest _, Memory<byte> destination, CancellationToken _) =>
                {
                    providerPlaintext.CopyTo(destination);
                    return ValueTask.FromResult(providerPlaintext.Length);
                }
            )
            .Verifiable();
        var plaintext = new byte[8];

        var written = await RemoteKeyDecryption.DecryptAsync(
            CreateBinding(DecryptionRow),
            Ciphertext,
            plaintext,
            CancellationToken.None
        );

        Assert.Equal(3, written);
        Assert.Equal([9, 8, 7, 0, 0, 0, 0, 0], plaintext);
    }

    [Fact]
    public async Task DecryptAsync_WhenProviderReportsMoreThanTheBuffer_ThrowsCryptographicException()
    {
        Decryptor
            .Setup(x =>
                x.DecryptAsync(
                    It.IsAny<RemoteDecryptionRequest>(),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .ReturnsAsync(9)
            .Verifiable();

        await Assert.ThrowsAnyAsync<CryptographicException>(async () =>
            await RemoteKeyDecryption.DecryptAsync(
                CreateBinding(DecryptionRow),
                Ciphertext,
                new byte[8],
                CancellationToken.None
            )
        );
    }

    [Fact]
    public async Task DecryptAsync_WhenProviderReportsMoreThanTheBuffer_ClearsTheWholeBuffer()
    {
        Decryptor
            .Setup(x =>
                x.DecryptAsync(
                    It.IsAny<RemoteDecryptionRequest>(),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(
                (RemoteDecryptionRequest _, Memory<byte> destination, CancellationToken _) =>
                {
                    destination.Span.Fill(0xA5);
                    return ValueTask.FromResult(destination.Length + 1);
                }
            )
            .Verifiable();
        var plaintext = new byte[8];

        await Assert.ThrowsAsync<CryptographicException>(async () =>
            await RemoteKeyDecryption.DecryptAsync(
                CreateBinding(DecryptionRow),
                Ciphertext,
                plaintext,
                CancellationToken.None
            )
        );

        Assert.True(plaintext.All(b => b == 0), RefusedBufferNotCleared);
    }

    [Fact]
    public async Task DecryptAsync_WhenRowIsASigningRow_ThrowsWithoutCallingTheProvider()
    {
        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await RemoteKeyDecryption.DecryptAsync(
                CreateBinding(SigningRow),
                Ciphertext,
                new byte[8],
                CancellationToken.None
            )
        );
    }

    [Fact]
    public async Task DecryptAsync_RecordsTheCallWithTheSuccessOutcome()
    {
        Decryptor
            .Setup(x =>
                x.DecryptAsync(
                    It.IsAny<RemoteDecryptionRequest>(),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .ReturnsAsync(3)
            .Verifiable();
        var binding = CreateTelemetryBinding(DecryptionRow);
        using var recorder = new RemoteKeyTelemetryRecorder("decryption-telemetry-kms");

        await RemoteKeyDecryption.DecryptAsync(
            binding,
            Ciphertext,
            new byte[8],
            CancellationToken.None
        );

        var tags = recorder.CreateTags("decrypt", "RSA-OAEP-256", "success");
        recorder.AssertSingleCall(tags, ActivityStatusCode.Unset);
    }

    [Fact]
    public async Task DecryptAsync_WhenProviderReportsMoreThanTheBuffer_RecordsTheFailure()
    {
        Decryptor
            .Setup(x =>
                x.DecryptAsync(
                    It.IsAny<RemoteDecryptionRequest>(),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .ReturnsAsync(9)
            .Verifiable();
        var binding = CreateTelemetryBinding(DecryptionRow);
        using var recorder = new RemoteKeyTelemetryRecorder("decryption-telemetry-kms");

        await Assert.ThrowsAsync<CryptographicException>(async () =>
            await RemoteKeyDecryption.DecryptAsync(
                binding,
                Ciphertext,
                new byte[8],
                CancellationToken.None
            )
        );

        var tags = recorder.CreateTags("decrypt", "RSA-OAEP-256", "failure");
        tags["error.type"] = "System.Security.Cryptography.CryptographicException";
        recorder.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    [Fact]
    public async Task DecryptAsync_WhenTheRowDoesNotDecrypt_RecordsNoCall()
    {
        var binding = CreateTelemetryBinding(SigningRow);
        using var recorder = new RemoteKeyTelemetryRecorder("decryption-telemetry-kms");

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await RemoteKeyDecryption.DecryptAsync(
                binding,
                Ciphertext,
                new byte[8],
                CancellationToken.None
            )
        );

        Assert.Empty(recorder.Activities);
        Assert.Empty(recorder.Measurements);
    }

    [Fact]
    public async Task DecryptAsync_BindingWithAnAccess_PassesTheAccessToTheRequest()
    {
        var access = CreateAccess();
        Decryptor
            .Setup(x =>
                x.DecryptAsync(
                    It.Is<RemoteDecryptionRequest>(r => ReferenceEquals(r.Access, access)),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .ReturnsAsync(3)
            .Verifiable();

        await RemoteKeyDecryption.DecryptAsync(
            CreateBinding(DecryptionRow, access),
            Ciphertext,
            new byte[8],
            CancellationToken.None
        );
    }

    [Fact]
    public async Task DecryptAsync_WhenTheServicesHaveNoDecryptor_ThrowsAndRecordsTheFailure()
    {
        var binding = CreateTelemetryBinding(DecryptionRow, readerOnly: true);
        using var recorder = new RemoteKeyTelemetryRecorder("decryption-telemetry-kms");

        var exception = await Assert.ThrowsAsync<NotSupportedException>(async () =>
            await RemoteKeyDecryption.DecryptAsync(
                binding,
                Ciphertext,
                new byte[8],
                CancellationToken.None
            )
        );

        Assert.Equal(
            $"The remote key service '{RemoteKeyProviderNames.AwsKms}' has no decryption operation.",
            exception.Message
        );
        var tags = recorder.CreateTags("decrypt", "RSA-OAEP-256", "failure");
        tags["error.type"] = "System.NotSupportedException";
        recorder.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    #endregion

    #region DeriveSharedSecretAsync Tests

    [Fact]
    public async Task DeriveSharedSecretAsync_WhenRowAgrees_CallsTheProviderWithTheKeyAndRow()
    {
        byte[] providerSecret = [4, 3, 2, 1];
        KeyAgreement
            .Setup(x =>
                x.DeriveSharedSecretAsync(
                    It.Is<RemoteKeyAgreementRequest>(r =>
                        r.KeyId == KeyId
                        && ReferenceEquals(r.Algorithm, AgreementRow)
                        && r.PeerSubjectPublicKeyInfo.ToArray().SequenceEqual(PeerPublicKey)
                    ),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(
                (RemoteKeyAgreementRequest _, Memory<byte> destination, CancellationToken _) =>
                {
                    providerSecret.CopyTo(destination);
                    return ValueTask.FromResult(providerSecret.Length);
                }
            )
            .Verifiable();
        var sharedSecret = new byte[6];

        var written = await RemoteKeyDecryption.DeriveSharedSecretAsync(
            CreateBinding(AgreementRow),
            PeerPublicKey,
            sharedSecret,
            CancellationToken.None
        );

        Assert.Equal(4, written);
        Assert.Equal([4, 3, 2, 1, 0, 0], sharedSecret);
    }

    [Fact]
    public async Task DeriveSharedSecretAsync_WhenProviderReportsMoreThanTheBuffer_ThrowsCryptographicException()
    {
        KeyAgreement
            .Setup(x =>
                x.DeriveSharedSecretAsync(
                    It.IsAny<RemoteKeyAgreementRequest>(),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .ReturnsAsync(7)
            .Verifiable();

        await Assert.ThrowsAnyAsync<CryptographicException>(async () =>
            await RemoteKeyDecryption.DeriveSharedSecretAsync(
                CreateBinding(AgreementRow),
                PeerPublicKey,
                new byte[6],
                CancellationToken.None
            )
        );
    }

    [Fact]
    public async Task DeriveSharedSecretAsync_WhenProviderReportsANegativeLength_ClearsTheWholeBuffer()
    {
        KeyAgreement
            .Setup(x =>
                x.DeriveSharedSecretAsync(
                    It.IsAny<RemoteKeyAgreementRequest>(),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(
                (RemoteKeyAgreementRequest _, Memory<byte> destination, CancellationToken _) =>
                {
                    destination.Span.Fill(0xA5);
                    return ValueTask.FromResult(-1);
                }
            )
            .Verifiable();
        var sharedSecret = new byte[6];

        await Assert.ThrowsAsync<CryptographicException>(async () =>
            await RemoteKeyDecryption.DeriveSharedSecretAsync(
                CreateBinding(AgreementRow),
                PeerPublicKey,
                sharedSecret,
                CancellationToken.None
            )
        );

        Assert.True(sharedSecret.All(b => b == 0), RefusedBufferNotCleared);
    }

    [Fact]
    public async Task DeriveSharedSecretAsync_WhenRowIsASigningRow_ThrowsWithoutCallingTheProvider()
    {
        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await RemoteKeyDecryption.DeriveSharedSecretAsync(
                CreateBinding(SigningRow),
                PeerPublicKey,
                new byte[6],
                CancellationToken.None
            )
        );
    }

    [Fact]
    public async Task DeriveSharedSecretAsync_RecordsTheCallWithTheSuccessOutcome()
    {
        KeyAgreement
            .Setup(x =>
                x.DeriveSharedSecretAsync(
                    It.IsAny<RemoteKeyAgreementRequest>(),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .ReturnsAsync(4)
            .Verifiable();
        var binding = CreateTelemetryBinding(AgreementRow);
        using var recorder = new RemoteKeyTelemetryRecorder("decryption-telemetry-kms");

        await RemoteKeyDecryption.DeriveSharedSecretAsync(
            binding,
            PeerPublicKey,
            new byte[6],
            CancellationToken.None
        );

        var tags = recorder.CreateTags("derive_shared_secret", "ECDH-ES", "success");
        recorder.AssertSingleCall(tags, ActivityStatusCode.Unset);
    }

    [Fact]
    public async Task DeriveSharedSecretAsync_WhenTheCallerCancels_RecordsTheCancellation()
    {
        var canceled = new CancellationToken(canceled: true);
        KeyAgreement
            .Setup(x =>
                x.DeriveSharedSecretAsync(
                    It.IsAny<RemoteKeyAgreementRequest>(),
                    It.IsAny<Memory<byte>>(),
                    canceled
                )
            )
            .ThrowsAsync(new OperationCanceledException(canceled))
            .Verifiable();
        var binding = CreateTelemetryBinding(AgreementRow);
        using var recorder = new RemoteKeyTelemetryRecorder("decryption-telemetry-kms");

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await RemoteKeyDecryption.DeriveSharedSecretAsync(
                binding,
                PeerPublicKey,
                new byte[6],
                canceled
            )
        );

        var tags = recorder.CreateTags("derive_shared_secret", "ECDH-ES", "canceled");
        tags["error.type"] = "System.OperationCanceledException";
        recorder.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    [Fact]
    public async Task DeriveSharedSecretAsync_WhenTheProviderTimesOut_RecordsTheFailure()
    {
        KeyAgreement
            .Setup(x =>
                x.DeriveSharedSecretAsync(
                    It.IsAny<RemoteKeyAgreementRequest>(),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .ThrowsAsync(new TaskCanceledException())
            .Verifiable();
        var binding = CreateTelemetryBinding(AgreementRow);
        using var recorder = new RemoteKeyTelemetryRecorder("decryption-telemetry-kms");

        await Assert.ThrowsAsync<TaskCanceledException>(async () =>
            await RemoteKeyDecryption.DeriveSharedSecretAsync(
                binding,
                PeerPublicKey,
                new byte[6],
                CancellationToken.None
            )
        );

        var tags = recorder.CreateTags("derive_shared_secret", "ECDH-ES", "failure");
        tags["error.type"] = "System.Threading.Tasks.TaskCanceledException";
        recorder.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    [Fact]
    public async Task DeriveSharedSecretAsync_WhenTheRowDoesNotAgree_RecordsNoCall()
    {
        var binding = CreateTelemetryBinding(SigningRow);
        using var recorder = new RemoteKeyTelemetryRecorder("decryption-telemetry-kms");

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await RemoteKeyDecryption.DeriveSharedSecretAsync(
                binding,
                PeerPublicKey,
                new byte[6],
                CancellationToken.None
            )
        );

        Assert.Empty(recorder.Activities);
        Assert.Empty(recorder.Measurements);
    }

    [Fact]
    public async Task DeriveSharedSecretAsync_BindingWithAnAccess_PassesTheAccessToTheRequest()
    {
        var access = CreateAccess();
        KeyAgreement
            .Setup(x =>
                x.DeriveSharedSecretAsync(
                    It.Is<RemoteKeyAgreementRequest>(r => ReferenceEquals(r.Access, access)),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .ReturnsAsync(3)
            .Verifiable();

        await RemoteKeyDecryption.DeriveSharedSecretAsync(
            CreateBinding(AgreementRow, access),
            PeerPublicKey,
            new byte[8],
            CancellationToken.None
        );
    }

    [Fact]
    public async Task DeriveSharedSecretAsync_WhenTheServicesHaveNoKeyAgreement_ThrowsAndRecordsTheFailure()
    {
        var binding = CreateTelemetryBinding(AgreementRow, readerOnly: true);
        using var recorder = new RemoteKeyTelemetryRecorder("decryption-telemetry-kms");

        var exception = await Assert.ThrowsAsync<NotSupportedException>(async () =>
            await RemoteKeyDecryption.DeriveSharedSecretAsync(
                binding,
                PeerPublicKey,
                new byte[8],
                CancellationToken.None
            )
        );

        Assert.Equal(
            $"The remote key service '{RemoteKeyProviderNames.AwsKms}' has no key agreement operation.",
            exception.Message
        );
        var tags = recorder.CreateTags("derive_shared_secret", "ECDH-ES", "failure");
        tags["error.type"] = "System.NotSupportedException";
        recorder.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    #endregion

    #region DecapsulateAsync Tests

    [Fact]
    public async Task DecapsulateAsync_BindingWithAnAccess_PassesTheAccessToTheRequest()
    {
        var access = CreateAccess();
        Decapsulator
            .Setup(x =>
                x.DecapsulateAsync(
                    It.Is<RemoteDecapsulationRequest>(r => ReferenceEquals(r.Access, access)),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .ReturnsAsync(32)
            .Verifiable();

        await RemoteKeyDecryption.DecapsulateAsync(
            CreateBinding(EncapsulationRow, access),
            Ciphertext,
            new byte[32],
            CancellationToken.None
        );
    }

    [Fact]
    public async Task DecapsulateAsync_WhenTheServicesHaveNoDecapsulator_ThrowsAndRecordsTheFailure()
    {
        var binding = CreateTelemetryBinding(EncapsulationRow, readerOnly: true);
        using var recorder = new RemoteKeyTelemetryRecorder("decryption-telemetry-kms");

        var exception = await Assert.ThrowsAsync<NotSupportedException>(async () =>
            await RemoteKeyDecryption.DecapsulateAsync(
                binding,
                Ciphertext,
                new byte[32],
                CancellationToken.None
            )
        );

        Assert.Equal(
            $"The remote key service '{RemoteKeyProviderNames.AwsKms}' has no decapsulation operation.",
            exception.Message
        );
        var tags = recorder.CreateTags("decapsulate", "ML-KEM-768", "failure");
        tags["error.type"] = "System.NotSupportedException";
        recorder.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    [Fact]
    public async Task DecapsulateAsync_WhenRowDecapsulates_CallsTheProviderWithTheKeyAndRow()
    {
        var providerSecret = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
        Decapsulator
            .Setup(x =>
                x.DecapsulateAsync(
                    It.Is<RemoteDecapsulationRequest>(r =>
                        r.KeyId == KeyId
                        && ReferenceEquals(r.Algorithm, EncapsulationRow)
                        && r.Ciphertext.ToArray().SequenceEqual(Ciphertext)
                    ),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(
                (RemoteDecapsulationRequest _, Memory<byte> destination, CancellationToken _) =>
                {
                    providerSecret.CopyTo(destination);
                    return ValueTask.FromResult(providerSecret.Length);
                }
            )
            .Verifiable();
        var sharedSecret = new byte[40];

        var written = await RemoteKeyDecryption.DecapsulateAsync(
            CreateBinding(EncapsulationRow),
            Ciphertext,
            sharedSecret,
            CancellationToken.None
        );

        Assert.Equal(32, written);
        Assert.Equal(providerSecret, sharedSecret[..32]);
        Assert.All(sharedSecret[32..], b => Assert.Equal(0, b));
    }

    [Fact]
    public async Task DecapsulateAsync_WhenProviderReportsAnotherLength_ThrowsIOExceptionAndClearsTheSecret()
    {
        Decapsulator
            .Setup(x =>
                x.DecapsulateAsync(
                    It.IsAny<RemoteDecapsulationRequest>(),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(
                (RemoteDecapsulationRequest _, Memory<byte> destination, CancellationToken _) =>
                {
                    destination.Span[..31].Fill(0xA5);
                    return ValueTask.FromResult(31);
                }
            )
            .Verifiable();
        var sharedSecret = new byte[40];

        await Assert.ThrowsAsync<IOException>(async () =>
            await RemoteKeyDecryption.DecapsulateAsync(
                CreateBinding(EncapsulationRow),
                Ciphertext,
                sharedSecret,
                CancellationToken.None
            )
        );

        Assert.All(sharedSecret, b => Assert.Equal(0, b));
    }

    [Fact]
    public async Task DecapsulateAsync_WhenProviderReportsAnotherLength_ClearsTheWholeBuffer()
    {
        Decapsulator
            .Setup(x =>
                x.DecapsulateAsync(
                    It.IsAny<RemoteDecapsulationRequest>(),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(
                (RemoteDecapsulationRequest _, Memory<byte> destination, CancellationToken _) =>
                {
                    destination.Span.Fill(0xA5);
                    return ValueTask.FromResult(31);
                }
            )
            .Verifiable();
        var sharedSecret = new byte[40];

        await Assert.ThrowsAsync<IOException>(async () =>
            await RemoteKeyDecryption.DecapsulateAsync(
                CreateBinding(EncapsulationRow),
                Ciphertext,
                sharedSecret,
                CancellationToken.None
            )
        );

        Assert.True(sharedSecret.All(b => b == 0), RefusedBufferNotCleared);
    }

    [Fact]
    public async Task DecapsulateAsync_WhenProviderReportsMoreThanTheBuffer_ClearsTheWholeBuffer()
    {
        Decapsulator
            .Setup(x =>
                x.DecapsulateAsync(
                    It.IsAny<RemoteDecapsulationRequest>(),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(
                (RemoteDecapsulationRequest _, Memory<byte> destination, CancellationToken _) =>
                {
                    destination.Span.Fill(0xA5);
                    return ValueTask.FromResult(destination.Length + 1);
                }
            )
            .Verifiable();
        var sharedSecret = new byte[40];

        await Assert.ThrowsAsync<CryptographicException>(async () =>
            await RemoteKeyDecryption.DecapsulateAsync(
                CreateBinding(EncapsulationRow),
                Ciphertext,
                sharedSecret,
                CancellationToken.None
            )
        );

        Assert.True(sharedSecret.All(b => b == 0), RefusedBufferNotCleared);
    }

    [Fact]
    public async Task DecapsulateAsync_WhenRowIsADecryptionRow_ThrowsWithoutCallingTheProvider()
    {
        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await RemoteKeyDecryption.DecapsulateAsync(
                CreateBinding(DecryptionRow),
                Ciphertext,
                new byte[40],
                CancellationToken.None
            )
        );
    }

    [Fact]
    public async Task DecapsulateAsync_RecordsTheCallWithTheSuccessOutcome()
    {
        Decapsulator
            .Setup(x =>
                x.DecapsulateAsync(
                    It.IsAny<RemoteDecapsulationRequest>(),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .ReturnsAsync(32)
            .Verifiable();
        var binding = CreateTelemetryBinding(EncapsulationRow);
        using var recorder = new RemoteKeyTelemetryRecorder("decryption-telemetry-kms");

        await RemoteKeyDecryption.DecapsulateAsync(
            binding,
            Ciphertext,
            new byte[40],
            CancellationToken.None
        );

        var tags = recorder.CreateTags("decapsulate", "ML-KEM-768", "success");
        recorder.AssertSingleCall(tags, ActivityStatusCode.Unset);
    }

    #endregion
}
