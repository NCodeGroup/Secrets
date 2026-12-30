// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Security.Cryptography;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.RemoteKeys;

// See ADR-1575.
public class RemoteKeySigningTests : BaseTests
{
    private const string KeyId = "key-1";

    private const string RefusedBufferNotCleared =
        "The refused signature's buffer still holds the provider's bytes.";

    private static byte[] SigningInput { get; } = "signing input"u8.ToArray();

    private Mock<IRemoteKeySigner> Signer { get; }

    public RemoteKeySigningTests()
    {
        Signer = CreateStrictMock<IRemoteKeySigner>();
    }

    private static RemoteSigningAlgorithm CreateRsaRow(HashAlgorithmName? digestAlgorithm) =>
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "PS256",
            SecretType = "rsa",
            KeySizeBits = 2048,
            KeySpec = "RSA_2048",
            SigningAlgorithm = "RSASSA_PSS_SHA_256",
            DigestAlgorithm = digestAlgorithm,
        };

    private static RemoteSigningAlgorithm CreateEcdsaRow() =>
        new()
        {
            Provider = RemoteKeyProviderNames.AwsKms,
            Algorithm = "ES256",
            SecretType = "ecc",
            KeySizeBits = 256,
            Curve = "P-256",
            KeySpec = "ECC_NIST_P256",
            SigningAlgorithm = "ECDSA_SHA_256",
            DigestAlgorithm = HashAlgorithmName.SHA256,
            IsDerEncodedSignature = true,
        };

    private RemoteKeyServices CreateServices(bool withSigner = true)
    {
        var reader = CreateStrictMock<IRemotePublicKeyReader>();
        KeyValuePair<Type, IRemoteKeyService>[] contracts = withSigner
            ?
            [
                new(typeof(IRemotePublicKeyReader), reader.Object),
                new(typeof(IRemoteKeySigner), Signer.Object),
            ]
            : [new(typeof(IRemotePublicKeyReader), reader.Object)];
        return RemoteKeyServices.Create(
            RemoteKeyProviderNames.AwsKms,
            isDescribed: true,
            contracts
        );
    }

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
        bool withSigner = true
    ) =>
        new()
        {
            Services = CreateServices(withSigner),
            Reference = new RemoteKeyReference("signing-telemetry-kms", KeyId),
            Algorithm = algorithm,
        };

    private static bool HasRequest(
        RemoteSignatureRequest request,
        RemoteSigningAlgorithm algorithm,
        byte[] data
    ) =>
        request.KeyId == KeyId
        && ReferenceEquals(request.Algorithm, algorithm)
        && request.Data.ToArray().SequenceEqual(data);

    #region SignAsync Tests

    [Fact]
    public async Task SignAsync_WhenRowHasDigest_SendsTheDigestAndCopiesTheSignature()
    {
        var algorithm = CreateRsaRow(HashAlgorithmName.SHA256);
        var digest = SHA256.HashData(SigningInput);
        byte[] providerSignature = [1, 2, 3, 4];
        Signer
            .Setup(x =>
                x.SignAsync(
                    It.Is<RemoteSignatureRequest>(r => HasRequest(r, algorithm, digest)),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(
                (RemoteSignatureRequest _, Memory<byte> destination, CancellationToken _) =>
                {
                    providerSignature.CopyTo(destination);
                    return ValueTask.FromResult(providerSignature.Length);
                }
            )
            .Verifiable();
        var signature = new byte[8];

        var written = await RemoteKeySigning.SignAsync(
            CreateBinding(algorithm),
            SigningInput,
            signature,
            CancellationToken.None
        );

        Assert.Equal(4, written);
        Assert.Equal([1, 2, 3, 4, 0, 0, 0, 0], signature);
    }

    [Fact]
    public async Task SignAsync_WhenRowHasNoDigest_SendsTheSigningInput()
    {
        var algorithm = CreateRsaRow(digestAlgorithm: null);
        byte[] providerSignature = [9, 8, 7];
        Signer
            .Setup(x =>
                x.SignAsync(
                    It.Is<RemoteSignatureRequest>(r => HasRequest(r, algorithm, SigningInput)),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(
                (RemoteSignatureRequest _, Memory<byte> destination, CancellationToken _) =>
                {
                    providerSignature.CopyTo(destination);
                    return ValueTask.FromResult(providerSignature.Length);
                }
            )
            .Verifiable();
        var signature = new byte[3];

        var written = await RemoteKeySigning.SignAsync(
            CreateBinding(algorithm),
            SigningInput,
            signature,
            CancellationToken.None
        );

        Assert.Equal(3, written);
        Assert.Equal(providerSignature, signature);
    }

    [Fact]
    public async Task SignAsync_WhenRowIsDerEncoded_ConvertsTheSignatureToIeeeP1363()
    {
        var algorithm = CreateEcdsaRow();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var digest = SHA256.HashData(SigningInput);
        var der = ecdsa.SignHash(digest, DSASignatureFormat.Rfc3279DerSequence);
        Signer
            .Setup(x =>
                x.SignAsync(
                    It.Is<RemoteSignatureRequest>(r => HasRequest(r, algorithm, digest)),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(
                (RemoteSignatureRequest _, Memory<byte> destination, CancellationToken _) =>
                {
                    der.CopyTo(destination);
                    return ValueTask.FromResult(der.Length);
                }
            )
            .Verifiable();
        var signature = new byte[64];

        var written = await RemoteKeySigning.SignAsync(
            CreateBinding(algorithm),
            SigningInput,
            signature,
            CancellationToken.None
        );

        Assert.Equal(64, written);
        Assert.True(
            ecdsa.VerifyData(
                SigningInput,
                signature,
                HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation
            )
        );
    }

    [Fact]
    public async Task SignAsync_WhenRowIsNotDerEncoded_DoesNotConvertTheSignature()
    {
        var algorithm = CreateRsaRow(HashAlgorithmName.SHA256);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var der = ecdsa.SignHash(
            SHA256.HashData(SigningInput),
            DSASignatureFormat.Rfc3279DerSequence
        );
        Signer
            .Setup(x =>
                x.SignAsync(
                    It.IsAny<RemoteSignatureRequest>(),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(
                (RemoteSignatureRequest _, Memory<byte> destination, CancellationToken _) =>
                {
                    der.CopyTo(destination);
                    return ValueTask.FromResult(der.Length);
                }
            )
            .Verifiable();
        var signature = new byte[der.Length];

        var written = await RemoteKeySigning.SignAsync(
            CreateBinding(algorithm),
            SigningInput,
            signature,
            CancellationToken.None
        );

        Assert.Equal(der.Length, written);
        Assert.Equal(der, signature);
    }

    [Fact]
    public async Task SignAsync_WhenRowIsNotDerEncoded_SignsIntoTheDestination()
    {
        var algorithm = CreateRsaRow(digestAlgorithm: null);
        var signature = new byte[4];
        Memory<byte> received = default;
        Signer
            .Setup(x =>
                x.SignAsync(
                    It.IsAny<RemoteSignatureRequest>(),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(
                (RemoteSignatureRequest _, Memory<byte> destination, CancellationToken _) =>
                {
                    received = destination;
                    ((ReadOnlySpan<byte>)[5, 6, 7]).CopyTo(destination.Span);
                    return ValueTask.FromResult(3);
                }
            )
            .Verifiable();

        var written = await RemoteKeySigning.SignAsync(
            CreateBinding(algorithm),
            SigningInput,
            signature,
            CancellationToken.None
        );

        Assert.Equal(3, written);
        Assert.Equal(new Memory<byte>(signature), received);
        Assert.Equal([5, 6, 7, 0], signature);
    }

    [Fact]
    public async Task SignAsync_WhenTheProviderReportsMoreBytesThanTheBuffer_Throws()
    {
        var algorithm = CreateRsaRow(HashAlgorithmName.SHA256);
        Signer
            .Setup(x =>
                x.SignAsync(
                    It.IsAny<RemoteSignatureRequest>(),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .ReturnsAsync(4)
            .Verifiable();
        var binding = CreateBinding(algorithm);

        await Assert.ThrowsAsync<CryptographicException>(async () =>
            await RemoteKeySigning.SignAsync(
                binding,
                SigningInput,
                new byte[3],
                CancellationToken.None
            )
        );
    }

    [Fact]
    public async Task SignAsync_WhenTheProviderReportsMoreBytesThanTheBuffer_ClearsTheWholeBuffer()
    {
        var algorithm = CreateRsaRow(HashAlgorithmName.SHA256);
        Signer
            .Setup(x =>
                x.SignAsync(
                    It.IsAny<RemoteSignatureRequest>(),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(
                (RemoteSignatureRequest _, Memory<byte> destination, CancellationToken _) =>
                {
                    destination.Span.Fill(0xA5);
                    return ValueTask.FromResult(destination.Length + 1);
                }
            )
            .Verifiable();
        var binding = CreateBinding(algorithm);
        var signature = new byte[8];

        await Assert.ThrowsAsync<CryptographicException>(async () =>
            await RemoteKeySigning.SignAsync(
                binding,
                SigningInput,
                signature,
                CancellationToken.None
            )
        );

        Assert.True(signature.All(b => b == 0), RefusedBufferNotCleared);
    }

    [Fact]
    public async Task SignAsync_WhenDerSignatureIsLongerThanItsBuffer_ClearsTheWholeBuffer()
    {
        var algorithm = CreateEcdsaRow();
        Memory<byte> received = default;
        Signer
            .Setup(x =>
                x.SignAsync(
                    It.IsAny<RemoteSignatureRequest>(),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(
                (RemoteSignatureRequest _, Memory<byte> destination, CancellationToken _) =>
                {
                    received = destination;
                    destination.Span.Fill(0xA5);
                    return ValueTask.FromResult(destination.Length + 1);
                }
            )
            .Verifiable();
        var binding = CreateBinding(algorithm);

        await Assert.ThrowsAsync<CryptographicException>(async () =>
            await RemoteKeySigning.SignAsync(
                binding,
                SigningInput,
                new byte[64],
                CancellationToken.None
            )
        );

        Assert.False(received.IsEmpty);
        Assert.True(received.ToArray().All(b => b == 0), RefusedBufferNotCleared);
    }

    [Fact]
    public async Task SignAsync_WhenConvertedSignatureExceedsTheDestination_Throws()
    {
        var algorithm = CreateEcdsaRow();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var der = ecdsa.SignHash(
            SHA256.HashData(SigningInput),
            DSASignatureFormat.Rfc3279DerSequence
        );
        Signer
            .Setup(x =>
                x.SignAsync(
                    It.IsAny<RemoteSignatureRequest>(),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .Returns(
                (RemoteSignatureRequest _, Memory<byte> destination, CancellationToken _) =>
                {
                    der.CopyTo(destination);
                    return ValueTask.FromResult(der.Length);
                }
            )
            .Verifiable();
        var binding = CreateBinding(algorithm);

        await Assert.ThrowsAsync<CryptographicException>(async () =>
            await RemoteKeySigning.SignAsync(
                binding,
                SigningInput,
                new byte[63],
                CancellationToken.None
            )
        );
    }

    [Fact]
    public async Task SignAsync_DecryptionRow_Throws()
    {
        var binding = CreateBinding(
            new RemoteDecryptionAlgorithm
            {
                Provider = RemoteKeyProviderNames.AwsKms,
                Algorithm = "RSA-OAEP-256",
                SecretType = "rsa",
                KeySizeBits = 2048,
                KeySpec = "RSA_2048",
                EncryptionAlgorithm = "RSAES_OAEP_SHA_256",
            }
        );

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await RemoteKeySigning.SignAsync(
                binding,
                SigningInput,
                new byte[256],
                CancellationToken.None
            )
        );
    }

    [Fact]
    public async Task SignAsync_RecordsTheCallWithTheSuccessOutcome()
    {
        Signer
            .Setup(x =>
                x.SignAsync(
                    It.IsAny<RemoteSignatureRequest>(),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .ReturnsAsync(4)
            .Verifiable();
        var binding = CreateTelemetryBinding(CreateRsaRow(HashAlgorithmName.SHA256));
        using var recorder = new RemoteKeyTelemetryRecorder("signing-telemetry-kms");

        await RemoteKeySigning.SignAsync(
            binding,
            SigningInput,
            new byte[8],
            CancellationToken.None
        );

        var tags = recorder.CreateTags("sign", "PS256", "success");
        recorder.AssertSingleCall(tags, ActivityStatusCode.Unset);
    }

    [Fact]
    public async Task SignAsync_WhenRowHasNoDigest_RecordsTheCallWithTheSuccessOutcome()
    {
        Signer
            .Setup(x =>
                x.SignAsync(
                    It.IsAny<RemoteSignatureRequest>(),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .ReturnsAsync(3)
            .Verifiable();
        var binding = CreateTelemetryBinding(CreateRsaRow(digestAlgorithm: null));
        using var recorder = new RemoteKeyTelemetryRecorder("signing-telemetry-kms");

        await RemoteKeySigning.SignAsync(
            binding,
            SigningInput,
            new byte[3],
            CancellationToken.None
        );

        var tags = recorder.CreateTags("sign", "PS256", "success");
        recorder.AssertSingleCall(tags, ActivityStatusCode.Unset);
    }

    [Fact]
    public async Task SignAsync_WhenTheProviderRefuses_RecordsTheRefusal()
    {
        Signer
            .Setup(x =>
                x.SignAsync(
                    It.IsAny<RemoteSignatureRequest>(),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .ThrowsAsync(new RemoteKeyRefusedException())
            .Verifiable();
        var binding = CreateTelemetryBinding(CreateRsaRow(HashAlgorithmName.SHA256));
        using var recorder = new RemoteKeyTelemetryRecorder("signing-telemetry-kms");

        await Assert.ThrowsAsync<RemoteKeyRefusedException>(async () =>
            await RemoteKeySigning.SignAsync(
                binding,
                SigningInput,
                new byte[8],
                CancellationToken.None
            )
        );

        var tags = recorder.CreateTags("sign", "PS256", "refused");
        tags["error.type"] = "NCode.Secrets.RemoteKeys.RemoteKeyRefusedException";
        recorder.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    [Fact]
    public async Task SignAsync_WhenTheRowDoesNotSign_RecordsNoCall()
    {
        var binding = CreateTelemetryBinding(
            new RemoteDecryptionAlgorithm
            {
                Provider = RemoteKeyProviderNames.AwsKms,
                Algorithm = "RSA-OAEP-256",
                SecretType = "rsa",
                KeySizeBits = 2048,
                KeySpec = "RSA_2048",
                EncryptionAlgorithm = "RSAES_OAEP_SHA_256",
            }
        );
        using var recorder = new RemoteKeyTelemetryRecorder("signing-telemetry-kms");

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await RemoteKeySigning.SignAsync(
                binding,
                SigningInput,
                new byte[256],
                CancellationToken.None
            )
        );

        Assert.Empty(recorder.Activities);
        Assert.Empty(recorder.Measurements);
    }

    [Fact]
    public async Task SignAsync_BindingWithAnAccess_PassesTheAccessToTheRequest()
    {
        var access = new RemoteKeyAccess
        {
            Identity = "arn:aws:iam::123456789012:role/signer",
            SessionName = "signer",
        };
        var algorithm = CreateRsaRow(HashAlgorithmName.SHA256);
        Signer
            .Setup(x =>
                x.SignAsync(
                    It.Is<RemoteSignatureRequest>(r => ReferenceEquals(r.Access, access)),
                    It.IsAny<Memory<byte>>(),
                    CancellationToken.None
                )
            )
            .ReturnsAsync(3)
            .Verifiable();

        await RemoteKeySigning.SignAsync(
            CreateBinding(algorithm, access),
            SigningInput,
            new byte[8],
            CancellationToken.None
        );
    }

    [Fact]
    public async Task SignAsync_WhenTheServicesHaveNoSigner_ThrowsAndRecordsTheFailure()
    {
        var binding = CreateTelemetryBinding(
            CreateRsaRow(HashAlgorithmName.SHA256),
            withSigner: false
        );
        using var recorder = new RemoteKeyTelemetryRecorder("signing-telemetry-kms");

        var exception = await Assert.ThrowsAsync<NotSupportedException>(async () =>
            await RemoteKeySigning.SignAsync(
                binding,
                SigningInput,
                new byte[8],
                CancellationToken.None
            )
        );

        Assert.Equal(
            $"The remote key service '{RemoteKeyProviderNames.AwsKms}' has no signing operation.",
            exception.Message
        );
        var tags = recorder.CreateTags("sign", "PS256", "failure");
        tags["error.type"] = "System.NotSupportedException";
        recorder.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    #endregion
}
