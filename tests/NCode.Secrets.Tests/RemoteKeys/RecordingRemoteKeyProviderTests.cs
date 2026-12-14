// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Buffers;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.RemoteKeys;

// See ADR-1656.
// See ADR-1669.
public class RecordingRemoteKeyProviderTests : BaseTests
{
    private const string ProviderName = "recording-telemetry-kms";

    private const string KeyId = "key-1";

    private const string Deployment = "blue";

    private static RemoteSigningAlgorithm SigningRow { get; } =
        new()
        {
            Provider = ProviderName,
            Algorithm = "PS256",
            SecretType = "rsa",
            KeySizeBits = 2048,
            KeySpec = "RSA_2048",
            SigningAlgorithm = "RSASSA_PSS_SHA_256",
        };

    private static RemoteKeyCreationRequest CreationRequest { get; } =
        new()
        {
            OwnerId = "owner-1",
            SecretId = "secret-1",
            Algorithm = SigningRow,
            GroupName = "group-1",
            Deployment = Deployment,
        };

    private static RemoteDecryptionAlgorithm DecryptionRow { get; } =
        new()
        {
            Provider = ProviderName,
            Algorithm = "RSA-OAEP-256",
            SecretType = "rsa",
            KeySizeBits = 2048,
            KeySpec = "RSA_2048",
            EncryptionAlgorithm = "RSAES_OAEP_SHA_256",
        };

    private static RemoteKeyAgreementAlgorithm AgreementRow { get; } =
        new()
        {
            Provider = ProviderName,
            Algorithm = "ECDH-ES",
            SecretType = "ecc",
            KeySizeBits = 256,
            Curve = "P-256",
            KeySpec = "ECC_NIST_P256",
            KeyAgreementAlgorithm = "ECDH",
        };

    private static RemoteKeyEncapsulationAlgorithm EncapsulationRow { get; } =
        new()
        {
            Provider = ProviderName,
            Algorithm = "ML-KEM-768",
            SecretType = "ml-kem",
            KeySizeBits = 9472,
            Curve = "ML-KEM-768",
            KeySpec = "ML_KEM_768",
            KeyEncapsulationAlgorithm = "ML_KEM",
        };

    private static RemoteKeyListRequest ListRequest { get; } = new() { Deployment = Deployment };

    // A registered provider whose name the recorded calls carry.
    private Mock<IRemoteKeyProvider> CreateInner()
    {
        var inner = CreateStrictMock<IRemoteKeyProvider>();
        inner.Setup(x => x.Name).Returns(ProviderName).Verifiable();
        return inner;
    }

    #region CreateKeyAsync Tests

    [Fact]
    public async Task CreateKeyAsync_WhenTheCallReturns_ReturnsItsResultAndRecordsTheRowsAlgorithm()
    {
        var created = new RemoteKeyCreationResult { KeyId = KeyId };
        var inner = CreateInner();
        inner
            .Setup(x => x.CreateKeyAsync(CreationRequest, CancellationToken.None))
            .ReturnsAsync(created)
            .Verifiable();
        var provider = new RecordingRemoteKeyProvider(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        var result = await provider.CreateKeyAsync(CreationRequest, CancellationToken.None);

        Assert.Same(created, result);
        var tags = recorder.CreateTags("create_key", "PS256", "success");
        recorder.AssertSingleCall(tags, ActivityStatusCode.Unset);
    }

    [Fact]
    public async Task CreateKeyAsync_WhenTheCallThrows_RethrowsItAndRecordsTheFailure()
    {
        var exception = new CryptographicException();
        var inner = CreateInner();
        inner
            .Setup(x => x.CreateKeyAsync(CreationRequest, CancellationToken.None))
            .ThrowsAsync(exception)
            .Verifiable();
        var provider = new RecordingRemoteKeyProvider(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        var thrown = await Assert.ThrowsAsync<CryptographicException>(async () =>
            await provider.CreateKeyAsync(CreationRequest, CancellationToken.None)
        );

        Assert.Same(exception, thrown);
        var tags = recorder.CreateTags("create_key", "PS256", "failure");
        tags["error.type"] = "System.Security.Cryptography.CryptographicException";
        recorder.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    [Fact]
    public async Task CreateKeyAsync_WhenTheCallerCancels_RecordsTheCancellation()
    {
        var canceled = new CancellationToken(canceled: true);
        var inner = CreateInner();
        inner
            .Setup(x => x.CreateKeyAsync(CreationRequest, canceled))
            .ThrowsAsync(new OperationCanceledException(canceled))
            .Verifiable();
        var provider = new RecordingRemoteKeyProvider(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await provider.CreateKeyAsync(CreationRequest, canceled)
        );

        var tags = recorder.CreateTags("create_key", "PS256", "canceled");
        tags["error.type"] = "System.OperationCanceledException";
        recorder.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    [Fact]
    public async Task CreateKeyAsync_WhenTheRequestIsNull_ThrowsAndRecordsNothing()
    {
        var inner = CreateStrictMock<IRemoteKeyProvider>();
        var provider = new RecordingRemoteKeyProvider(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await provider.CreateKeyAsync(null!, CancellationToken.None)
        );

        Assert.Equal("request", exception.ParamName);
        Assert.Empty(recorder.Activities);
        Assert.Empty(recorder.Measurements);
    }

    #endregion

    #region DestroyKeyAsync Tests

    [Fact]
    public async Task DestroyKeyAsync_WhenTheCallReturns_RecordsTheSuccessWithoutAnAlgorithm()
    {
        var inner = CreateInner();
        inner
            .Setup(x => x.DestroyKeyAsync(KeyId, CancellationToken.None))
            .Returns(ValueTask.CompletedTask)
            .Verifiable();
        var provider = new RecordingRemoteKeyProvider(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        await provider.DestroyKeyAsync(KeyId, CancellationToken.None);

        var tags = recorder.CreateTags("destroy_key", algorithm: null, "success");
        recorder.AssertSingleCall(tags, ActivityStatusCode.Unset);
    }

    [Fact]
    public async Task DestroyKeyAsync_WhenTheCallThrows_RethrowsItAndRecordsTheFailure()
    {
        var exception = new IOException();
        var inner = CreateInner();
        inner
            .Setup(x => x.DestroyKeyAsync(KeyId, CancellationToken.None))
            .ThrowsAsync(exception)
            .Verifiable();
        var provider = new RecordingRemoteKeyProvider(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        var thrown = await Assert.ThrowsAsync<IOException>(async () =>
            await provider.DestroyKeyAsync(KeyId, CancellationToken.None)
        );

        Assert.Same(exception, thrown);
        var tags = recorder.CreateTags("destroy_key", algorithm: null, "failure");
        tags["error.type"] = "System.IO.IOException";
        recorder.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    [Fact]
    public async Task DestroyKeyAsync_WhenTheKeyIdIsNull_ThrowsAndRecordsNothing()
    {
        var inner = CreateStrictMock<IRemoteKeyProvider>();
        var provider = new RecordingRemoteKeyProvider(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await provider.DestroyKeyAsync(null!, CancellationToken.None)
        );

        Assert.Equal("keyId", exception.ParamName);
        Assert.Empty(recorder.Activities);
        Assert.Empty(recorder.Measurements);
    }

    #endregion

    #region RetagKeyAsync Tests

    [Fact]
    public async Task RetagKeyAsync_WhenTheCallReturns_RecordsTheSuccessWithoutAnAlgorithm()
    {
        var inner = CreateInner();
        inner
            .Setup(x => x.RetagKeyAsync(KeyId, Deployment, CancellationToken.None))
            .Returns(ValueTask.CompletedTask)
            .Verifiable();
        var provider = new RecordingRemoteKeyProvider(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        await provider.RetagKeyAsync(KeyId, Deployment, CancellationToken.None);

        var tags = recorder.CreateTags("retag_key", algorithm: null, "success");
        recorder.AssertSingleCall(tags, ActivityStatusCode.Unset);
    }

    [Fact]
    public async Task RetagKeyAsync_WhenTheCallerCancels_RecordsTheCancellation()
    {
        var canceled = new CancellationToken(canceled: true);
        var inner = CreateInner();
        inner
            .Setup(x => x.RetagKeyAsync(KeyId, Deployment, canceled))
            .ThrowsAsync(new TaskCanceledException())
            .Verifiable();
        var provider = new RecordingRemoteKeyProvider(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        await Assert.ThrowsAsync<TaskCanceledException>(async () =>
            await provider.RetagKeyAsync(KeyId, Deployment, canceled)
        );

        var tags = recorder.CreateTags("retag_key", algorithm: null, "canceled");
        tags["error.type"] = "System.Threading.Tasks.TaskCanceledException";
        recorder.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    [Fact]
    public async Task RetagKeyAsync_WhenTheDeploymentIsNull_ThrowsAndRecordsNothing()
    {
        var inner = CreateStrictMock<IRemoteKeyProvider>();
        var provider = new RecordingRemoteKeyProvider(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await provider.RetagKeyAsync(KeyId, null!, CancellationToken.None)
        );

        Assert.Equal("deployment", exception.ParamName);
        Assert.Empty(recorder.Activities);
        Assert.Empty(recorder.Measurements);
    }

    [Fact]
    public async Task RetagKeyAsync_WhenTheKeyIdIsNull_ThrowsAndRecordsNothing()
    {
        var inner = CreateStrictMock<IRemoteKeyProvider>();
        var provider = new RecordingRemoteKeyProvider(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await provider.RetagKeyAsync(null!, Deployment, CancellationToken.None)
        );

        Assert.Equal("keyId", exception.ParamName);
        Assert.Empty(recorder.Activities);
        Assert.Empty(recorder.Measurements);
    }

    #endregion

    #region SignAsync Tests

    [Fact]
    public async Task SignAsync_Always_ForwardsTheCallAndRecordsNothing()
    {
        var request = new RemoteSignatureRequest
        {
            KeyId = KeyId,
            Algorithm = SigningRow,
            Data = new byte[32],
        };
        var inner = CreateStrictMock<IRemoteKeyProvider>();
        inner
            .Setup(x => x.SignAsync(request, It.IsAny<Memory<byte>>(), CancellationToken.None))
            .ReturnsAsync(256)
            .Verifiable();
        var provider = new RecordingRemoteKeyProvider(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        var written = await provider.SignAsync(request, new byte[256], CancellationToken.None);

        Assert.Equal(256, written);
        Assert.Empty(recorder.Activities);
        Assert.Empty(recorder.Measurements);
    }

    #endregion

    #region GetPublicKeyAsync Tests

    [Fact]
    public async Task GetPublicKeyAsync_Always_ForwardsTheCallAndRecordsNothing()
    {
        var request = new RemotePublicKeyRequest { KeyId = KeyId, Algorithm = SigningRow };
        var writer = CreateStrictMock<IBufferWriter<byte>>();
        var inner = CreateStrictMock<IRemoteKeyProvider>();
        inner
            .Setup(x => x.GetPublicKeyAsync(request, writer.Object, CancellationToken.None))
            .Returns(ValueTask.CompletedTask)
            .Verifiable();
        var provider = new RecordingRemoteKeyProvider(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        await provider.GetPublicKeyAsync(request, writer.Object, CancellationToken.None);

        Assert.Empty(recorder.Activities);
        Assert.Empty(recorder.Measurements);
    }

    #endregion

    #region DecryptAsync Tests

    [Fact]
    public async Task DecryptAsync_Always_ForwardsTheCallAndRecordsNothing()
    {
        var request = new RemoteDecryptionRequest
        {
            KeyId = KeyId,
            Algorithm = DecryptionRow,
            Ciphertext = new byte[256],
        };
        var inner = CreateStrictMock<IRemoteKeyProvider>();
        inner
            .Setup(x => x.DecryptAsync(request, It.IsAny<Memory<byte>>(), CancellationToken.None))
            .ReturnsAsync(32)
            .Verifiable();
        var provider = new RecordingRemoteKeyProvider(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        var written = await provider.DecryptAsync(request, new byte[32], CancellationToken.None);

        Assert.Equal(32, written);
        Assert.Empty(recorder.Activities);
        Assert.Empty(recorder.Measurements);
    }

    #endregion

    #region DeriveSharedSecretAsync Tests

    [Fact]
    public async Task DeriveSharedSecretAsync_Always_ForwardsTheCallAndRecordsNothing()
    {
        var request = new RemoteKeyAgreementRequest
        {
            KeyId = KeyId,
            Algorithm = AgreementRow,
            PeerSubjectPublicKeyInfo = new byte[91],
        };
        var inner = CreateStrictMock<IRemoteKeyProvider>();
        inner
            .Setup(x =>
                x.DeriveSharedSecretAsync(request, It.IsAny<Memory<byte>>(), CancellationToken.None)
            )
            .ReturnsAsync(32)
            .Verifiable();
        var provider = new RecordingRemoteKeyProvider(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        var written = await provider.DeriveSharedSecretAsync(
            request,
            new byte[32],
            CancellationToken.None
        );

        Assert.Equal(32, written);
        Assert.Empty(recorder.Activities);
        Assert.Empty(recorder.Measurements);
    }

    #endregion

    #region DecapsulateAsync Tests

    [Fact]
    public async Task DecapsulateAsync_Always_ForwardsTheCallAndRecordsNothing()
    {
        var request = new RemoteDecapsulationRequest
        {
            KeyId = KeyId,
            Algorithm = EncapsulationRow,
            Ciphertext = new byte[1088],
        };
        var inner = CreateStrictMock<IRemoteKeyProvider>();
        inner
            .Setup(x =>
                x.DecapsulateAsync(request, It.IsAny<Memory<byte>>(), CancellationToken.None)
            )
            .ReturnsAsync(32)
            .Verifiable();
        var provider = new RecordingRemoteKeyProvider(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        var written = await provider.DecapsulateAsync(
            request,
            new byte[32],
            CancellationToken.None
        );

        Assert.Equal(32, written);
        Assert.Empty(recorder.Activities);
        Assert.Empty(recorder.Measurements);
    }

    #endregion

    #region IsInLocation Tests

    [Fact]
    public void IsInLocation_Always_ForwardsTheCallAndRecordsNothing()
    {
        var inner = CreateStrictMock<IRemoteKeyProvider>();
        inner.Setup(x => x.IsInLocation(KeyId)).Returns(true).Verifiable();
        var provider = new RecordingRemoteKeyProvider(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        var inLocation = provider.IsInLocation(KeyId);

        Assert.True(inLocation);
        Assert.Empty(recorder.Activities);
        Assert.Empty(recorder.Measurements);
    }

    #endregion

    #region ListKeysAsync Tests

    private static RemoteKeyListing CreateListing(string keyId) =>
        new()
        {
            KeyId = keyId,
            GroupName = "group-1",
            CreatedWhen = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero),
        };

    // Yields each listing after a yield of the thread, as a provider that pages through its service does, and throws the
    // exception, when there is one, once they are all read.
    private static async IAsyncEnumerable<RemoteKeyListing> ListAsync(
        IEnumerable<RemoteKeyListing> listings,
        Exception? exception,
        [EnumeratorCancellation] CancellationToken cancellationToken
    )
    {
        foreach (var listing in listings)
        {
            await Task.Yield();
            cancellationToken.ThrowIfCancellationRequested();
            yield return listing;
        }

        if (exception is not null)
            throw exception;
    }

    // Yields each listing, and runs onDisposed once the listing is disposed, however far it was read.
    private static async IAsyncEnumerable<RemoteKeyListing> ListUntilDisposedAsync(
        IEnumerable<RemoteKeyListing> listings,
        Action onDisposed,
        [EnumeratorCancellation] CancellationToken cancellationToken
    )
    {
        try
        {
            foreach (var listing in listings)
            {
                await Task.Yield();
                cancellationToken.ThrowIfCancellationRequested();
                yield return listing;
            }
        }
        finally
        {
            onDisposed();
        }
    }

    private Mock<IRemoteKeyProvider> CreateListingInner(
        IEnumerable<RemoteKeyListing> listings,
        Exception? exception = null
    )
    {
        var inner = CreateInner();
        inner
            .Setup(x => x.ListKeysAsync(ListRequest, It.IsAny<CancellationToken>()))
            .Returns(
                (RemoteKeyListRequest _, CancellationToken token) =>
                    ListAsync(listings, exception, token)
            )
            .Verifiable();
        return inner;
    }

    [Fact]
    public async Task ListKeysAsync_WhenTheListingEnds_ReturnsItsListingsAndRecordsOneCallWithoutAnAlgorithm()
    {
        var first = CreateListing("key-1");
        var second = CreateListing("key-2");
        var inner = CreateListingInner([first, second]);
        var provider = new RecordingRemoteKeyProvider(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        var listings = await provider
            .ListKeysAsync(ListRequest, CancellationToken.None)
            .ToListAsync(TestContext.Current.CancellationToken);

        Assert.Equal([first, second], listings);
        var tags = recorder.CreateTags("list_keys", algorithm: null, "success");
        recorder.AssertSingleCall(tags, ActivityStatusCode.Unset);
    }

    [Fact]
    public async Task ListKeysAsync_WhenTheListingThrows_RethrowsItAndRecordsTheFailureWithoutItsMessage()
    {
        var exception = new IOException("The service quoted key-1.");
        var inner = CreateListingInner([CreateListing("key-1")], exception);
        var provider = new RecordingRemoteKeyProvider(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        var thrown = await Assert.ThrowsAsync<IOException>(async () =>
            await provider
                .ListKeysAsync(ListRequest, CancellationToken.None)
                .ToListAsync(TestContext.Current.CancellationToken)
        );

        Assert.Same(exception, thrown);
        var tags = recorder.CreateTags("list_keys", algorithm: null, "failure");
        tags["error.type"] = "System.IO.IOException";
        recorder.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    [Fact]
    public async Task ListKeysAsync_WhenTheRegisteredProviderRefuses_RethrowsItAndRecordsTheRefusal()
    {
        var exception = new RemoteKeyRefusedException();
        var inner = CreateListingInner([CreateListing("key-1")], exception);
        var provider = new RecordingRemoteKeyProvider(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        var thrown = await Assert.ThrowsAsync<RemoteKeyRefusedException>(async () =>
            await provider
                .ListKeysAsync(ListRequest, CancellationToken.None)
                .ToListAsync(TestContext.Current.CancellationToken)
        );

        Assert.Same(exception, thrown);
        var tags = recorder.CreateTags("list_keys", algorithm: null, "refused");
        tags["error.type"] = "NCode.Secrets.RemoteKeys.RemoteKeyRefusedException";
        recorder.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    [Fact]
    public async Task ListKeysAsync_WhenTheCallerCancels_RecordsTheCancellation()
    {
        var inner = CreateListingInner([CreateListing("key-1"), CreateListing("key-2")]);
        var provider = new RecordingRemoteKeyProvider(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);
        using var cancellation = new CancellationTokenSource();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
        {
            await foreach (var _ in provider.ListKeysAsync(ListRequest, cancellation.Token))
                await cancellation.CancelAsync();
        });

        var tags = recorder.CreateTags("list_keys", algorithm: null, "canceled");
        tags["error.type"] = "System.OperationCanceledException";
        recorder.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    [Fact]
    public async Task ListKeysAsync_WhenTheCallerStopsReading_RecordsTheSuccess()
    {
        var inner = CreateListingInner([CreateListing("key-1"), CreateListing("key-2")]);
        var provider = new RecordingRemoteKeyProvider(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        await foreach (var _ in provider.ListKeysAsync(ListRequest, CancellationToken.None))
            break;

        var tags = recorder.CreateTags("list_keys", algorithm: null, "success");
        recorder.AssertSingleCall(tags, ActivityStatusCode.Unset);
    }

    [Fact]
    public async Task ListKeysAsync_WhenTheCallerStopsReading_DisposesTheRegisteredProvidersListing()
    {
        var disposed = false;
        var inner = CreateInner();
        inner
            .Setup(x => x.ListKeysAsync(ListRequest, It.IsAny<CancellationToken>()))
            .Returns(
                (RemoteKeyListRequest _, CancellationToken token) =>
                    ListUntilDisposedAsync(
                        [CreateListing("key-1"), CreateListing("key-2")],
                        () => disposed = true,
                        token
                    )
            )
            .Verifiable();
        var provider = new RecordingRemoteKeyProvider(inner.Object);

        await foreach (var _ in provider.ListKeysAsync(ListRequest, CancellationToken.None))
            break;

        Assert.True(disposed);
    }

    [Fact]
    public void ListKeysAsync_WhenTheListingIsNotRead_RecordsNothing()
    {
        var inner = CreateStrictMock<IRemoteKeyProvider>();
        var provider = new RecordingRemoteKeyProvider(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        _ = provider.ListKeysAsync(ListRequest, CancellationToken.None);

        Assert.Empty(recorder.Activities);
        Assert.Empty(recorder.Measurements);
    }

    [Fact]
    public void ListKeysAsync_WhenTheRequestIsNull_ThrowsAndRecordsNothing()
    {
        var inner = CreateStrictMock<IRemoteKeyProvider>();
        var provider = new RecordingRemoteKeyProvider(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        var exception = Assert.Throws<ArgumentNullException>(() =>
            provider.ListKeysAsync(null!, CancellationToken.None)
        );

        Assert.Equal("request", exception.ParamName);
        Assert.Empty(recorder.Activities);
        Assert.Empty(recorder.Measurements);
    }

    #endregion

    #region Name Property Tests

    [Fact]
    public void Name_Always_IsTheRegisteredProvidersName()
    {
        var inner = CreateInner();
        var provider = new RecordingRemoteKeyProvider(inner.Object);

        Assert.Equal(ProviderName, provider.Name);
    }

    #endregion
}
