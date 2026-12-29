// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.RemoteKeys;

// See ADR-1656.
// See ADR-1669.
// See ADR-1744 decision 3.
public class RecordingRemoteKeyManagerTests : BaseTests
{
    private const string ServiceName = "recording-manager-telemetry-kms";

    private const string KeyId = "key-1";

    private const string Deployment = "blue";

    private static RemoteSigningAlgorithm SigningRow { get; } =
        new()
        {
            Provider = ServiceName,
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

    private static RemoteKeyListRequest ListRequest { get; } = new() { Deployment = Deployment };

    // A registered manager whose name the recorded calls carry.
    private Mock<IRemoteKeyManager> CreateInner()
    {
        var inner = CreateStrictMock<IRemoteKeyManager>();
        inner.Setup(x => x.Name).Returns(ServiceName).Verifiable();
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
        var manager = new RecordingRemoteKeyManager(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ServiceName);

        var result = await manager.CreateKeyAsync(CreationRequest, CancellationToken.None);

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
        var manager = new RecordingRemoteKeyManager(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ServiceName);

        var thrown = await Assert.ThrowsAsync<CryptographicException>(async () =>
            await manager.CreateKeyAsync(CreationRequest, CancellationToken.None)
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
        var manager = new RecordingRemoteKeyManager(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ServiceName);

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await manager.CreateKeyAsync(CreationRequest, canceled)
        );

        var tags = recorder.CreateTags("create_key", "PS256", "canceled");
        tags["error.type"] = "System.OperationCanceledException";
        recorder.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    [Fact]
    public async Task CreateKeyAsync_WhenTheRequestIsNull_ThrowsAndRecordsNothing()
    {
        var inner = CreateStrictMock<IRemoteKeyManager>();
        var manager = new RecordingRemoteKeyManager(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ServiceName);

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await manager.CreateKeyAsync(null!, CancellationToken.None)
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
        var manager = new RecordingRemoteKeyManager(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ServiceName);

        await manager.DestroyKeyAsync(KeyId, CancellationToken.None);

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
        var manager = new RecordingRemoteKeyManager(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ServiceName);

        var thrown = await Assert.ThrowsAsync<IOException>(async () =>
            await manager.DestroyKeyAsync(KeyId, CancellationToken.None)
        );

        Assert.Same(exception, thrown);
        var tags = recorder.CreateTags("destroy_key", algorithm: null, "failure");
        tags["error.type"] = "System.IO.IOException";
        recorder.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    [Fact]
    public async Task DestroyKeyAsync_WhenTheKeyIdIsNull_ThrowsAndRecordsNothing()
    {
        var inner = CreateStrictMock<IRemoteKeyManager>();
        var manager = new RecordingRemoteKeyManager(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ServiceName);

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await manager.DestroyKeyAsync(null!, CancellationToken.None)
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
        var manager = new RecordingRemoteKeyManager(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ServiceName);

        await manager.RetagKeyAsync(KeyId, Deployment, CancellationToken.None);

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
        var manager = new RecordingRemoteKeyManager(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ServiceName);

        await Assert.ThrowsAsync<TaskCanceledException>(async () =>
            await manager.RetagKeyAsync(KeyId, Deployment, canceled)
        );

        var tags = recorder.CreateTags("retag_key", algorithm: null, "canceled");
        tags["error.type"] = "System.Threading.Tasks.TaskCanceledException";
        recorder.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    [Fact]
    public async Task RetagKeyAsync_WhenTheDeploymentIsNull_ThrowsAndRecordsNothing()
    {
        var inner = CreateStrictMock<IRemoteKeyManager>();
        var manager = new RecordingRemoteKeyManager(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ServiceName);

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await manager.RetagKeyAsync(KeyId, null!, CancellationToken.None)
        );

        Assert.Equal("deployment", exception.ParamName);
        Assert.Empty(recorder.Activities);
        Assert.Empty(recorder.Measurements);
    }

    [Fact]
    public async Task RetagKeyAsync_WhenTheKeyIdIsNull_ThrowsAndRecordsNothing()
    {
        var inner = CreateStrictMock<IRemoteKeyManager>();
        var manager = new RecordingRemoteKeyManager(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ServiceName);

        var exception = await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await manager.RetagKeyAsync(null!, Deployment, CancellationToken.None)
        );

        Assert.Equal("keyId", exception.ParamName);
        Assert.Empty(recorder.Activities);
        Assert.Empty(recorder.Measurements);
    }

    #endregion

    #region IsInLocation Tests

    [Fact]
    public void IsInLocation_Always_ForwardsTheCallAndRecordsNothing()
    {
        var inner = CreateStrictMock<IRemoteKeyManager>();
        inner.Setup(x => x.IsInLocation(KeyId)).Returns(true).Verifiable();
        var manager = new RecordingRemoteKeyManager(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ServiceName);

        var inLocation = manager.IsInLocation(KeyId);

        Assert.True(inLocation);
        Assert.Empty(recorder.Activities);
        Assert.Empty(recorder.Measurements);
    }

    #endregion

    #region TryValidateKeyId Tests

    [Fact]
    public void TryValidateKeyId_Always_ForwardsTheCallAndItsFailure()
    {
        var inner = CreateStrictMock<IRemoteKeyManager>();
        string? failure = "not valid";
        inner.Setup(x => x.TryValidateKeyId(KeyId, out failure)).Returns(false).Verifiable();
        var manager = new RecordingRemoteKeyManager(inner.Object);

        var valid = manager.TryValidateKeyId(KeyId, out var actual);

        Assert.False(valid);
        Assert.Equal("not valid", actual);
    }

    #endregion

    #region TryValidateIdentity Tests

    [Fact]
    public void TryValidateIdentity_Always_ForwardsTheCallAndItsFailure()
    {
        var inner = CreateStrictMock<IRemoteKeyManager>();
        string? failure = "not valid";
        inner
            .Setup(x => x.TryValidateIdentity("identity-1", out failure))
            .Returns(false)
            .Verifiable();
        var manager = new RecordingRemoteKeyManager(inner.Object);

        var valid = manager.TryValidateIdentity("identity-1", out var actual);

        Assert.False(valid);
        Assert.Equal("not valid", actual);
    }

    #endregion

    #region TryGetLocation Tests

    [Fact]
    public void TryGetLocation_Always_ForwardsTheCallAndItsLocation()
    {
        var inner = CreateStrictMock<IRemoteKeyManager>();
        string? location = "us-east-1";
        inner.Setup(x => x.TryGetLocation(KeyId, out location)).Returns(true).Verifiable();
        var manager = new RecordingRemoteKeyManager(inner.Object);

        var found = manager.TryGetLocation(KeyId, out var actual);

        Assert.True(found);
        Assert.Equal("us-east-1", actual);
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

    // Yields each listing after a yield of the thread, as a manager that pages through its service does, and throws the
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

    private Mock<IRemoteKeyManager> CreateListingInner(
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
        var manager = new RecordingRemoteKeyManager(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ServiceName);

        var listings = await manager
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
        var manager = new RecordingRemoteKeyManager(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ServiceName);

        var thrown = await Assert.ThrowsAsync<IOException>(async () =>
            await manager
                .ListKeysAsync(ListRequest, CancellationToken.None)
                .ToListAsync(TestContext.Current.CancellationToken)
        );

        Assert.Same(exception, thrown);
        var tags = recorder.CreateTags("list_keys", algorithm: null, "failure");
        tags["error.type"] = "System.IO.IOException";
        recorder.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    [Fact]
    public async Task ListKeysAsync_WhenTheRegisteredManagerRefuses_RethrowsItAndRecordsTheRefusal()
    {
        var exception = new RemoteKeyRefusedException();
        var inner = CreateListingInner([CreateListing("key-1")], exception);
        var manager = new RecordingRemoteKeyManager(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ServiceName);

        var thrown = await Assert.ThrowsAsync<RemoteKeyRefusedException>(async () =>
            await manager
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
        var manager = new RecordingRemoteKeyManager(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ServiceName);
        using var cancellation = new CancellationTokenSource();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
        {
            await foreach (var _ in manager.ListKeysAsync(ListRequest, cancellation.Token))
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
        var manager = new RecordingRemoteKeyManager(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ServiceName);

        await foreach (var _ in manager.ListKeysAsync(ListRequest, CancellationToken.None))
            break;

        var tags = recorder.CreateTags("list_keys", algorithm: null, "success");
        recorder.AssertSingleCall(tags, ActivityStatusCode.Unset);
    }

    [Fact]
    public async Task ListKeysAsync_WhenTheCallerStopsReading_DisposesTheRegisteredManagersListing()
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
        var manager = new RecordingRemoteKeyManager(inner.Object);

        await foreach (var _ in manager.ListKeysAsync(ListRequest, CancellationToken.None))
            break;

        Assert.True(disposed);
    }

    [Fact]
    public void ListKeysAsync_WhenTheListingIsNotRead_RecordsNothing()
    {
        var inner = CreateStrictMock<IRemoteKeyManager>();
        var manager = new RecordingRemoteKeyManager(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ServiceName);

        _ = manager.ListKeysAsync(ListRequest, CancellationToken.None);

        Assert.Empty(recorder.Activities);
        Assert.Empty(recorder.Measurements);
    }

    [Fact]
    public void ListKeysAsync_WhenTheRequestIsNull_ThrowsAndRecordsNothing()
    {
        var inner = CreateStrictMock<IRemoteKeyManager>();
        var manager = new RecordingRemoteKeyManager(inner.Object);
        using var recorder = new RemoteKeyTelemetryRecorder(ServiceName);

        var exception = Assert.Throws<ArgumentNullException>(() =>
            manager.ListKeysAsync(null!, CancellationToken.None)
        );

        Assert.Equal("request", exception.ParamName);
        Assert.Empty(recorder.Activities);
        Assert.Empty(recorder.Measurements);
    }

    #endregion

    #region Name Property Tests

    [Fact]
    public void Name_Always_IsTheRegisteredManagersName()
    {
        var inner = CreateInner();
        var manager = new RecordingRemoteKeyManager(inner.Object);

        Assert.Equal(ServiceName, manager.Name);
    }

    #endregion
}
