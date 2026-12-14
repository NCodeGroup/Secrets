// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Security.Cryptography;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.RemoteKeys;

// See ADR-1656.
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

        var tags = recorder.CreateTags("destroy_key", "PS256", "success");
        tags.Remove("ncode.secrets.remote_key.algorithm");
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
        var tags = recorder.CreateTags("destroy_key", "PS256", "failure");
        tags.Remove("ncode.secrets.remote_key.algorithm");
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

        var tags = recorder.CreateTags("retag_key", "PS256", "success");
        tags.Remove("ncode.secrets.remote_key.algorithm");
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

        var tags = recorder.CreateTags("retag_key", "PS256", "canceled");
        tags.Remove("ncode.secrets.remote_key.algorithm");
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

    #endregion

    #region SignAsync Tests

    [Fact]
    public async Task SignAsync_ForwardsTheCallAndRecordsNothing()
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

    #region Name Property Tests

    [Fact]
    public void Name_IsTheRegisteredProvidersName()
    {
        var inner = CreateInner();
        var provider = new RecordingRemoteKeyProvider(inner.Object);

        Assert.Equal(ProviderName, provider.Name);
    }

    #endregion
}
