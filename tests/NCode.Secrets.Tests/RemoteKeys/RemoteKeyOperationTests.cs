// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Security.Cryptography;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.RemoteKeys;

// See ADR-1599.
public class RemoteKeyOperationTests : BaseTests
{
    private const string ProviderName = "operation-telemetry-kms";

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

    private RemoteKeyBinding CreateBinding(string providerName) =>
        new()
        {
            Services = RemoteKeyServices.Create(
                providerName,
                isDescribed: true,
                [
                    new(
                        typeof(IRemotePublicKeyReader),
                        CreateStrictMock<IRemotePublicKeyReader>().Object
                    ),
                ]
            ),
            Reference = new RemoteKeyReference(providerName, "key-1"),
            Algorithm = SigningRow,
        };

    #region Start Tests

    [Fact]
    public void Start_WithAProviderAndAnAlgorithm_RecordsThemOnTheCall()
    {
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        var operation = RemoteKeyOperation.Start("create_key", ProviderName, "PS256");
        operation.Complete();

        var tags = recorder.CreateTags("create_key", "PS256", "success");
        recorder.AssertSingleCall(tags, ActivityStatusCode.Unset);
    }

    [Fact]
    public void Start_WithoutAnAlgorithm_RecordsNoAlgorithmTag()
    {
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        var operation = RemoteKeyOperation.Start("destroy_key", ProviderName, algorithm: null);
        operation.Complete();

        var tags = recorder.CreateTags("destroy_key", algorithm: null, "success");
        recorder.AssertSingleCall(tags, ActivityStatusCode.Unset);
    }

    #endregion

    #region Complete Tests

    [Fact]
    public void Complete_RecordsASpanACountAndADurationWithTheSuccessOutcome()
    {
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        var operation = RemoteKeyOperation.Start("sign", ProviderName, SigningRow.Algorithm);
        operation.Complete();

        var tags = recorder.CreateTags("sign", "PS256", "success");
        recorder.AssertSingleCall(tags, ActivityStatusCode.Unset);
    }

    [Fact]
    public void Complete_AfterStart_LeavesNoCurrentActivity()
    {
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);
        var operation = RemoteKeyOperation.Start("sign", ProviderName, SigningRow.Algorithm);
        Assert.NotNull(Activity.Current);

        operation.Complete();

        Assert.Null(Activity.Current);
    }

    [Fact]
    public void Complete_ForAnotherProvider_IsNotSeenByTheRecorderOfTheProvider()
    {
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        var operation = RemoteKeyOperation.Start(
            "sign",
            "other-telemetry-kms",
            SigningRow.Algorithm
        );
        operation.Complete();

        Assert.Empty(recorder.Activities);
        Assert.Empty(recorder.Measurements);
    }

    #endregion

    #region Fail Tests

    [Theory]
    [InlineData(typeof(RemoteKeyRefusedException), "refused")]
    [InlineData(typeof(OperationCanceledException), "failure")]
    [InlineData(typeof(TaskCanceledException), "failure")]
    [InlineData(typeof(CryptographicException), "failure")]
    [InlineData(typeof(IOException), "failure")]
    public void Fail_WhenTheCallerDidNotCancel_RecordsTheOutcomeAndTheExceptionTypeAsAnError(
        Type exceptionType,
        string outcome
    )
    {
        var exception = Assert.IsAssignableFrom<Exception>(Activator.CreateInstance(exceptionType));
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        var operation = RemoteKeyOperation.Start("sign", ProviderName, SigningRow.Algorithm);
        operation.Fail(exception, CancellationToken.None);

        var tags = recorder.CreateTags("sign", "PS256", outcome);
        tags["error.type"] = exceptionType.FullName;
        recorder.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    [Theory]
    [InlineData(typeof(RemoteKeyRefusedException), "refused")]
    [InlineData(typeof(OperationCanceledException), "canceled")]
    [InlineData(typeof(TaskCanceledException), "canceled")]
    [InlineData(typeof(IOException), "failure")]
    public void Fail_WhenTheCallerCanceled_RecordsTheOutcomeAndTheExceptionTypeAsAnError(
        Type exceptionType,
        string outcome
    )
    {
        var exception = Assert.IsAssignableFrom<Exception>(Activator.CreateInstance(exceptionType));
        var canceled = new CancellationToken(canceled: true);
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        var operation = RemoteKeyOperation.Start("sign", ProviderName, SigningRow.Algorithm);
        operation.Fail(exception, canceled);

        var tags = recorder.CreateTags("sign", "PS256", outcome);
        tags["error.type"] = exceptionType.FullName;
        recorder.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    [Fact]
    public void Fail_AfterStart_LeavesNoCurrentActivity()
    {
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);
        var operation = RemoteKeyOperation.Start("sign", ProviderName, SigningRow.Algorithm);
        Assert.NotNull(Activity.Current);

        operation.Fail(new IOException(), CancellationToken.None);

        Assert.Null(Activity.Current);
    }

    #endregion

    #region RunAsync Tests

    [Fact]
    public async Task RunAsync_WhenTheCallReturns_ReturnsItsResultAndRecordsTheSuccess()
    {
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        var result = await RemoteKeyOperation.RunAsync(
            "sign",
            CreateBinding(ProviderName),
            _ => ValueTask.FromResult(42),
            CancellationToken.None
        );

        Assert.Equal(42, result);
        var tags = recorder.CreateTags("sign", "PS256", "success");
        recorder.AssertSingleCall(tags, ActivityStatusCode.Unset);
    }

    [Fact]
    public async Task RunAsync_PassesTheCallersTokenToTheCall()
    {
        using var source = new CancellationTokenSource();
        CancellationToken received = default;

        await RemoteKeyOperation.RunAsync(
            "sign",
            CreateBinding(ProviderName),
            token =>
            {
                received = token;
                return ValueTask.FromResult(0);
            },
            source.Token
        );

        Assert.Equal(source.Token, received);
    }

    [Fact]
    public async Task RunAsync_WhenTheCallThrows_RethrowsItAndRecordsTheFailure()
    {
        var exception = new IOException();
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        var thrown = await Assert.ThrowsAsync<IOException>(async () =>
            await RemoteKeyOperation.RunAsync<int>(
                "sign",
                CreateBinding(ProviderName),
                _ => throw exception,
                CancellationToken.None
            )
        );

        Assert.Same(exception, thrown);
        var tags = recorder.CreateTags("sign", "PS256", "failure");
        tags["error.type"] = "System.IO.IOException";
        recorder.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    [Fact]
    public async Task RunAsync_WhenTheCallerCancels_RecordsTheCancellation()
    {
        var canceled = new CancellationToken(canceled: true);
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await RemoteKeyOperation.RunAsync<int>(
                "sign",
                CreateBinding(ProviderName),
                token => throw new OperationCanceledException(token),
                canceled
            )
        );

        var tags = recorder.CreateTags("sign", "PS256", "canceled");
        tags["error.type"] = "System.OperationCanceledException";
        recorder.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    [Fact]
    public async Task RunAsync_WhenTheCallTimesOut_RecordsTheFailure()
    {
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        await Assert.ThrowsAsync<TaskCanceledException>(async () =>
            await RemoteKeyOperation.RunAsync<int>(
                "sign",
                CreateBinding(ProviderName),
                _ => throw new TaskCanceledException(),
                CancellationToken.None
            )
        );

        var tags = recorder.CreateTags("sign", "PS256", "failure");
        tags["error.type"] = "System.Threading.Tasks.TaskCanceledException";
        recorder.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    [Fact]
    public async Task RunAsync_WithAProviderAndAnAlgorithm_ReturnsTheResultAndRecordsThem()
    {
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        var result = await RemoteKeyOperation.RunAsync(
            "create_key",
            ProviderName,
            SigningRow.Algorithm,
            _ => ValueTask.FromResult(42),
            CancellationToken.None
        );

        Assert.Equal(42, result);
        var tags = recorder.CreateTags("create_key", "PS256", "success");
        recorder.AssertSingleCall(tags, ActivityStatusCode.Unset);
    }

    [Fact]
    public async Task RunAsync_WithAProviderAndNoResult_RecordsTheSuccessWithoutAnAlgorithm()
    {
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        await RemoteKeyOperation.RunAsync(
            "destroy_key",
            ProviderName,
            algorithm: null,
            _ => ValueTask.CompletedTask,
            CancellationToken.None
        );

        var tags = recorder.CreateTags("destroy_key", algorithm: null, "success");
        recorder.AssertSingleCall(tags, ActivityStatusCode.Unset);
    }

    [Fact]
    public async Task RunAsync_WhenACallWithNoResultThrows_RethrowsItAndRecordsTheFailure()
    {
        var exception = new IOException();
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        var thrown = await Assert.ThrowsAsync<IOException>(async () =>
            await RemoteKeyOperation.RunAsync(
                "retag_key",
                ProviderName,
                algorithm: null,
                _ => ValueTask.FromException(exception),
                CancellationToken.None
            )
        );

        Assert.Same(exception, thrown);
        var tags = recorder.CreateTags("retag_key", algorithm: null, "failure");
        tags["error.type"] = "System.IO.IOException";
        recorder.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    #endregion
}
