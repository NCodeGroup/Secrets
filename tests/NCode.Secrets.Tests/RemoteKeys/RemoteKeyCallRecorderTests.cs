// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using NCode.Secrets.RemoteKeys;

namespace NCode.Secrets.Tests.RemoteKeys;

// See ADR-1750 decision 5.
public class RemoteKeyCallRecorderTests : BaseTests
{
    private const string ServiceName = "call-recorder-telemetry-kms";

    private static RemoteKeyCallRecorder CreateRecorder() =>
        new(ServiceName, ["wrap_key", "list_keys"]);

    private static async IAsyncEnumerable<int> StreamAsync(
        bool fail,
        [EnumeratorCancellation] CancellationToken cancellationToken
    )
    {
        await Task.Yield();
        cancellationToken.ThrowIfCancellationRequested();
        yield return 1;
        if (fail)
            throw new CryptographicException();
        yield return 2;
    }

    #region RecordAsync Tests

    [Fact]
    public async Task RecordAsync_WhenTheCallReturns_ReturnsItsResultAndRecordsIt()
    {
        var recorder = CreateRecorder();
        using var telemetry = new RemoteKeyTelemetryRecorder(ServiceName);

        var result = await recorder.RecordAsync(
            "wrap_key",
            "RS256",
            _ => ValueTask.FromResult(7),
            CancellationToken.None
        );

        Assert.Equal(7, result);
        var tags = telemetry.CreateTags("wrap_key", "RS256", "success");
        telemetry.AssertSingleCall(tags, ActivityStatusCode.Unset);
    }

    [Fact]
    public async Task RecordAsync_WithNoResult_WhenTheCallThrows_RecordsTheFailure()
    {
        var recorder = CreateRecorder();
        using var telemetry = new RemoteKeyTelemetryRecorder(ServiceName);

        await Assert.ThrowsAsync<CryptographicException>(() =>
            recorder
                .RecordAsync(
                    "wrap_key",
                    algorithm: null,
                    _ => throw new CryptographicException(),
                    CancellationToken.None
                )
                .AsTask()
        );

        var tags = telemetry.CreateTags("wrap_key", algorithm: null, "failure");
        tags["error.type"] = typeof(CryptographicException).FullName;
        telemetry.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    [Fact]
    public async Task RecordAsync_WhenTheOperationIsNotDeclared_ThrowsAndRecordsNothing()
    {
        var recorder = CreateRecorder();
        using var telemetry = new RemoteKeyTelemetryRecorder(ServiceName);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            recorder
                .RecordAsync(
                    "sign",
                    algorithm: null,
                    _ => ValueTask.CompletedTask,
                    CancellationToken.None
                )
                .AsTask()
        );

        Assert.Empty(telemetry.Activities);
    }

    #endregion

    #region RecordStreamAsync Tests

    [Fact]
    public async Task RecordStreamAsync_WhenTheStreamEnds_ReturnsItsResultsAndRecordsOneCall()
    {
        var recorder = CreateRecorder();
        using var telemetry = new RemoteKeyTelemetryRecorder(ServiceName);

        var results = await recorder
            .RecordStreamAsync(
                "list_keys",
                algorithm: null,
                token => StreamAsync(fail: false, token),
                CancellationToken.None
            )
            .ToListAsync(TestContext.Current.CancellationToken);

        Assert.Equal([1, 2], results);
        var tags = telemetry.CreateTags("list_keys", algorithm: null, "success");
        telemetry.AssertSingleCall(tags, ActivityStatusCode.Unset);
    }

    [Fact]
    public async Task RecordStreamAsync_WhenTheStreamThrows_RecordsTheFailure()
    {
        var recorder = CreateRecorder();
        using var telemetry = new RemoteKeyTelemetryRecorder(ServiceName);

        await Assert.ThrowsAsync<CryptographicException>(async () =>
            await recorder
                .RecordStreamAsync(
                    "list_keys",
                    algorithm: null,
                    token => StreamAsync(fail: true, token),
                    CancellationToken.None
                )
                .ToListAsync(TestContext.Current.CancellationToken)
        );

        var tags = telemetry.CreateTags("list_keys", algorithm: null, "failure");
        tags["error.type"] = typeof(CryptographicException).FullName;
        telemetry.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    [Fact]
    public void RecordStreamAsync_WhenTheOperationIsNotDeclared_ThrowsBeforeTheStreamIsRead()
    {
        var recorder = CreateRecorder();

        Assert.Throws<InvalidOperationException>(() =>
            recorder.RecordStreamAsync(
                "create_key",
                algorithm: null,
                token => StreamAsync(fail: false, token),
                CancellationToken.None
            )
        );
    }

    #endregion
}
