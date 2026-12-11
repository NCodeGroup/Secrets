// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Security.Cryptography;

namespace NCode.Secrets.RemoteKeys;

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
            Provider = CreateStrictMock<IRemoteKeyProvider>().Object,
            Reference = new RemoteKeyReference(providerName, "key-1"),
            Algorithm = SigningRow,
        };

    private static Dictionary<string, object?> CreateTags(string outcome) =>
        new()
        {
            ["ncode.secrets.remote_key.provider"] = ProviderName,
            ["ncode.secrets.remote_key.operation"] = "sign",
            ["ncode.secrets.remote_key.algorithm"] = "PS256",
            ["ncode.secrets.remote_key.outcome"] = outcome,
        };

    #region Complete Tests

    [Fact]
    public void Complete_RecordsASpanACountAndADurationWithTheSuccessOutcome()
    {
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        var operation = RemoteKeyOperation.Start("sign", CreateBinding(ProviderName));
        operation.Complete();

        recorder.AssertSingleCall(CreateTags("success"), ActivityStatusCode.Unset);
    }

    [Fact]
    public void Complete_AfterStart_LeavesNoCurrentActivity()
    {
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);
        var operation = RemoteKeyOperation.Start("sign", CreateBinding(ProviderName));
        Assert.NotNull(Activity.Current);

        operation.Complete();

        Assert.Null(Activity.Current);
    }

    [Fact]
    public void Complete_ForAnotherProvider_IsNotSeenByTheRecorderOfTheProvider()
    {
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        var operation = RemoteKeyOperation.Start("sign", CreateBinding("other-telemetry-kms"));
        operation.Complete();

        Assert.Empty(recorder.Activities);
        Assert.Empty(recorder.Measurements);
    }

    #endregion

    #region Fail Tests

    [Theory]
    [InlineData(typeof(RemoteKeyRefusedException), "refused")]
    [InlineData(typeof(OperationCanceledException), "canceled")]
    [InlineData(typeof(TaskCanceledException), "canceled")]
    [InlineData(typeof(CryptographicException), "failure")]
    [InlineData(typeof(IOException), "failure")]
    public void Fail_RecordsTheOutcomeAndTheExceptionTypeAsAnError(
        Type exceptionType,
        string outcome
    )
    {
        var exception = Assert.IsAssignableFrom<Exception>(Activator.CreateInstance(exceptionType));
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);

        var operation = RemoteKeyOperation.Start("sign", CreateBinding(ProviderName));
        operation.Fail(exception);

        var tags = CreateTags(outcome);
        tags["error.type"] = exceptionType.FullName;
        recorder.AssertSingleCall(tags, ActivityStatusCode.Error);
    }

    [Fact]
    public void Fail_AfterStart_LeavesNoCurrentActivity()
    {
        using var recorder = new RemoteKeyTelemetryRecorder(ProviderName);
        var operation = RemoteKeyOperation.Start("sign", CreateBinding(ProviderName));
        Assert.NotNull(Activity.Current);

        operation.Fail(new IOException());

        Assert.Null(Activity.Current);
    }

    #endregion
}
