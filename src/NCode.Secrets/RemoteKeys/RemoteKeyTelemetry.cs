// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Provides the activity source, the counter and the duration histogram that record each call the key model makes to a
/// key management service, and the names of their tags and tag values.
/// </summary>
// See ADR-1599: a remote key is data that no container creates, so its source and meter are static.
internal static class RemoteKeyTelemetry
{
    public const string SpanName = "ncode.secrets.remote_key.call";
    public const string CallsName = "ncode.secrets.remote_key.calls";
    public const string DurationName = "ncode.secrets.remote_key.call.duration";

    public const string ProviderTag = "ncode.secrets.remote_key.provider";
    public const string OperationTag = "ncode.secrets.remote_key.operation";
    public const string AlgorithmTag = "ncode.secrets.remote_key.algorithm";
    public const string OutcomeTag = "ncode.secrets.remote_key.outcome";
    public const string ErrorTypeTag = "error.type";

    public const string SignOperation = "sign";
    public const string DecryptOperation = "decrypt";
    public const string DeriveSharedSecretOperation = "derive_shared_secret";
    public const string GetPublicKeyOperation = "get_public_key";

    public const string SuccessOutcome = "success";
    public const string RefusedOutcome = "refused";
    public const string CanceledOutcome = "canceled";
    public const string FailureOutcome = "failure";

    private static Meter Meter { get; } = new(SecretsTelemetry.MeterName);

    // The bucket boundaries OpenTelemetry advises for the duration of an outbound call.
    private static InstrumentAdvice<double> DurationAdvice { get; } =
        new()
        {
            HistogramBucketBoundaries =
            [
                0.005,
                0.01,
                0.025,
                0.05,
                0.075,
                0.1,
                0.25,
                0.5,
                0.75,
                1,
                2.5,
                5,
                7.5,
                10,
            ],
        };

    /// <summary>
    /// Gets the activity source that starts a span for each call.
    /// </summary>
    public static ActivitySource ActivitySource { get; } = new(SecretsTelemetry.ActivitySourceName);

    /// <summary>
    /// Gets the counter of calls.
    /// </summary>
    public static Counter<long> Calls { get; } =
        Meter.CreateCounter<long>(
            CallsName,
            "{call}",
            "The number of calls the key model makes to a key management service."
        );

    /// <summary>
    /// Gets the histogram of the duration of calls, in seconds.
    /// </summary>
    public static Histogram<double> Duration { get; } =
        Meter.CreateHistogram(
            DurationName,
            "s",
            "The duration of the calls the key model makes to a key management service.",
            tags: null,
            DurationAdvice
        );
}
