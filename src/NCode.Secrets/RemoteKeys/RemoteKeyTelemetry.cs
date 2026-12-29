// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Provides the activity source, the counter and the duration histogram that record each call to a key management
/// service that the key model makes, or that a host makes through a provider the catalog returns, and the names of
/// their tags and tag values.
/// </summary>
// See ADR-1599: a remote key is data that no container creates, so its source and meter are static.
internal static class RemoteKeyTelemetry
{
    // The names of the span and the instruments.

    /// <summary>
    /// The name of the span of each call, the duration histogram's name without its <c>.duration</c> suffix.
    /// </summary>
    public const string SpanName = "ncode.secrets.remote_key.call";

    /// <summary>
    /// The name of the counter of calls.
    /// </summary>
    public const string CallsName = "ncode.secrets.remote_key.calls";

    /// <summary>
    /// The name of the histogram of the duration of calls, in seconds.
    /// </summary>
    public const string DurationName = "ncode.secrets.remote_key.call.duration";

    // The names of the tags that each span, count and duration carries.

    /// <summary>
    /// The name of the tag that holds the name of the registered provider that the call goes through.
    /// </summary>
    public const string ProviderTag = "ncode.secrets.remote_key.provider";

    /// <summary>
    /// The name of the tag that holds the operation, one of the operation names of this class.
    /// </summary>
    public const string OperationTag = "ncode.secrets.remote_key.operation";

    /// <summary>
    /// The name of the tag that holds the algorithm of the binding's row, or of the row a key is created for. A call
    /// that names its key by its identifier alone, or that lists keys, carries no such tag.
    /// </summary>
    public const string AlgorithmTag = "ncode.secrets.remote_key.algorithm";

    /// <summary>
    /// The name of the tag that holds the outcome, one of the outcome values of this class.
    /// </summary>
    public const string OutcomeTag = "ncode.secrets.remote_key.outcome";

    /// <summary>
    /// The name of the tag that holds the full type name of the exception that ended a call whose outcome is not
    /// <see cref="SuccessOutcome"/>, as the OpenTelemetry semantic conventions name it.
    /// </summary>
    public const string ErrorTypeTag = "error.type";

    // The values of the operation tag, named after the provider's methods.

    /// <summary>
    /// The operation of a call that signs through the provider.
    /// </summary>
    public const string SignOperation = "sign";

    /// <summary>
    /// The operation of a call that decrypts through the provider.
    /// </summary>
    public const string DecryptOperation = "decrypt";

    /// <summary>
    /// The operation of a call that agrees a shared secret through the provider.
    /// </summary>
    public const string DeriveSharedSecretOperation = "derive_shared_secret";

    /// <summary>
    /// The operation of a call that decapsulates a shared secret through the provider.
    /// </summary>
    public const string DecapsulateOperation = "decapsulate";

    /// <summary>
    /// The operation of a call that reads the public half of a key through the provider.
    /// </summary>
    public const string GetPublicKeyOperation = "get_public_key";

    /// <summary>
    /// The operation of a call that creates a key through the provider.
    /// </summary>
    public const string CreateKeyOperation = "create_key";

    /// <summary>
    /// The operation of a call that destroys a key through the provider.
    /// </summary>
    public const string DestroyKeyOperation = "destroy_key";

    /// <summary>
    /// The operation of a call that sets the deployment of a key through the provider.
    /// </summary>
    public const string RetagKeyOperation = "retag_key";

    /// <summary>
    /// The operation of a listing of keys through the provider, from its first request to its end.
    /// </summary>
    public const string ListKeysOperation = "list_keys";

    /// <summary>
    /// The operation of a call that wraps a key through a wrapper the catalog returns.
    /// </summary>
    public const string WrapKeyOperation = "wrap_key";

    /// <summary>
    /// The operation of a call that unwraps a key through a wrapper the catalog returns.
    /// </summary>
    public const string UnwrapKeyOperation = "unwrap_key";

    // The values of the outcome tag.

    /// <summary>
    /// The outcome of a call that returned, with a result the key model accepts where it checks one.
    /// </summary>
    public const string SuccessOutcome = "success";

    /// <summary>
    /// The outcome of a call that ended with a <see cref="RemoteKeyRefusedException"/>.
    /// </summary>
    public const string RefusedOutcome = "refused";

    /// <summary>
    /// The outcome of a call that ended with an <see cref="OperationCanceledException"/> once the caller's token was
    /// canceled.
    /// </summary>
    public const string CanceledOutcome = "canceled";

    /// <summary>
    /// The outcome of a call that ended with any other exception, a canceled call the caller didn't cancel included.
    /// </summary>
    public const string FailureOutcome = "failure";

    /// <summary>
    /// Gets the meter that creates the counter and the histogram.
    /// </summary>
    private static Meter Meter { get; } = new(SecretsTelemetry.MeterName);

    /// <summary>
    /// Gets the bucket boundaries, in seconds, that OpenTelemetry advises for the duration of an outbound call.
    /// </summary>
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
            "The number of calls to a key management service that the key model makes, or that a host makes through a provider the catalog returns."
        );

    /// <summary>
    /// Gets the histogram of the duration of calls, in seconds.
    /// </summary>
    public static Histogram<double> Duration { get; } =
        Meter.CreateHistogram(
            DurationName,
            "s",
            "The duration of the calls to a key management service that the key model makes, or that a host makes through a provider the catalog returns.",
            tags: null,
            DurationAdvice
        );
}
