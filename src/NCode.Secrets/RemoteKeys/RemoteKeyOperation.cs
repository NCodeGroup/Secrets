// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Represents one call the key model makes to a key management service, from its start to its outcome, and records it
/// as a span, a count and a duration tagged with the provider's name, the operation, the algorithm and the outcome.
/// </summary>
/// <param name="activity">The call's span, or <see langword="null"/> when no listener samples it.</param>
/// <param name="tags">The provider's name, the operation and the algorithm.</param>
/// <param name="startTimestamp">The <see cref="Stopwatch"/> timestamp at which the call started.</param>
// See ADR-1599: no tag carries key material, a signature, a plaintext, a ciphertext or an exception's message.
internal readonly struct RemoteKeyOperation(Activity? activity, TagList tags, long startTimestamp)
{
    private Activity? Activity { get; } = activity;

    private TagList Tags { get; } = tags;

    private long StartTimestamp { get; } = startTimestamp;

    /// <summary>
    /// Starts recording a call of the bound remote key.
    /// </summary>
    /// <param name="operation">The operation, one of the operation names of <see cref="RemoteKeyTelemetry"/>.</param>
    /// <param name="binding">The remote key, whose provider's name and algorithm tag the call.</param>
    /// <returns>The call, which <see cref="Complete"/> or <see cref="Fail"/> ends.</returns>
    public static RemoteKeyOperation Start(string operation, RemoteKeyBinding binding)
    {
        var tags = new TagList
        {
            { RemoteKeyTelemetry.ProviderTag, binding.Reference.Provider },
            { RemoteKeyTelemetry.OperationTag, operation },
            { RemoteKeyTelemetry.AlgorithmTag, binding.Algorithm.Algorithm },
        };
        var activity = RemoteKeyTelemetry.ActivitySource.StartActivity(
            RemoteKeyTelemetry.SpanName,
            ActivityKind.Client,
            default(ActivityContext),
            tags
        );
        var startTimestamp = Stopwatch.GetTimestamp();
        return new RemoteKeyOperation(activity, tags, startTimestamp);
    }

    /// <summary>
    /// Ends the call with the <c>success</c> outcome.
    /// </summary>
    public void Complete() => Stop(RemoteKeyTelemetry.SuccessOutcome, errorType: null);

    /// <summary>
    /// Ends the call with the outcome of the exception that ended it: <c>refused</c> for a
    /// <see cref="RemoteKeyRefusedException"/>, <c>canceled</c> for an <see cref="OperationCanceledException"/> and
    /// <c>failure</c> for any other, and tags it with the exception's type, never its message.
    /// </summary>
    /// <param name="exception">The exception that ended the call.</param>
    public void Fail(Exception exception)
    {
        var outcome = exception switch
        {
            RemoteKeyRefusedException => RemoteKeyTelemetry.RefusedOutcome,
            OperationCanceledException => RemoteKeyTelemetry.CanceledOutcome,
            _ => RemoteKeyTelemetry.FailureOutcome,
        };
        var exceptionType = exception.GetType();
        Stop(outcome, exceptionType.FullName);
    }

    private void Stop(string outcome, string? errorType)
    {
        var elapsed = Stopwatch.GetElapsedTime(StartTimestamp);
        var tags = Tags;
        tags.Add(RemoteKeyTelemetry.OutcomeTag, outcome);
        if (errorType is not null)
            tags.Add(RemoteKeyTelemetry.ErrorTypeTag, errorType);

        RemoteKeyTelemetry.Calls.Add(1, tags);
        RemoteKeyTelemetry.Duration.Record(elapsed.TotalSeconds, tags);

        if (Activity is not { } activity)
            return;

        activity.SetTag(RemoteKeyTelemetry.OutcomeTag, outcome);
        if (errorType is not null)
        {
            activity.SetTag(RemoteKeyTelemetry.ErrorTypeTag, errorType);
            activity.SetStatus(ActivityStatusCode.Error);
        }

        activity.Dispose();
    }
}
