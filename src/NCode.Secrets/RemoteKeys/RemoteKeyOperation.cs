// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;

namespace NCode.Secrets.RemoteKeys;

/// <summary>
/// Represents one call to a key management service that the key model makes, or that a host makes through a provider
/// the catalog returns, from its start to its outcome, and records it as a span, a count and a duration tagged with
/// the provider's name, the operation, the outcome and, when the call has one, the algorithm.
/// </summary>
/// <param name="activity">The call's span, or <see langword="null"/> when no listener samples it.</param>
/// <param name="tags">The provider's name, the operation and, when the call has one, the algorithm.</param>
/// <param name="startTimestamp">The <see cref="Stopwatch"/> timestamp at which the call started.</param>
// See ADR-1599: no tag carries key material, a signature, a plaintext, a ciphertext or an exception's message.
internal readonly struct RemoteKeyOperation(Activity? activity, TagList tags, long startTimestamp)
{
    /// <summary>
    /// Gets the call's span, or <see langword="null"/> when no listener samples it.
    /// </summary>
    private Activity? Activity { get; } = activity;

    /// <summary>
    /// Gets the provider's name, the operation and, when the call has one, the algorithm that tag the call's span,
    /// count and duration.
    /// </summary>
    private TagList Tags { get; } = tags;

    /// <summary>
    /// Gets the <see cref="Stopwatch"/> timestamp at which the call started.
    /// </summary>
    private long StartTimestamp { get; } = startTimestamp;

    /// <summary>
    /// Makes a call of the bound remote key and records it: with the <c>success</c> outcome when the call returns, and
    /// otherwise with the outcome of the exception that ends it, which it then rethrows.
    /// </summary>
    /// <typeparam name="T">The type of the call's result.</typeparam>
    /// <param name="operation">The operation, one of the operation names of <see cref="RemoteKeyTelemetry"/>.</param>
    /// <param name="binding">The remote key, whose provider's name and algorithm tag the call.</param>
    /// <param name="call">The call to the key management service, which receives
    /// <paramref name="cancellationToken"/>.</param>
    /// <param name="cancellationToken">The caller's token to monitor for cancellation requests.</param>
    /// <returns>The call's result.</returns>
    public static ValueTask<T> RunAsync<T>(
        string operation,
        RemoteKeyBinding binding,
        Func<CancellationToken, ValueTask<T>> call,
        CancellationToken cancellationToken
    )
    {
        var provider = binding.Reference.Provider;
        var algorithm = binding.Algorithm.Algorithm;
        return RunAsync(operation, provider, algorithm, call, cancellationToken);
    }

    /// <summary>
    /// Makes a call of a provider and records it: with the <c>success</c> outcome when the call returns, and
    /// otherwise with the outcome of the exception that ends it, which it then rethrows.
    /// </summary>
    /// <typeparam name="T">The type of the call's result.</typeparam>
    /// <param name="operation">The operation, one of the operation names of <see cref="RemoteKeyTelemetry"/>.</param>
    /// <param name="provider">The name of the provider that makes the call.</param>
    /// <param name="algorithm">The algorithm of the row the call acts for, or <see langword="null"/> when the call
    /// names its key by its identifier alone.</param>
    /// <param name="call">The call to the key management service, which receives
    /// <paramref name="cancellationToken"/>.</param>
    /// <param name="cancellationToken">The caller's token to monitor for cancellation requests.</param>
    /// <returns>The call's result.</returns>
    public static async ValueTask<T> RunAsync<T>(
        string operation,
        string provider,
        string? algorithm,
        Func<CancellationToken, ValueTask<T>> call,
        CancellationToken cancellationToken
    )
    {
        var remoteKeyOperation = Start(operation, provider, algorithm);
        try
        {
            var result = await call(cancellationToken).ConfigureAwait(false);
            remoteKeyOperation.Complete();
            return result;
        }
        catch (Exception exception)
        {
            remoteKeyOperation.Fail(exception, cancellationToken);
            throw;
        }
    }

    /// <summary>
    /// Makes a call of a provider that returns no result and records it: with the <c>success</c> outcome when the call
    /// returns, and otherwise with the outcome of the exception that ends it, which it then rethrows.
    /// </summary>
    /// <param name="operation">The operation, one of the operation names of <see cref="RemoteKeyTelemetry"/>.</param>
    /// <param name="provider">The name of the provider that makes the call.</param>
    /// <param name="algorithm">The algorithm of the row the call acts for, or <see langword="null"/> when the call
    /// names its key by its identifier alone.</param>
    /// <param name="call">The call to the key management service, which receives
    /// <paramref name="cancellationToken"/>.</param>
    /// <param name="cancellationToken">The caller's token to monitor for cancellation requests.</param>
    /// <returns>A task that completes when the call completes.</returns>
    public static async ValueTask RunAsync(
        string operation,
        string provider,
        string? algorithm,
        Func<CancellationToken, ValueTask> call,
        CancellationToken cancellationToken
    )
    {
        // The overload that returns a result records this call too, so a call with no result records its outcome as
        // every other call does.
        await RunAsync<bool>(operation, provider, algorithm, CallAsync, cancellationToken)
            .ConfigureAwait(false);

        async ValueTask<bool> CallAsync(CancellationToken token)
        {
            await call(token).ConfigureAwait(false);
            return true;
        }
    }

    /// <summary>
    /// Starts recording a call of a provider.
    /// </summary>
    /// <param name="operation">The operation, one of the operation names of <see cref="RemoteKeyTelemetry"/>.</param>
    /// <param name="provider">The name of the provider that makes the call.</param>
    /// <param name="algorithm">The algorithm of the row the call acts for, or <see langword="null"/> when the call
    /// names its key by its identifier alone.</param>
    /// <returns>The call, which <see cref="Complete"/> or <see cref="Fail"/> ends.</returns>
    public static RemoteKeyOperation Start(string operation, string provider, string? algorithm)
    {
        var tags = new TagList
        {
            { RemoteKeyTelemetry.ProviderTag, provider },
            { RemoteKeyTelemetry.OperationTag, operation },
        };
        if (algorithm is not null)
            tags.Add(RemoteKeyTelemetry.AlgorithmTag, algorithm);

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
    /// <see cref="RemoteKeyRefusedException"/>, <c>canceled</c> for an <see cref="OperationCanceledException"/> once
    /// the caller's token is canceled, and <c>failure</c> for any other, such as a provider's own timeout; and tags it
    /// with the exception's type, never its message.
    /// </summary>
    /// <param name="exception">The exception that ended the call.</param>
    /// <param name="cancellationToken">The caller's token, whose cancellation alone makes a canceled call
    /// <c>canceled</c>.</param>
    public void Fail(Exception exception, CancellationToken cancellationToken)
    {
        var outcome = exception switch
        {
            RemoteKeyRefusedException => RemoteKeyTelemetry.RefusedOutcome,
            OperationCanceledException when cancellationToken.IsCancellationRequested =>
                RemoteKeyTelemetry.CanceledOutcome,
            _ => RemoteKeyTelemetry.FailureOutcome,
        };
        var exceptionType = exception.GetType();
        Stop(outcome, exceptionType.FullName);
    }

    /// <summary>
    /// Counts and times the call with its tags and its outcome, and ends its span, with the status <c>Error</c> when
    /// an exception ended the call.
    /// </summary>
    /// <param name="outcome">The call's outcome, one of the outcome values of <see cref="RemoteKeyTelemetry"/>.</param>
    /// <param name="errorType">The full type name of the exception that ended the call, or <see langword="null"/> when
    /// the call succeeded.</param>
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
