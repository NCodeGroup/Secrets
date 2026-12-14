// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Diagnostics.Metrics;
using Xunit;

namespace NCode.Secrets.GoogleCloudKms.Tests;

// Records the spans and the measurements of the NCode.Secrets activity source and meter for the listings of one
// provider that the test which creates it makes (ADR-1669). It starts an activity of its own and keeps only what that
// activity's trace holds, so a listing of the same provider by a test that runs at the same time never reaches it.
// tests/NCode.Secrets.AwsKms.Tests and tests/NCode.Secrets.AzureKeyVault.Tests hold the same class in their own
// namespaces: a change to one copy is made in all three.
internal sealed class RemoteKeyListingRecorder : IDisposable
{
    public RemoteKeyListingRecorder(string provider)
    {
        Provider = provider;
        // The test's listing runs under this activity, so its span and its measurements carry the activity's trace.
        TestActivity = new Activity("RemoteKeyListingRecorder").Start();
        ActivityListener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == SecretsTelemetry.ActivitySourceName,
            Sample = (ref _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = OnActivityStopped,
        };
        ActivitySource.AddActivityListener(ActivityListener);
        MeterListener = new MeterListener
        {
            InstrumentPublished = (instrument, listener) =>
            {
                if (instrument.Meter.Name == SecretsTelemetry.MeterName)
                    listener.EnableMeasurementEvents(instrument);
            },
        };
        MeterListener.SetMeasurementEventCallback<long>(
            (instrument, value, tags, _) => OnMeasurement(instrument, value, tags)
        );
        MeterListener.SetMeasurementEventCallback<double>(
            (instrument, value, tags, _) => OnMeasurement(instrument, value, tags)
        );
        MeterListener.Start();
    }

    private string Provider { get; }

    private Activity TestActivity { get; }

    private Lock Gate { get; } = new();

    private ActivityListener ActivityListener { get; }

    private MeterListener MeterListener { get; }

    private List<Activity> Activities { get; } = [];

    private List<(
        Instrument Instrument,
        double Value,
        Dictionary<string, object?> Tags
    )> Measurements { get; } = [];

    // Asserts that the test's one listing was recorded as one span, one count and one duration, each tagged with
    // exactly the provider's name, the list_keys operation, the outcome and, for an outcome other than success,
    // error.type.
    public void AssertSingleListing(string outcome, string? errorType)
    {
        var tags = new Dictionary<string, object?>
        {
            ["ncode.secrets.remote_key.provider"] = Provider,
            ["ncode.secrets.remote_key.operation"] = "list_keys",
            ["ncode.secrets.remote_key.outcome"] = outcome,
        };
        if (errorType is not null)
            tags["error.type"] = errorType;
        var status = errorType is null ? ActivityStatusCode.Unset : ActivityStatusCode.Error;

        lock (Gate)
        {
            var activity = Assert.Single(Activities);
            Assert.Equal("ncode.secrets.remote_key.call", activity.OperationName);
            Assert.Equal(ActivityKind.Client, activity.Kind);
            Assert.Equal(status, activity.Status);
            Assert.Empty(activity.Events);
            Assert.Equal(tags, activity.TagObjects.ToDictionary());

            Assert.Equal(2, Measurements.Count);
            var calls = Assert.Single(Measurements, m =>
                m.Instrument.Name == "ncode.secrets.remote_key.calls"
            );
            Assert.Equal(1, calls.Value);
            Assert.Equal(tags, calls.Tags);
            var duration = Assert.Single(Measurements, m =>
                m.Instrument.Name == "ncode.secrets.remote_key.call.duration"
            );
            Assert.True(duration.Value >= 0);
            Assert.Equal(tags, duration.Tags);
        }
    }

    public void Dispose()
    {
        MeterListener.Dispose();
        ActivityListener.Dispose();
        TestActivity.Dispose();
    }

    // Gets whether a span, or a measurement made while an activity is current, is a listing of the provider in the
    // test's own trace.
    private bool IsTestListing(ActivityTraceId? traceId, Func<string, object?> getTag) =>
        traceId == TestActivity.TraceId
        && getTag("ncode.secrets.remote_key.provider") as string == Provider
        && getTag("ncode.secrets.remote_key.operation") as string == "list_keys";

    private void OnActivityStopped(Activity activity)
    {
        if (!IsTestListing(activity.TraceId, activity.GetTagItem))
            return;
        lock (Gate)
            Activities.Add(activity);
    }

    private void OnMeasurement(
        Instrument instrument,
        double value,
        ReadOnlySpan<KeyValuePair<string, object?>> tags
    )
    {
        var tagMap = new Dictionary<string, object?>();
        foreach (var tag in tags)
            tagMap[tag.Key] = tag.Value;
        if (!IsTestListing(Activity.Current?.TraceId, tagMap.GetValueOrDefault))
            return;
        lock (Gate)
            Measurements.Add((instrument, value, tagMap));
    }
}
