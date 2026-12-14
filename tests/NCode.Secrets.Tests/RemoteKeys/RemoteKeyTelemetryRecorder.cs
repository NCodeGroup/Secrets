// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace NCode.Secrets.Tests.RemoteKeys;

// Records the spans and the measurements of the NCode.Secrets activity source and meter whose provider tag is the given
// provider's name, so the remote key calls of tests that run at the same time never reach it (ADR-1599).
internal sealed class RemoteKeyTelemetryRecorder : IDisposable
{
    public RemoteKeyTelemetryRecorder(string provider)
    {
        Provider = provider;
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

    private Lock Gate { get; } = new();

    private ActivityListener ActivityListener { get; }

    private MeterListener MeterListener { get; }

    private List<Activity> StoppedActivities { get; } = [];

    private List<(
        Instrument Instrument,
        double Value,
        Dictionary<string, object?> Tags
    )> RecordedMeasurements { get; } = [];

    public IReadOnlyList<Activity> Activities
    {
        get
        {
            lock (Gate)
                return [.. StoppedActivities];
        }
    }

    public IReadOnlyList<(
        Instrument Instrument,
        double Value,
        Dictionary<string, object?> Tags
    )> Measurements
    {
        get
        {
            lock (Gate)
                return [.. RecordedMeasurements];
        }
    }

    // Creates the tags of a call of the recorder's provider with the given operation, algorithm and outcome, which a call
    // that names its key by its identifier alone has no algorithm for (null), and to which a test adds error.type for an
    // outcome other than success.
    public Dictionary<string, object?> CreateTags(
        string operation,
        string? algorithm,
        string outcome
    )
    {
        var tags = new Dictionary<string, object?>
        {
            ["ncode.secrets.remote_key.provider"] = Provider,
            ["ncode.secrets.remote_key.operation"] = operation,
            ["ncode.secrets.remote_key.outcome"] = outcome,
        };
        if (algorithm is not null)
            tags["ncode.secrets.remote_key.algorithm"] = algorithm;

        return tags;
    }

    // Asserts that the recorder holds one span, one count and one duration, each tagged with exactly the given tags.
    public void AssertSingleCall(Dictionary<string, object?> tags, ActivityStatusCode status)
    {
        var activity = Assert.Single(Activities);
        Assert.Equal("ncode.secrets.remote_key.call", activity.OperationName);
        Assert.Equal(ActivityKind.Client, activity.Kind);
        Assert.Equal(status, activity.Status);
        Assert.Empty(activity.Events);
        Assert.Equal(tags, activity.TagObjects.ToDictionary());

        var measurements = Measurements;
        Assert.Equal(2, measurements.Count);
        var calls = Assert.Single(measurements, m =>
            m.Instrument.Name == "ncode.secrets.remote_key.calls"
        );
        Assert.Equal("{call}", calls.Instrument.Unit);
        Assert.Equal(1, calls.Value);
        Assert.Equal(tags, calls.Tags);
        var duration = Assert.Single(measurements, m =>
            m.Instrument.Name == "ncode.secrets.remote_key.call.duration"
        );
        Assert.Equal("s", duration.Instrument.Unit);
        Assert.True(duration.Value >= 0);
        Assert.Equal(tags, duration.Tags);
    }

    public void Dispose()
    {
        MeterListener.Dispose();
        ActivityListener.Dispose();
    }

    private void OnActivityStopped(Activity activity)
    {
        if (activity.GetTagItem("ncode.secrets.remote_key.provider") as string != Provider)
            return;
        lock (Gate)
            StoppedActivities.Add(activity);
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
        if (tagMap.GetValueOrDefault("ncode.secrets.remote_key.provider") as string != Provider)
            return;
        lock (Gate)
            RecordedMeasurements.Add((instrument, value, tagMap));
    }
}
