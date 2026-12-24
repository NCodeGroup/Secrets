// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.Metrics;
using NCode.Buffers;
using NCode.Secrets.Keys;

namespace NCode.Secrets.Tests.Keys;

public class SymmetricSecretKeyExtensionsTests
{
    private static byte[] KeyBytes { get; } = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];

    #region RentPrivateKey Tests

    [Fact]
    public void RentPrivateKey_Always_RentsTheKeysBytes()
    {
        var key = new FixedSymmetricSecretKey(KeyBytes);

        using var lease = key.RentPrivateKey(out var bytes);

        var actual = bytes.ToArray();
        Assert.Equal(KeyBytes, actual);
    }

    [Fact]
    public void RentPrivateKey_WhenTheLeaseIsDisposed_ReturnsTheBufferToTheSecurePool()
    {
        var key = new FixedSymmetricSecretKey(KeyBytes);
        using var recorder = new SecurePoolRecorder();

        var lease = key.RentPrivateKey(out _);
        var returnsBeforeDispose = recorder.Returns;
        lease.Dispose();

        // The secure pool zeroes a buffer before it takes it back (NCode.Buffers' SecureMemoryPool).
        Assert.Equal(1, recorder.Rentals);
        Assert.Equal(0, returnsBeforeDispose);
        Assert.Equal(1, recorder.Returns);
    }

    [Fact]
    public void RentPrivateKey_WhenTheExportThrows_ReturnsTheBufferToTheSecurePoolAndThrows()
    {
        var key = new ThrowingSymmetricSecretKey();
        using var recorder = new SecurePoolRecorder();

        var exception = Assert.Throws<InvalidOperationException>(() =>
        {
            using var lease = key.RentPrivateKey(out _);
        });

        Assert.Equal(ThrowingSymmetricSecretKey.Message, exception.Message);
        Assert.Equal(1, recorder.Rentals);
        Assert.Equal(1, recorder.Returns);
    }

    [Fact]
    public void RentPrivateKey_WhenTheKeyIsNull_Throws()
    {
        SymmetricSecretKey key = null!;

        var exception = Assert.Throws<ArgumentNullException>(() =>
        {
            using var lease = key.RentPrivateKey(out _);
        });

        Assert.Equal("secretKey", exception.ParamName);
    }

    #endregion

    #region Scaffolding

    // A key whose export writes the bytes it holds.
    private sealed class FixedSymmetricSecretKey(byte[] keyBytes) : SymmetricSecretKey
    {
        public override KeyMetadata Metadata => default;

        public override int KeySizeBits => keyBytes.Length * 8;

        public override void ExportPrivateKey<TWriter>(ref TWriter destination) =>
            BufferWriter.Write(ref destination, keyBytes);
    }

    // A key whose export writes its bytes and then fails, so the lease must be returned on the failure path.
    private sealed class ThrowingSymmetricSecretKey : SymmetricSecretKey
    {
        public const string Message = "The export failed.";

        public override KeyMetadata Metadata => default;

        public override int KeySizeBits => 256;

        public override void ExportPrivateKey<TWriter>(ref TWriter destination)
        {
            var span = destination.GetSpan(KeySizeBytes);
            span[..KeySizeBytes].Fill(0xFF);
            destination.Advance(KeySizeBytes);
            throw new InvalidOperationException(Message);
        }
    }

    // Counts the secure pool's rentals and returns that this thread makes, so the tests that run at the same time on
    // other threads never reach it.
    private sealed class SecurePoolRecorder : IDisposable
    {
        public SecurePoolRecorder()
        {
            Listener = new MeterListener
            {
                InstrumentPublished = (instrument, listener) =>
                {
                    if (instrument.Meter.Name == BufferMetrics.MeterName)
                        listener.EnableMeasurementEvents(instrument);
                },
            };
            Listener.SetMeasurementEventCallback<long>(OnMeasurement);
            Listener.Start();
        }

        private int ThreadId { get; } = Environment.CurrentManagedThreadId;

        private MeterListener Listener { get; }

        public int Rentals { get; private set; }

        public int Returns { get; private set; }

        public void Dispose() => Listener.Dispose();

        private void OnMeasurement(
            Instrument instrument,
            long value,
            ReadOnlySpan<KeyValuePair<string, object?>> tags,
            object? state
        )
        {
            if (Environment.CurrentManagedThreadId != ThreadId)
                return;

            // NCode.Buffers documents these instrument names on BufferMetrics but has no constants for them, so a
            // rename there leaves both counts at zero and fails the tests' assertions.
            if (instrument.Name == "ncode.buffers.secure_pool.rentals")
                Rentals += (int)value;
            else if (instrument.Name == "ncode.buffers.secure_pool.returns")
                Returns += (int)value;
        }
    }

    #endregion
}
