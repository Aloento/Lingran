using System.Diagnostics;
using Lingran.StreamCore;

namespace Lingran.StreamCore.Tests;

public sealed class BatchSendAndCloseTests
{
    [Fact]
    public void BatchSendCore_HandlesPartialEintrAndReturnsExactCount()
    {
        int calls = 0;
        int result = LinuxBatchSendCore.Send(5,
            (offset, remaining) =>
            {
                calls++;
                return calls switch
                {
                    1 => (2, 0),
                    2 => (-1, LinuxUdp.EINTR),
                    3 => (1, 0),
                    4 => (-1, LinuxUdp.EAGAIN),
                    _ => (remaining, 0),
                };
            },
            () => false, 0, () => 0, 1_000_000, 10, 100, _ => { });
        Assert.Equal(5, result);
        Assert.Equal(5, calls);
    }

    [Fact]
    public void BatchSendCore_BackpressureTimeoutCarriesExactPartialSentCount()
    {
        long now = 0;
        int calls = 0;
        BatchSendException ex = Assert.Throws<BatchSendException>(() =>
            LinuxBatchSendCore.Send(4,
                (offset, remaining) => { calls++; return offset == 1 ? (-1, LinuxUdp.EAGAIN) : (1, 0); },
                () => false, 0, () => now, 1_000_000, 100, 0, _ => { now += 1_000; }));
        Assert.True(ex.TimedOut);
        Assert.False(ex.Aborted);
        Assert.Equal(1, ex.DatagramsSent);
        Assert.Equal(2, calls);
    }

    [Fact]
    public void BatchSendCore_BackpressureRetryCountIsBoundedEvenBeforeTimeout()
    {
        int waits = 0;
        int calls = 0;
        BatchSendException ex = Assert.Throws<BatchSendException>(() =>
            LinuxBatchSendCore.Send(3,
                (offset, remaining) => { calls++; return (-1, LinuxUdp.ENOBUFS); },
                () => false, 0, () => 0, 1_000_000, 3, 1000, _ => waits++));
        Assert.True(ex.TimedOut);
        Assert.Equal(0, ex.DatagramsSent);
        Assert.Equal(3, waits);
        Assert.Equal(4, calls);
    }

    [Fact]
    public void BatchSendCore_StopAbortsPromptlyWithPartialProgress()
    {
        bool stop = false;
        int calls = 0;
        BatchSendException ex = Assert.Throws<BatchSendException>(() =>
            LinuxBatchSendCore.Send(4,
                (offset, remaining) =>
                {
                    calls++;
                    if (offset == 0) return (1, 0);
                    stop = true;
                    return (-1, LinuxUdp.EAGAIN);
                },
                () => stop, 0, () => 0, 1_000_000, 100, 100, _ => { }));
        Assert.True(ex.Aborted);
        Assert.False(ex.TimedOut);
        Assert.Equal(1, ex.DatagramsSent);
        Assert.Equal(2, calls);
    }

    [Fact]
    public void BatchSendCore_HardErrorCarriesPartialCountWithoutRetry()
    {
        int calls = 0;
        BatchSendException ex = Assert.Throws<BatchSendException>(() =>
            LinuxBatchSendCore.Send(3,
                (offset, remaining) => { calls++; return offset == 0 ? (1, 0) : (-1, 9); },
                () => false, 0, () => 0, 1_000_000, 100, 100, _ => { }));
        Assert.False(ex.TimedOut);
        Assert.False(ex.Aborted);
        Assert.Equal(1, ex.DatagramsSent);
        Assert.Equal(2, calls);
    }

    [Fact]
    public void BatchSendCore_ZeroCountIsNoOp()
    {
        int calls = 0;
        Assert.Equal(0, LinuxBatchSendCore.Send(0, (_, _) => { calls++; return (-1, LinuxUdp.EAGAIN); }, () => true, 0, () => 0, 1_000_000, 0, 0, _ => { }));
        Assert.Equal(0, calls);
    }

    [Theory]
    [InlineData(0, 0, 0)]
    [InlineData(2, 2, 0)]
    [InlineData(3, 3, 0)]
    [InlineData(4, 4, 1)]
    [InlineData(5, 5, 1)]
    [InlineData(99, 6, 1)]
    [InlineData(-3, 0, 0)]
    public void BatchSendAccounting_CountsOnlyActuallySentSlotsAndReports(int progress, int expectedDatagrams, int expectedReports)
    {
        var (datagrams, reports) = BatchSendAccounting.FromProgress(totalSlots: 6, datagramsSent: progress, packetCount: 3, reportIncluded: true);
        Assert.Equal(expectedDatagrams, datagrams);
        Assert.Equal(expectedReports, reports);
        var noReport = BatchSendAccounting.FromProgress(totalSlots: 6, datagramsSent: progress, packetCount: 3, reportIncluded: false);
        Assert.Equal(expectedDatagrams, noReport.DatagramsSent);
        Assert.Equal(0, noReport.ReportsSent);
    }

    private sealed class StuckReceiveTransport : IStreamCoreDatagramTransport
    {
        private readonly ManualResetEventSlim _release = new(false);
        public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken)
        {
            // Deliberately ignores cancellation to force CloseCoreAsync's Join(2000) timeout path.
            await Task.Run(() => _release.Wait()).ConfigureAwait(false);
            return 0;
        }
        public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken) => ValueTask.CompletedTask;
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        public void Release() => _release.Set();
    }

    [Fact]
    public async Task CloseTimeout_DoesNotDisposeResourcesStillReachableByLiveThread()
    {
        var transport = new StuckReceiveTransport();
        var id = new StreamCoreSessionId(Enumerable.Range(1, 16).Select(i => (byte)i).ToArray());
        var ctx = new StreamCoreSessionContext(id, StreamCoreRole.Initiator);
        var cfg = new ProtocolConfig { CloseTimeoutMs = 50, KeepAliveIntervalMs = 0, WarmupDurationMs = 0, ReportIntervalMs = 5 };
        cfg.Validate();
        var session = new StreamCoreDuplexSession(transport, ctx, cfg, leaveTransportOpen: false);
        var sw = Stopwatch.StartNew();
        try
        {
            await session.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(7));
            sw.Stop();
            Assert.True(sw.Elapsed >= TimeSpan.FromMilliseconds(1800), $"close returned before the receive Join timeout: {sw.ElapsedMilliseconds} ms");
            Assert.True(sw.Elapsed < TimeSpan.FromSeconds(6), $"close took too long: {sw.ElapsedMilliseconds} ms");
            // The session was marked disposed but cleanup was skipped while the thread is still live; object access must remain safe.
            Assert.True(session.GetStats().DatagramsSent >= 0);
        }
        finally
        {
            transport.Release();
            await Task.Delay(100);
        }
    }
}
