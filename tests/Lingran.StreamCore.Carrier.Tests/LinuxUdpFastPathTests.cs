using System.Net;
using System.Net.Sockets;
using Lingran.StreamCore;

namespace Lingran.StreamCore.Carrier.Tests;

public sealed class LinuxUdpFastPathTests
{
    private static readonly IPEndPoint Remote = new(IPAddress.Parse("127.0.0.1"), 44444);

    private static StreamCoreSessionDatagramTransport CreateTransport(SessionSendBatchDelegate sendBatch)
        => new(Remote, 4, 1024, (_, _) => throw new InvalidOperationException("single sender must not run"),
            256, 1 << 20, null, sendBatch);

    [Fact]
    public void Shared_fast_path_defaults_to_auto_with_opt_in_offload_and_falls_back_off_linux()
    {
        var defaults = new StreamCoreUdpServerOptions();
        Assert.True(defaults.EnableLinuxUdpFastPath);
        Assert.False(defaults.EnableLinuxUdpOffload);
        if (OperatingSystem.IsLinux()) return;
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var counters = new StreamCoreUdpCounters();
        var offload = new StreamCoreUdpServerOptions
        {
            BindAddress = IPAddress.Loopback,
            Port = 0,
            EnableLinuxUdpOffload = true,
            SessionHandler = (_, _, _, _) => Task.CompletedTask,
        };
        Assert.Null(StreamCoreLinuxSharedUdp.TryCreate(socket, offload, counters));
        var disabled = new StreamCoreUdpServerOptions
        {
            BindAddress = IPAddress.Loopback,
            Port = 0,
            EnableLinuxUdpFastPath = false,
            EnableLinuxUdpOffload = true,
            SessionHandler = (_, _, _, _) => Task.CompletedTask,
        };
        Assert.Null(StreamCoreLinuxSharedUdp.TryCreate(socket, disabled, counters));
        Assert.Equal(0, counters.UdpRecvmmsgCalls);
        Assert.Equal(0, counters.UdpSendmmsgCalls);
        Assert.Equal(0, counters.UdpGsoSendmsgCalls);
        Assert.Equal(0, counters.UdpOffloadFallbacks);
    }

    [Fact]
    public async Task Server_reports_managed_mode_without_offload_when_fast_path_is_unavailable()
    {
        if (OperatingSystem.IsLinux()) return;
        var options = new StreamCoreUdpServerOptions
        {
            BindAddress = IPAddress.Loopback,
            Port = 0,
            EnableLinuxUdpFastPath = true,
            EnableLinuxUdpOffload = true,
            HandshakeProcessor = new FakeHandshakeProcessor(),
            SessionHandler = (_, _, _, _) => Task.CompletedTask,
        };
        await using var server = new StreamCoreUdpServer(options);
        StreamCoreUdpServerStats stats = server.GetStats();
        Assert.Equal("managed", stats.UdpIoMode);
        Assert.False(stats.UdpGsoEnabled);
        Assert.False(stats.UdpGroEnabled);
        Assert.Equal(0, stats.UdpRecvmmsgCalls);
        Assert.Equal(0, stats.UdpSendmmsgCalls);
        Assert.Equal(0, stats.UdpGsoSendmsgCalls);
        Assert.Equal(0, stats.UdpGroDatagrams);
        Assert.Equal(0, stats.UdpTruncatedDatagrams);
        Assert.Equal(0, stats.UdpOffloadFallbacks);
    }

    [Fact]
    public async Task Batch_pump_delivers_all_enqueued_datagrams_through_batch_delegate()
    {
        var delivered = new List<byte[]>();
        int batchCalls = 0;
        int maxObservedBatch = 0;
        await using StreamCoreSessionDatagramTransport transport = CreateTransport((endpoint, datagrams) =>
        {
            Assert.Equal(Remote, endpoint);
            int call = Interlocked.Increment(ref batchCalls);
            maxObservedBatch = Math.Max(maxObservedBatch, datagrams.Count);
            foreach (OutboundDatagramSegment datagram in datagrams)
                delivered.Add(datagram.Buffer.AsSpan(0, datagram.Length).ToArray());
            return datagrams.Count;
        });
        Task[] sends = Enumerable.Range(0, 5)
            .Select(i => transport.SendAsync(new byte[] { (byte)i, 7 }, CancellationToken.None).AsTask())
            .ToArray();
        await Task.WhenAll(sends).WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(5, delivered.Count);
        Assert.Equal(new byte[] { 0, 1, 2, 3, 4 }, delivered.Select(d => d[0]).ToArray());
        Assert.All(delivered, d => Assert.Equal(7, d[1]));
        Assert.InRange(batchCalls, 1, 5);
        Assert.InRange(maxObservedBatch, 1, 32);
        Assert.Equal(5, transport.OutboundSentDatagrams);
        Assert.Equal(10, transport.OutboundSentBytes);
        Assert.Equal(0, transport.OutboundSendFailures);
        Assert.Equal(0, transport.OutboundQueuedDatagrams);
    }

    [Fact]
    public async Task Batch_pump_drains_control_datagrams_before_queued_data()
    {
        using var enteredFirstCall = new ManualResetEventSlim();
        using var releaseFirstCall = new ManualResetEventSlim();
        var deliveredKinds = new List<byte>();
        int call = 0;
        await using StreamCoreSessionDatagramTransport transport = CreateTransport((_, datagrams) =>
        {
            if (Interlocked.Increment(ref call) == 1)
            {
                enteredFirstCall.Set();
                Assert.True(releaseFirstCall.Wait(TimeSpan.FromSeconds(10)));
            }
            lock (deliveredKinds)
            {
                foreach (OutboundDatagramSegment datagram in datagrams)
                    deliveredKinds.Add(datagram.Buffer[datagram.Length > 3 ? 3 : 0]);
            }
            return datagrams.Count;
        });
        var session = TestWire.SessionId(1);
        byte[] firstData = TestWire.Packet(StreamCorePacketKind.Data, session, payloadLength: 8, fill: 1);
        byte[] control = TestWire.Packet(StreamCorePacketKind.Report, session, payloadLength: 0);
        byte[] secondData = TestWire.Packet(StreamCorePacketKind.Data, session, payloadLength: 8, fill: 2);
        transport.Send(firstData);
        Assert.True(enteredFirstCall.Wait(TimeSpan.FromSeconds(10)));
        transport.Send(control);
        transport.Send(secondData);
        releaseFirstCall.Set();
        long deadline = Environment.TickCount64 + 10_000;
        while (transport.OutboundSentDatagrams < 3 && Environment.TickCount64 < deadline) await Task.Delay(5);
        Assert.Equal(3, transport.OutboundSentDatagrams);
        Assert.Equal([(byte)StreamCorePacketKind.Data, (byte)StreamCorePacketKind.Report, (byte)StreamCorePacketKind.Data], deliveredKinds);
        Assert.Equal(0, transport.OutboundSendFailures);
    }

    [Fact]
    public async Task Batch_pump_surfaces_delegate_failures_and_fails_unacknowledged_items()
    {
        int calls = 0;
        await using StreamCoreSessionDatagramTransport transport = CreateTransport((_, datagrams) =>
        {
            Interlocked.Increment(ref calls);
            throw new StreamCoreUdpBatchSendException("injected batch failure", 0);
        });
        await Assert.ThrowsAsync<StreamCoreUdpBatchSendException>(() =>
            transport.SendAsync(new byte[] { 1, 2, 3 }, CancellationToken.None).AsTask().WaitAsync(TimeSpan.FromSeconds(10)));
        Assert.Equal(1, calls);
        Assert.Equal(0, transport.OutboundSentDatagrams);
        Assert.Equal(1, transport.OutboundSendFailures);
        Assert.Equal(0, transport.OutboundQueuedDatagrams);
    }

    [Fact]
    public async Task Span_demux_entry_preserves_per_datagram_counters_and_rejections()
    {
        var options = new StreamCoreUdpServerOptions
        {
            BindAddress = IPAddress.Loopback,
            Port = 0,
            HandshakeProcessor = new FakeHandshakeProcessor(),
            SessionHandler = (_, _, _, _) => Task.CompletedTask,
        };
        var counters = new StreamCoreUdpCounters();
        using var shutdown = new CancellationTokenSource();
        var demux = new StreamCoreUdpDemux(options, options.HandshakeProcessor!, counters,
            (_, _, _) => ValueTask.CompletedTask, shutdown.Token);
        var remote = new IPEndPoint(IPAddress.Parse("127.0.0.1"), 51234);
        byte[] foreign = TestWire.Packet(StreamCorePacketKind.Data, TestWire.SessionId(3), payloadLength: 16);
        await demux.ProcessDatagramAsync(foreign, remote, 1000);
        await demux.ProcessDatagramSpanAsync(foreign.AsSpan(), remote, 1000);
        Assert.Equal(2, counters.RxDatagrams);
        Assert.Equal(2 * foreign.Length, counters.RxBytes);
        Assert.Equal(2, counters.DroppedForeignSession);
        byte[] malformed = [1, 2, 3];
        await demux.ProcessDatagramAsync(malformed, remote, 1001);
        await demux.ProcessDatagramSpanAsync(malformed.AsSpan(), remote, 1001);
        Assert.Equal(4, counters.RxDatagrams);
        Assert.Equal(2 * foreign.Length + 6, counters.RxBytes);
        Assert.Equal(2, counters.DroppedForeignSession);
        Assert.True(counters.DroppedTooShort + counters.DroppedBadMagic + counters.DroppedBadVersion
            + counters.DroppedBadKind + counters.DroppedMalformed > 0);
    }

    [Fact]
    public async Task Batch_pump_acknowledges_exact_sent_prefix_from_batch_exception()
    {
        int calls = 0;
        await using StreamCoreSessionDatagramTransport transport = CreateTransport((_, datagrams) =>
        {
            Interlocked.Increment(ref calls);
            // Every invocation acknowledges exactly its first datagram and fails the rest.
            throw new StreamCoreUdpBatchSendException("exactly one datagram acknowledged", 1);
        });
        transport.Send(new byte[] { 9 });
        transport.Send(new byte[] { 8 });
        transport.Send(new byte[] { 7 });
        long deadline = Environment.TickCount64 + 10_000;
        while (transport.OutboundQueuedDatagrams != 0 && Environment.TickCount64 < deadline) await Task.Delay(5);
        Assert.Equal(0, transport.OutboundQueuedDatagrams);
        Assert.InRange(calls, 1, 3);
        Assert.Equal(calls, transport.OutboundSentDatagrams);
        Assert.Equal(3 - calls, transport.OutboundSendFailures);
    }
}
