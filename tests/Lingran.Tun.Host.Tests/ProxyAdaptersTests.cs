using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Lingran.Client.Net;
using Lingran.Entry;
using ClientIpAddress = Lingran.Client.Net.IpAddress;

namespace Lingran.Tun.Host.Tests;

/// <summary>Direct edge-case coverage for the UDP and ICMP proxy adapters: bindings, limits, timeouts and cleanup.</summary>
public sealed class ProxyAdaptersTests
{
    private static readonly IPAddress V4Client = IPAddress.Parse("10.77.0.1");
    private static readonly IPAddress V4Server = IPAddress.Parse("203.0.113.10");
    private static readonly IPAddress V6Client = IPAddress.Parse("fd00::1");
    private static readonly IPAddress V6Server = IPAddress.Parse("2001:db8::10");

    [Fact]
    public async Task Udp_transport_binds_local_port_reuses_flow_and_release_is_idempotent()
    {
        var flows = new List<ProxyFakeUdpFlow>();
        var opened = new List<(IPEndPoint Source, IPEndPoint Destination)>();
        var transport = new ProxyUdpTransport((source, destination, _) =>
        {
            lock (flows)
            {
                opened.Add((source, destination));
                var created = new ProxyFakeUdpFlow();
                flows.Add(created);
                return ValueTask.FromResult<IEntryUdpFlow>(created);
            }
        });
        try
        {
            FlowKey flowKey = UdpFlow();
            await transport.SendAsync(40000, flowKey, new byte[] { 1, 2, 3 });
            await transport.SendAsync(40000, flowKey, ReadOnlyMemory<byte>.Empty);
            ProxyFakeUdpFlow flow = Assert.Single(flows);
            Assert.Equal(new byte[] { 1, 2, 3 }, await flow.ReadSentAsync());
            Assert.Empty(await flow.ReadSentAsync());
            var endpoint = Assert.Single(opened);
            Assert.Equal(new IPEndPoint(V4Client, 50000), endpoint.Source);
            Assert.Equal(new IPEndPoint(V4Server, 53), endpoint.Destination);
            ProxyUdpTransportSnapshot snapshot = transport.GetSnapshot();
            Assert.Equal(1, snapshot.ActiveFlows);
            Assert.Equal(1, snapshot.FlowsOpened);
            Assert.Equal(2, snapshot.OutboundDatagrams);
            Assert.Equal(3, snapshot.OutboundBytes);

            flow.PushReply([9, 8]);
            UpstreamDatagram? reply = await transport.ReceiveAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
            Assert.NotNull(reply);
            Assert.Equal(40000, reply.Value.LocalPort);
            Assert.Equal("203.0.113.10", reply.Value.Remote.Address.ToString());
            Assert.Equal(53, reply.Value.Remote.Port);
            Assert.Equal(new byte[] { 9, 8 }, reply.Value.Payload.ToArray());
            Assert.Equal(DatagramStatus.Data, reply.Value.Status);

            transport.Release(40000);
            transport.Release(40000);
            transport.Release(49999);
            await flow.Disposed.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(1, flow.DisposeCount);
            snapshot = transport.GetSnapshot();
            Assert.Equal(1, snapshot.Released);
            Assert.Equal(1, snapshot.FlowsClosed);
            Assert.Equal(0, snapshot.ActiveFlows);
        }
        finally
        {
            await transport.DisposeAsync();
        }
        await transport.DisposeAsync();
        Assert.Null(await transport.ReceiveAsync());
    }

    [Fact]
    public async Task Udp_endpoint_only_and_invalid_sends_are_rejected()
    {
        var transport = new ProxyUdpTransport((_, _, _) => throw new InvalidOperationException("the opener must not be called"));
        try
        {
            await Assert.ThrowsAsync<NotSupportedException>(async () =>
                await transport.SendAsync(40000, new DatagramEndpoint(A("203.0.113.10"), 53), new byte[] { 1 }));
            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(async () =>
                await transport.SendAsync(70000, UdpFlow(), ReadOnlyMemory<byte>.Empty));
            await Assert.ThrowsAsync<ArgumentException>(async () =>
                await transport.SendAsync(40000, new FlowKey(AddressFamily.InterNetwork, IpProtocol.Tcp, A("10.77.0.1"), 1, A("203.0.113.10"), 2), ReadOnlyMemory<byte>.Empty));
        }
        finally
        {
            await transport.DisposeAsync();
        }
    }

    [Fact]
    public async Task Udp_flow_table_full_and_flow_mismatch_are_counted()
    {
        var flows = new List<ProxyFakeUdpFlow>();
        var transport = new ProxyUdpTransport((_, _, _) =>
        {
            var created = new ProxyFakeUdpFlow();
            flows.Add(created);
            return ValueTask.FromResult<IEntryUdpFlow>(created);
        }, maxFlows: 1);
        try
        {
            FlowKey first = UdpFlow(sourcePort: 50000);
            FlowKey second = UdpFlow(sourcePort: 50001);
            await transport.SendAsync(40000, first, new byte[] { 1 });
            await Assert.ThrowsAsync<IOException>(async () => await transport.SendAsync(40001, second, new byte[] { 2 }));
            Assert.Single(flows);
            await Assert.ThrowsAsync<IOException>(async () => await transport.SendAsync(40000, second, new byte[] { 3 }));
            ProxyUdpTransportSnapshot snapshot = transport.GetSnapshot();
            Assert.Equal(1, snapshot.DroppedTableFull);
            Assert.Equal(1, snapshot.DroppedUnknownPort);
            Assert.Equal(1, snapshot.ActiveFlows);
            Assert.Equal(1, snapshot.FlowsOpened);
            await transport.SendAsync(40000, first, new byte[] { 4 });
            Assert.Equal(new byte[] { 1 }, await flows[0].ReadSentAsync());
            Assert.Equal(new byte[] { 4 }, await flows[0].ReadSentAsync());
        }
        finally
        {
            await transport.DisposeAsync();
        }
        Assert.Equal(1, flows[0].DisposeCount);
    }

    [Fact]
    public async Task Udp_queue_full_drops_are_counted_without_a_draining_reader()
    {
        var flow = new ProxyFakeUdpFlow();
        var transport = new ProxyUdpTransport((_, _, _) => ValueTask.FromResult<IEntryUdpFlow>(flow), receiveQueueCapacity: 1);
        try
        {
            await transport.SendAsync(40000, UdpFlow(), new byte[] { 1 });
            flow.PushReply(new byte[] { 1 });
            flow.PushReply(new byte[] { 2 });
            flow.PushReply(new byte[] { 3 });
            await WaitUntilAsync(() =>
            {
                ProxyUdpTransportSnapshot snapshot = transport.GetSnapshot();
                return snapshot.InboundDatagrams == 1 && snapshot.DroppedQueueFull == 2 && snapshot.InboundBytes == 1;
            }, TimeSpan.FromSeconds(5));
            UpstreamDatagram? first = await transport.ReceiveAsync();
            Assert.Equal(new byte[] { 1 }, first!.Value.Payload.ToArray());
        }
        finally
        {
            await transport.DisposeAsync();
        }
        Assert.Equal(1, flow.DisposeCount);
    }

    [Fact]
    public async Task Udp_open_failure_null_flow_and_timeout_are_counted_and_cleaned()
    {
        var failed = new ProxyUdpTransport((_, _, _) => throw new IOException("scripted open failure"));
        await Assert.ThrowsAsync<IOException>(async () => await failed.SendAsync(40000, UdpFlow(), new byte[] { 1 }));
        Assert.Equal(1, failed.GetSnapshot().FlowOpenFailures);
        Assert.Equal(0, failed.GetSnapshot().ActiveFlows);
        Assert.Equal(1, failed.GetSnapshot().FlowsClosed);
        await failed.DisposeAsync();

        var nullFlow = new ProxyUdpTransport((_, _, _) => ValueTask.FromResult<IEntryUdpFlow>(null!));
        await Assert.ThrowsAsync<IOException>(async () => await nullFlow.SendAsync(40000, UdpFlow(), new byte[] { 1 }));
        Assert.Equal(1, nullFlow.GetSnapshot().FlowOpenFailures);
        await nullFlow.DisposeAsync();

        var slow = new ProxyUdpTransport(static async (_, _, token) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, token).ConfigureAwait(false);
            return (IEntryUdpFlow)null!;
        }, openTimeout: TimeSpan.FromMilliseconds(50));
        await Assert.ThrowsAsync<IOException>(async () => await slow.SendAsync(40000, UdpFlow(), new byte[] { 1 }));
        Assert.Equal(1, slow.GetSnapshot().FlowOpenFailures);
        Assert.Equal(0, slow.GetSnapshot().ActiveFlows);
        await slow.DisposeAsync();
    }

    [Fact]
    public async Task Udp_send_failure_disposes_flow_and_a_later_send_opens_a_new_one()
    {
        var flows = new List<ProxyFakeUdpFlow>();
        bool first = true;
        var transport = new ProxyUdpTransport((_, _, _) =>
        {
            var created = new ProxyFakeUdpFlow();
            if (first)
            {
                first = false;
                created.FailSends = true;
            }
            flows.Add(created);
            return ValueTask.FromResult<IEntryUdpFlow>(created);
        });
        try
        {
            FlowKey key = UdpFlow();
            await Assert.ThrowsAsync<IOException>(async () => await transport.SendAsync(40000, key, new byte[] { 1 }));
            await flows[0].Disposed.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(1, flows[0].DisposeCount);
            ProxyUdpTransportSnapshot snapshot = transport.GetSnapshot();
            Assert.Equal(1, snapshot.SendFailures);
            Assert.Equal(0, snapshot.ActiveFlows);
            Assert.Equal(1, snapshot.FlowsClosed);
            Assert.Equal(1, snapshot.FlowsOpened);
            Assert.Equal(0, snapshot.FlowOpenFailures);

            await transport.SendAsync(40000, key, new byte[] { 2 });
            Assert.Equal(2, flows.Count);
            Assert.Equal(new byte[] { 2 }, await flows[1].ReadSentAsync());
            snapshot = transport.GetSnapshot();
            Assert.Equal(2, snapshot.FlowsOpened);
            Assert.Equal(1, snapshot.ActiveFlows);
            Assert.Equal(1, snapshot.OutboundDatagrams);
        }
        finally
        {
            await transport.DisposeAsync();
        }
        Assert.Equal(1, flows[1].DisposeCount);
    }

    [Fact]
    public async Task Udp_receive_failure_ends_binding_and_a_later_send_opens_a_new_one()
    {
        var flows = new List<ProxyFakeUdpFlow>();
        bool first = true;
        var transport = new ProxyUdpTransport((_, _, _) =>
        {
            var created = new ProxyFakeUdpFlow();
            if (first)
            {
                first = false;
                created.FailReceives = true;
                created.ReceiveFailureDelay = TimeSpan.FromMilliseconds(100);
            }
            flows.Add(created);
            return ValueTask.FromResult<IEntryUdpFlow>(created);
        });
        try
        {
            await transport.SendAsync(40000, UdpFlow(), new byte[] { 1 });
            await flows[0].Disposed.WaitAsync(TimeSpan.FromSeconds(5));
            await WaitUntilAsync(() =>
            {
                ProxyUdpTransportSnapshot snapshot = transport.GetSnapshot();
                return snapshot.ReceiveFailures == 1 && snapshot.ActiveFlows == 0 && snapshot.FlowsClosed == 1;
            }, TimeSpan.FromSeconds(5));
            Assert.Equal(1, flows[0].DisposeCount);
            await transport.SendAsync(40000, UdpFlow(), new byte[] { 2 });
            Assert.Equal(2, flows.Count);
            Assert.Equal(2, transport.GetSnapshot().FlowsOpened);
            Assert.Equal(1, transport.GetSnapshot().ActiveFlows);
        }
        finally
        {
            await transport.DisposeAsync();
        }
        Assert.Equal(1, flows[1].DisposeCount);
    }

    [Fact]
    public async Task Udp_release_while_opening_cancels_the_open_without_leaking_a_flow()
    {
        var opened = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var created = new ConcurrentBag<ProxyFakeUdpFlow>();
        var transport = new ProxyUdpTransport(async (_, _, token) =>
        {
            opened.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, token).ConfigureAwait(false);
            var flow = new ProxyFakeUdpFlow();
            created.Add(flow);
            return (IEntryUdpFlow)flow;
        }, openTimeout: TimeSpan.FromSeconds(5));
        try
        {
            Task send = transport.SendAsync(40000, UdpFlow(), new byte[] { 1 }).AsTask();
            await opened.Task.WaitAsync(TimeSpan.FromSeconds(5));
            transport.Release(40000);
            await Assert.ThrowsAsync<IOException>(() => send);
            await WaitUntilAsync(() =>
            {
                ProxyUdpTransportSnapshot snapshot = transport.GetSnapshot();
                return snapshot.ActiveFlows == 0 && snapshot.Released == 1 && snapshot.FlowsClosed == 1;
            }, TimeSpan.FromSeconds(5));
        }
        finally
        {
            await transport.DisposeAsync();
        }
        Assert.Empty(created);
    }

    [Fact]
    public async Task Icmp_transport_echoes_both_families_and_disposes_the_flow()
    {
        var opened = new List<(IPEndPoint Source, IPAddress Destination)>();
        var flows = new List<ProxyFakeIcmpFlow>();
        var transport = new ProxyIcmpEchoTransport((source, destination, _) =>
        {
            opened.Add((source, destination));
            var flow = new ProxyFakeIcmpFlow();
            flows.Add(flow);
            return ValueTask.FromResult<IEntryIcmpFlow>(flow);
        });
        byte[] payload = [1, 2, 3];
        ReadOnlyMemory<byte>? v4Reply = await transport.EchoAsync(IcmpFlow("203.0.113.10"), payload);
        Assert.Equal(payload, v4Reply!.Value.ToArray());
        ReadOnlyMemory<byte>? v6Reply = await transport.EchoAsync(IcmpFlowV6("2001:db8::10"), payload);
        Assert.Equal(payload, v6Reply!.Value.ToArray());
        Assert.Equal(2, opened.Count);
        Assert.Equal(new IPEndPoint(V4Client, 0), opened[0].Source);
        Assert.Equal(V4Server, opened[0].Destination);
        Assert.Equal(new IPEndPoint(V6Client, 0), opened[1].Source);
        Assert.Equal(V6Server, opened[1].Destination);
        Assert.Equal(payload, Assert.Single(flows[0].EchoPayloads));
        Assert.Equal(payload, Assert.Single(flows[1].EchoPayloads));
        Assert.Equal(1, flows[0].DisposeCount);
        Assert.Equal(1, flows[1].DisposeCount);
        ProxyIcmpTransportSnapshot snapshot = transport.GetSnapshot();
        Assert.Equal(2, snapshot.Requests);
        Assert.Equal(2, snapshot.Replies);
        Assert.Equal(2, snapshot.FlowsDisposed);
        Assert.Equal(0, snapshot.ActiveEchoes);
    }

    [Fact]
    public async Task Icmp_bounded_concurrency_rejects_busy_requests()
    {
        var gate = new TaskCompletionSource<ReadOnlyMemory<byte>?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var flow = new ProxyFakeIcmpFlow((_, _) => new ValueTask<ReadOnlyMemory<byte>?>(gate.Task));
        var transport = new ProxyIcmpEchoTransport((_, _, _) => ValueTask.FromResult<IEntryIcmpFlow>(flow),
            maxConcurrency: 1, timeout: TimeSpan.FromSeconds(5));
        ValueTask<ReadOnlyMemory<byte>?> first = transport.EchoAsync(IcmpFlow("203.0.113.10"), new byte[] { 1 });
        await WaitUntilAsync(() => transport.GetSnapshot().ActiveEchoes == 1, TimeSpan.FromSeconds(5));
        ReadOnlyMemory<byte>? second = await transport.EchoAsync(IcmpFlow("203.0.113.10"), new byte[] { 2 });
        Assert.Null(second);
        Assert.Equal(1, transport.GetSnapshot().BusyRejected);
        gate.SetResult(new byte[] { 7 });
        ReadOnlyMemory<byte>? firstReply = await first;
        Assert.Equal(new byte[] { 7 }, firstReply!.Value.ToArray());
        Assert.Equal(1, flow.DisposeCount);
        Assert.Equal(1, transport.GetSnapshot().FlowsDisposed);
        Assert.Equal(0, transport.GetSnapshot().ActiveEchoes);
    }

    [Fact]
    public async Task Icmp_internal_timeout_returns_null_and_caller_cancellation_rethrows()
    {
        var timeoutFlow = new ProxyFakeIcmpFlow(static async (_, token) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, token).ConfigureAwait(false);
            return null;
        });
        var timed = new ProxyIcmpEchoTransport((_, _, _) => ValueTask.FromResult<IEntryIcmpFlow>(timeoutFlow), timeout: TimeSpan.FromMilliseconds(60));
        ReadOnlyMemory<byte>? reply = await timed.EchoAsync(IcmpFlow("203.0.113.10"), new byte[] { 1 });
        Assert.Null(reply);
        ProxyIcmpTransportSnapshot snapshot = timed.GetSnapshot();
        Assert.Equal(1, snapshot.Timeouts);
        Assert.Equal(0, snapshot.NullReplies);
        Assert.Equal(0, snapshot.Cancellations);
        Assert.Equal(1, snapshot.FlowsDisposed);
        Assert.Equal(0, snapshot.ActiveEchoes);
        Assert.Equal(1, timeoutFlow.DisposeCount);

        var cancelFlow = new ProxyFakeIcmpFlow(static async (_, token) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, token).ConfigureAwait(false);
            return null;
        });
        var cancelable = new ProxyIcmpEchoTransport((_, _, _) => ValueTask.FromResult<IEntryIcmpFlow>(cancelFlow), timeout: TimeSpan.FromSeconds(5));
        using var cancellation = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await cancelable.EchoAsync(IcmpFlow("203.0.113.10"), new byte[] { 1 }, cancellation.Token));
        snapshot = cancelable.GetSnapshot();
        Assert.Equal(1, snapshot.Cancellations);
        Assert.Equal(0, snapshot.Timeouts);
        Assert.Equal(1, snapshot.FlowsDisposed);
        Assert.Equal(0, snapshot.ActiveEchoes);
        Assert.Equal(1, cancelFlow.DisposeCount);
    }

    [Fact]
    public async Task Icmp_null_flow_open_failure_echo_failure_blocked_and_null_reply_are_counted()
    {
        var echoFailFlow = new ProxyFakeIcmpFlow(static (_, _) =>
            ValueTask.FromException<ReadOnlyMemory<byte>?>(new IOException("scripted echo failure")));
        var nullReplyFlow = new ProxyFakeIcmpFlow(static (_, _) => ValueTask.FromResult<ReadOnlyMemory<byte>?>(null));
        var transport = new ProxyIcmpEchoTransport((_, destination, _) => destination.ToString() switch
        {
            "203.0.113.20" => ValueTask.FromResult<IEntryIcmpFlow>(null!),
            "203.0.113.21" => throw new InvalidOperationException("scripted open failure"),
            "203.0.113.22" => ValueTask.FromResult<IEntryIcmpFlow>(echoFailFlow),
            _ => ValueTask.FromResult<IEntryIcmpFlow>(nullReplyFlow),
        }, destinationAllowed: destination => destination.ToString() != "203.0.113.99");

        Assert.Null(await transport.EchoAsync(IcmpFlow("203.0.113.20"), new byte[] { 1 }));
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await transport.EchoAsync(IcmpFlow("203.0.113.21"), new byte[] { 1 }));
        await Assert.ThrowsAsync<IOException>(async () => await transport.EchoAsync(IcmpFlow("203.0.113.22"), new byte[] { 1 }));
        Assert.Null(await transport.EchoAsync(IcmpFlow("203.0.113.23"), new byte[] { 1 }));
        Assert.Null(await transport.EchoAsync(IcmpFlow("203.0.113.99"), new byte[] { 1 }));
        ProxyIcmpTransportSnapshot snapshot = transport.GetSnapshot();
        Assert.Equal(5, snapshot.Requests);
        Assert.Equal(0, snapshot.Replies);
        Assert.Equal(2, snapshot.OpenFailures);
        Assert.Equal(1, snapshot.EchoFailures);
        Assert.Equal(1, snapshot.NullReplies);
        Assert.Equal(1, snapshot.BlockedDestinations);
        Assert.Equal(2, snapshot.FlowsDisposed);
        Assert.Equal(0, snapshot.Timeouts);
        Assert.Equal(1, echoFailFlow.DisposeCount);
        Assert.Equal(1, nullReplyFlow.DisposeCount);
        await Assert.ThrowsAsync<ArgumentException>(async () => await transport.EchoAsync(
            new FlowKey(AddressFamily.InterNetwork, IpProtocol.Udp, A("10.77.0.1"), 0, A("203.0.113.10"), 0), new byte[] { 1 }));

        var disposeFailFlow = new DisposeFailingIcmpFlow();
        var disposed = new ProxyIcmpEchoTransport((_, _, _) => ValueTask.FromResult<IEntryIcmpFlow>(disposeFailFlow));
        ReadOnlyMemory<byte>? reply = await disposed.EchoAsync(IcmpFlow("203.0.113.10"), new byte[] { 1, 2 });
        Assert.Equal(new byte[] { 1, 2 }, reply!.Value.ToArray());
        snapshot = disposed.GetSnapshot();
        Assert.Equal(1, snapshot.Replies);
        Assert.Equal(1, snapshot.DisposeFailures);
        Assert.Equal(0, snapshot.FlowsDisposed);
    }

    private static ClientIpAddress A(string text) => ClientIpAddress.Parse(text);

    private static FlowKey UdpFlow(string destination = "203.0.113.10", int sourcePort = 50000, int destinationPort = 53) =>
        new(AddressFamily.InterNetwork, IpProtocol.Udp, A("10.77.0.1"), sourcePort, A(destination), destinationPort);

    private static FlowKey IcmpFlow(string destination) =>
        new(AddressFamily.InterNetwork, IpProtocol.Icmp, A("10.77.0.1"), 0, A(destination), 0);

    private static FlowKey IcmpFlowV6(string destination) =>
        new(AddressFamily.InterNetworkV6, IpProtocol.IcmpV6, A("fd00::1"), 0, A(destination), 0);

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout)
    {
        long deadline = Environment.TickCount64 + (long)timeout.TotalMilliseconds;
        while (!condition())
        {
            if (Environment.TickCount64 >= deadline) throw new TimeoutException("The expected condition was not reached in time.");
            await Task.Delay(10);
        }
    }

    private sealed class DisposeFailingIcmpFlow : IEntryIcmpFlow
    {
        public ValueTask<ReadOnlyMemory<byte>?> EchoAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
            => ValueTask.FromResult<ReadOnlyMemory<byte>?>(payload.ToArray());

        public ValueTask DisposeAsync() => ValueTask.FromException(new IOException("scripted dispose failure"));
    }
}