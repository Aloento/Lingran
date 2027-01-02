using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using Lingran.Entry;
using Lingran.L3;
using Lingran.Mobile.Core.Tun;
using Xunit;

namespace Lingran.Mobile.Core.Tests;

public sealed class ClientHostTunEngineTests
{
    private static readonly IPAddress ClientV4 = IPAddress.Parse("192.0.2.10");
    private static readonly IPAddress RemoteV4 = IPAddress.Parse("203.0.113.10");
    private static readonly IPAddress ClientV6 = IPAddress.Parse("2001:db8::10");
    private static readonly IPAddress RemoteV6 = IPAddress.Parse("2001:db8:1::10");

    [Fact]
    public async Task Udp_ipv4_roundtrips_through_dispatched_flow_and_writes_valid_reply()
    {
        var device = new RecordingTunDevice();
        var flow = new FakeUdpFlow();
        var dispatcher = new FakeDispatcher
        {
            UdpFactory = (_, _, _) => ValueTask.FromResult<IEntryUdpFlow>(flow),
        };
        await using var engine = new ClientHostTunEngine(dispatcher);
        byte[] payload = [1, 2, 3, 4];
        byte[] request = Packets.BuildIpv4Udp(ClientV4, 53000, RemoteV4, 5353, payload);

        ClientHostTunPacketResult result = await engine.ProcessPacketAsync(request, device);

        Assert.True(result.Accepted);
        Assert.False(result.ReplyWritten);
        Assert.Equal(ClientHostTunDropReason.None, result.DropReason);
        (IPEndPoint source, IPEndPoint destination) = Assert.Single(dispatcher.UdpCalls);
        Assert.Equal(new IPEndPoint(ClientV4, 53000), source);
        Assert.Equal(new IPEndPoint(RemoteV4, 5353), destination);
        Assert.Equal(payload, Assert.Single(flow.Sent));
        Assert.Equal(0, device.WrittenCount);

        byte[] responsePayload = [9, 8, 7];
        flow.Enqueue(responsePayload);
        byte[] reply = await device.ReadWrittenAsync();
        Packets.AssertIpv4Udp(reply, RemoteV4, 5353, ClientV4, 53000, responsePayload, expectedTtl: 64);

        ClientHostTunEngineStatus status = engine.GetStatus();
        Assert.Equal(1, status.PacketsReceived);
        Assert.Equal(1, status.PacketsWritten);
        Assert.Equal(0, status.PacketsDropped);
        Assert.Equal(1, status.UdpFlowsOpened);
        Assert.Equal(0, status.UdpFlowsClosed);
        Assert.Equal(1, status.ActiveUdpFlows);

        flow.Complete();
        await WaitUntilAsync(() => engine.GetStatus().ActiveUdpFlows == 0);
        status = engine.GetStatus();
        Assert.Equal(1, status.UdpFlowsClosed);
        Assert.Equal(1, flow.DisposeCalls);
    }

    [Fact]
    public async Task Udp_ipv6_roundtrips_with_mandatory_transport_checksum()
    {
        var device = new RecordingTunDevice();
        var flow = new FakeUdpFlow();
        var dispatcher = new FakeDispatcher { UdpFactory = (_, _, _) => ValueTask.FromResult<IEntryUdpFlow>(flow) };
        await using var engine = new ClientHostTunEngine(dispatcher);
        byte[] payload = [0xde, 0xad, 0xbe, 0xef];
        byte[] request = Packets.BuildIpv6Udp(ClientV6, 40000, RemoteV6, 53, payload);

        ClientHostTunPacketResult result = await engine.ProcessPacketAsync(request, device);

        Assert.True(result.Accepted);
        (IPEndPoint source, IPEndPoint destination) = Assert.Single(dispatcher.UdpCalls);
        Assert.Equal(new IPEndPoint(ClientV6, 40000), source);
        Assert.Equal(new IPEndPoint(RemoteV6, 53), destination);
        Assert.Equal(payload, Assert.Single(flow.Sent));

        byte[] responsePayload = [1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        flow.Enqueue(responsePayload);
        byte[] reply = await device.ReadWrittenAsync();
        Packets.AssertIpv6Udp(reply, RemoteV6, 53, ClientV6, 40000, responsePayload, expectedHopLimit: 64);
    }

    [Fact]
    public async Task Udp_ipv4_allows_zero_checksum_request_but_rejects_bad_ipv4_checksum()
    {
        var device = new RecordingTunDevice();
        var flow = new FakeUdpFlow();
        var dispatcher = new FakeDispatcher { UdpFactory = (_, _, _) => ValueTask.FromResult<IEntryUdpFlow>(flow) };
        await using var engine = new ClientHostTunEngine(dispatcher);

        byte[] noUdpChecksum = Packets.BuildIpv4Udp(ClientV4, 53000, RemoteV4, 5353, [7, 7], includeChecksum: false);
        Assert.True((await engine.ProcessPacketAsync(noUdpChecksum, device)).Accepted);
        Assert.Single(dispatcher.UdpCalls);

        byte[] badUdpChecksum = Packets.BuildIpv4Udp(ClientV4, 53000, RemoteV4, 5354, [7, 7]);
        badUdpChecksum[26] ^= 0x01;
        ClientHostTunPacketResult bad = await engine.ProcessPacketAsync(badUdpChecksum, device);
        Assert.False(bad.Accepted);
        Assert.Equal(ClientHostTunDropReason.BadTransportChecksum, bad.DropReason);
        Assert.Single(dispatcher.UdpCalls);

        byte[] badIpv4Header = Packets.BuildIpv4Udp(ClientV4, 53000, RemoteV4, 5355, [7, 7]);
        badIpv4Header[10] ^= 0x01;
        ClientHostTunPacketResult headerBad = await engine.ProcessPacketAsync(badIpv4Header, device);
        Assert.Equal(ClientHostTunDropReason.BadIpChecksum, headerBad.DropReason);
        Assert.Single(dispatcher.UdpCalls);
    }

    [Fact]
    public async Task Udp_ipv6_rejects_zero_and_corrupt_checksums_and_bad_ipv6_length()
    {
        var device = new RecordingTunDevice();
        var dispatcher = new FakeDispatcher();
        await using var engine = new ClientHostTunEngine(dispatcher);

        byte[] zeroChecksum = Packets.BuildIpv6Udp(ClientV6, 40000, RemoteV6, 53, [1]);
        zeroChecksum[46] = 0;
        zeroChecksum[47] = 0;
        Assert.Equal(ClientHostTunDropReason.BadTransportChecksum, (await engine.ProcessPacketAsync(zeroChecksum, device)).DropReason);

        byte[] badChecksum = Packets.BuildIpv6Udp(ClientV6, 40000, RemoteV6, 53, [1]);
        badChecksum[46] ^= 0x01;
        Assert.Equal(ClientHostTunDropReason.BadTransportChecksum, (await engine.ProcessPacketAsync(badChecksum, device)).DropReason);

        byte[] badLength = Packets.BuildIpv6Udp(ClientV6, 40000, RemoteV6, 53, [1]);
        badLength[5] = (byte)(badLength[5] + 1);
        Assert.Equal(ClientHostTunDropReason.LengthMismatch, (await engine.ProcessPacketAsync(badLength, device)).DropReason);
        Assert.Empty(dispatcher.UdpCalls);
        Assert.Equal(3, engine.GetStatus().PacketsDropped);
    }

    [Fact]
    public async Task Udp_reuses_flow_for_same_five_tuple_and_opens_distinct_flow_for_new_remote_port()
    {
        var device = new RecordingTunDevice();
        var flows = new List<FakeUdpFlow>();
        var dispatcher = new FakeDispatcher
        {
            UdpFactory = (_, _, _) =>
            {
                var flow = new FakeUdpFlow();
                flows.Add(flow);
                return ValueTask.FromResult<IEntryUdpFlow>(flow);
            },
        };
        await using var engine = new ClientHostTunEngine(dispatcher);

        Assert.True((await engine.ProcessPacketAsync(Packets.BuildIpv4Udp(ClientV4, 53000, RemoteV4, 5353, [1]), device)).Accepted);
        Assert.True((await engine.ProcessPacketAsync(Packets.BuildIpv4Udp(ClientV4, 53000, RemoteV4, 5353, [2]), device)).Accepted);
        Assert.Single(dispatcher.UdpCalls);
        Assert.Equal(2, flows[0].Sent.Length);
        Assert.Equal(1, engine.GetStatus().ActiveUdpFlows);

        Assert.True((await engine.ProcessPacketAsync(Packets.BuildIpv4Udp(ClientV4, 53000, RemoteV4, 5354, [3]), device)).Accepted);
        Assert.Equal(2, dispatcher.UdpCalls.Length);
        Assert.Equal(2, engine.GetStatus().ActiveUdpFlows);
        Assert.Equal(2, engine.GetStatus().UdpFlowsOpened);

        await engine.StopAsync();
        Assert.Equal(ClientHostTunEngineState.Stopped, engine.State);
        Assert.Equal(0, engine.GetStatus().ActiveUdpFlows);
        Assert.Equal(2, engine.GetStatus().UdpFlowsClosed);
        Assert.Equal(1, flows[0].DisposeCalls);
        Assert.Equal(1, flows[1].DisposeCalls);
    }

    [Fact]
    public async Task Udp_flow_table_is_bounded_and_prunes_idle_entries_only_when_a_slot_is_needed()
    {
        var device = new RecordingTunDevice();
        var flows = new List<FakeUdpFlow>();
        var dispatcher = new FakeDispatcher
        {
            UdpFactory = (_, _, _) =>
            {
                var flow = new FakeUdpFlow();
                flows.Add(flow);
                return ValueTask.FromResult<IEntryUdpFlow>(flow);
            },
        };
        var options = new ClientHostTunEngineOptions
        {
            MaxUdpFlows = 1,
            UdpFlowIdleTimeout = TimeSpan.FromMilliseconds(150),
        };
        await using var engine = new ClientHostTunEngine(dispatcher, options);

        Assert.True((await engine.ProcessPacketAsync(Packets.BuildIpv4Udp(ClientV4, 53000, RemoteV4, 5353, [1]), device)).Accepted);
        ClientHostTunPacketResult full = await engine.ProcessPacketAsync(
            Packets.BuildIpv4Udp(ClientV4, 53000, RemoteV4, 5354, [2]), device);
        Assert.False(full.Accepted);
        Assert.Equal(ClientHostTunDropReason.FlowTableFull, full.DropReason);
        Assert.Single(dispatcher.UdpCalls);
        Assert.Equal(0, flows[0].DisposeCalls);
        Assert.Equal(1, engine.GetStatus().ActiveUdpFlows);

        await Task.Delay(350);
        ClientHostTunPacketResult accepted = await engine.ProcessPacketAsync(
            Packets.BuildIpv4Udp(ClientV4, 53000, RemoteV4, 5354, [3]), device);
        Assert.True(accepted.Accepted);
        Assert.Equal(2, dispatcher.UdpCalls.Length);
        Assert.Equal(1, flows[0].DisposeCalls);
        Assert.Equal(1, engine.GetStatus().ActiveUdpFlows);
        Assert.Equal(2, engine.GetStatus().UdpFlowsOpened);
        Assert.Equal(1, engine.GetStatus().UdpFlowsClosed);
        Assert.Equal(1, engine.GetStatus().DroppedByReason[ClientHostTunDropReason.FlowTableFull]);
    }

    [Theory]
    [InlineData(EntryFlowFailure.Denied, ClientHostTunDropReason.Denied)]
    [InlineData(EntryFlowFailure.Unavailable, ClientHostTunDropReason.Unavailable)]
    [InlineData(EntryFlowFailure.Timeout, ClientHostTunDropReason.Timeout)]
    [InlineData(EntryFlowFailure.InvalidTarget, ClientHostTunDropReason.InvalidTarget)]
    [InlineData(EntryFlowFailure.Failed, ClientHostTunDropReason.Failed)]
    public async Task Udp_dispatch_failures_are_classified_without_fallback(
        EntryFlowFailure failure, ClientHostTunDropReason expected)
    {
        var device = new RecordingTunDevice();
        var dispatcher = new FakeDispatcher
        {
            UdpFactory = (_, _, _) => ValueTask.FromException<IEntryUdpFlow>(
                new EntryFlowDispatchException(failure, "simulated dispatch failure")),
        };
        await using var engine = new ClientHostTunEngine(dispatcher);

        ClientHostTunPacketResult result = await engine.ProcessPacketAsync(
            Packets.BuildIpv4Udp(ClientV4, 53000, RemoteV4, 5353, [1]), device);

        Assert.False(result.Accepted);
        Assert.Equal(expected, result.DropReason);
        Assert.Single(dispatcher.UdpCalls);
        Assert.Equal(0, dispatcher.TcpCalls);
        Assert.Empty(dispatcher.IcmpCalls);
        Assert.Equal(0, device.WrittenCount);
        Assert.Equal(0, engine.GetStatus().ActiveUdpFlows);
        Assert.Equal(1, engine.GetStatus().DroppedByReason[expected]);
    }

    [Fact]
    public async Task Udp_unexpected_dispatch_exception_is_failed_closed()
    {
        var device = new RecordingTunDevice();
        var dispatcher = new FakeDispatcher
        {
            UdpFactory = (_, _, _) => ValueTask.FromException<IEntryUdpFlow>(new InvalidOperationException("boom")),
        };
        await using var engine = new ClientHostTunEngine(dispatcher);

        ClientHostTunPacketResult result = await engine.ProcessPacketAsync(
            Packets.BuildIpv4Udp(ClientV4, 53000, RemoteV4, 5353, [1]), device);

        Assert.Equal(ClientHostTunDropReason.Failed, result.DropReason);
        Assert.Equal(0, device.WrittenCount);
    }

    [Fact]
    public async Task Udp_send_failure_removes_flow_and_next_packet_redispatches_without_reusing_it()
    {
        var device = new RecordingTunDevice();
        var flows = new Queue<FakeUdpFlow>();
        var first = new FakeUdpFlow { SendException = new EntryFlowDispatchException(EntryFlowFailure.Denied, "send denied") };
        var second = new FakeUdpFlow();
        flows.Enqueue(first);
        flows.Enqueue(second);
        var dispatcher = new FakeDispatcher
        {
            UdpFactory = (_, _, _) => ValueTask.FromResult<IEntryUdpFlow>(flows.Dequeue()),
        };
        await using var engine = new ClientHostTunEngine(dispatcher);

        ClientHostTunPacketResult failed = await engine.ProcessPacketAsync(
            Packets.BuildIpv4Udp(ClientV4, 53000, RemoteV4, 5353, [1]), device);
        Assert.Equal(ClientHostTunDropReason.Denied, failed.DropReason);
        Assert.Equal(1, first.DisposeCalls);
        Assert.Equal(0, engine.GetStatus().ActiveUdpFlows);
        Assert.Equal(1, engine.GetStatus().UdpFlowsClosed);

        ClientHostTunPacketResult retried = await engine.ProcessPacketAsync(
            Packets.BuildIpv4Udp(ClientV4, 53000, RemoteV4, 5353, [2]), device);
        Assert.True(retried.Accepted);
        Assert.Equal(2, dispatcher.UdpCalls.Length);
        Assert.Single(second.Sent);
        Assert.Equal(1, engine.GetStatus().ActiveUdpFlows);
    }

    [Fact]
    public async Task Udp_receive_exception_is_classified_and_flow_is_removed_and_disposed()
    {
        var device = new RecordingTunDevice();
        var flow = new FakeUdpFlow { ReceiveException = new EntryFlowDispatchException(EntryFlowFailure.Unavailable, "receive unavailable") };
        var dispatcher = new FakeDispatcher { UdpFactory = (_, _, _) => ValueTask.FromResult<IEntryUdpFlow>(flow) };
        await using var engine = new ClientHostTunEngine(dispatcher);

        Assert.True((await engine.ProcessPacketAsync(
            Packets.BuildIpv4Udp(ClientV4, 53000, RemoteV4, 5353, [1]), device)).Accepted);
        await WaitUntilAsync(() => engine.GetStatus().ActiveUdpFlows == 0);

        ClientHostTunEngineStatus status = engine.GetStatus();
        Assert.Equal(1, flow.DisposeCalls);
        Assert.Equal(1, status.UdpFlowsClosed);
        Assert.Equal(1, status.DroppedByReason[ClientHostTunDropReason.Unavailable]);
        Assert.Equal(0, device.WrittenCount);
    }

    [Fact]
    public async Task Udp_oversized_reply_is_dropped_without_removing_flow_and_next_reply_is_written()
    {
        var device = new RecordingTunDevice();
        var flow = new FakeUdpFlow();
        var dispatcher = new FakeDispatcher { UdpFactory = (_, _, _) => ValueTask.FromResult<IEntryUdpFlow>(flow) };
        var options = new ClientHostTunEngineOptions { Mtu = 1280 };
        await using var engine = new ClientHostTunEngine(dispatcher, options);

        Assert.True((await engine.ProcessPacketAsync(
            Packets.BuildIpv4Udp(ClientV4, 53000, RemoteV4, 5353, [1]), device)).Accepted);
        flow.Enqueue(new byte[1270]);
        await WaitUntilAsync(() => engine.GetStatus().DroppedByReason.GetValueOrDefault(ClientHostTunDropReason.ReplyTooLarge) == 1);
        Assert.Equal(0, device.WrittenCount);
        Assert.Equal(1, engine.GetStatus().ActiveUdpFlows);

        byte[] payload = [5, 6];
        flow.Enqueue(payload);
        byte[] reply = await device.ReadWrittenAsync();
        Packets.AssertIpv4Udp(reply, RemoteV4, 5353, ClientV4, 53000, payload, expectedTtl: 64);
    }

    [Fact]
    public async Task Icmpv4_echo_dispatches_payload_without_header_and_writes_checksummed_reply()
    {
        var device = new RecordingTunDevice();
        byte[] payload = [1, 2, 3, 4, 5];
        var flow = new FakeIcmpFlow { Handler = p => p.ToArray() };
        var dispatcher = new FakeDispatcher { IcmpFactory = (_, _, _) => ValueTask.FromResult<IEntryIcmpFlow>(flow) };
        await using var engine = new ClientHostTunEngine(dispatcher);

        ClientHostTunPacketResult result = await engine.ProcessPacketAsync(
            Packets.BuildIpv4IcmpEcho(ClientV4, RemoteV4, 0x1234, 7, payload), device);

        Assert.True(result.Accepted);
        Assert.True(result.ReplyWritten);
        (IPEndPoint source, IPAddress destination) = Assert.Single(dispatcher.IcmpCalls);
        Assert.Equal(new IPEndPoint(ClientV4, 0), source);
        Assert.Equal(RemoteV4, destination);
        Assert.Equal(payload, Assert.Single(flow.Echoes));
        Assert.Equal(1, flow.DisposeCalls);
        Assert.Empty(dispatcher.UdpCalls);
        Assert.Equal(0, dispatcher.TcpCalls);

        byte[] reply = await device.ReadWrittenAsync();
        Packets.AssertIpv4IcmpEchoReply(reply, RemoteV4, ClientV4, 0x1234, 7, payload, expectedTtl: 64);
        ClientHostTunEngineStatus status = engine.GetStatus();
        Assert.Equal(1, status.IcmpEchoReplies);
        Assert.Equal(1, status.PacketsWritten);
        Assert.Equal(0, status.ActiveUdpFlows);
    }

    [Fact]
    public async Task Icmpv6_echo_dispatches_payload_and_writes_checksummed_reply()
    {
        var device = new RecordingTunDevice();
        byte[] payload = [0, 1, 2, 3, 4, 5, 6, 7, 8];
        var flow = new FakeIcmpFlow { Handler = p => p.ToArray() };
        var dispatcher = new FakeDispatcher { IcmpFactory = (_, _, _) => ValueTask.FromResult<IEntryIcmpFlow>(flow) };
        await using var engine = new ClientHostTunEngine(dispatcher);

        ClientHostTunPacketResult result = await engine.ProcessPacketAsync(
            Packets.BuildIpv6IcmpEcho(ClientV6, RemoteV6, 0xabcd, 9, payload), device);

        Assert.True(result.Accepted);
        Assert.True(result.ReplyWritten);
        (IPEndPoint source, IPAddress destination) = Assert.Single(dispatcher.IcmpCalls);
        Assert.Equal(new IPEndPoint(ClientV6, 0), source);
        Assert.Equal(RemoteV6, destination);
        Assert.Equal(payload, Assert.Single(flow.Echoes));
        Assert.Equal(1, flow.DisposeCalls);

        byte[] reply = await device.ReadWrittenAsync();
        Packets.AssertIpv6IcmpEchoReply(reply, RemoteV6, ClientV6, 0xabcd, 9, payload, expectedHopLimit: 64);
    }

    [Fact]
    public async Task Icmp_no_reply_returns_null_is_classified_and_flow_is_disposed()
    {
        var device = new RecordingTunDevice();
        var flow = new FakeIcmpFlow { Handler = _ => null };
        var dispatcher = new FakeDispatcher { IcmpFactory = (_, _, _) => ValueTask.FromResult<IEntryIcmpFlow>(flow) };
        await using var engine = new ClientHostTunEngine(dispatcher);

        ClientHostTunPacketResult result = await engine.ProcessPacketAsync(
            Packets.BuildIpv4IcmpEcho(ClientV4, RemoteV4, 1, 1, [1]), device);

        Assert.False(result.Accepted);
        Assert.Equal(ClientHostTunDropReason.NoReply, result.DropReason);
        Assert.Equal(0, device.WrittenCount);
        Assert.Equal(1, flow.DisposeCalls);
        Assert.Equal(1, engine.GetStatus().IcmpNoReplies);
        Assert.Equal(1, engine.GetStatus().DroppedByReason[ClientHostTunDropReason.NoReply]);
    }

    [Theory]
    [InlineData(EntryFlowFailure.Denied, ClientHostTunDropReason.Denied)]
    [InlineData(EntryFlowFailure.Unavailable, ClientHostTunDropReason.Unavailable)]
    [InlineData(EntryFlowFailure.Timeout, ClientHostTunDropReason.Timeout)]
    public async Task Icmp_dispatch_failures_are_classified_without_fallback(
        EntryFlowFailure failure, ClientHostTunDropReason expected)
    {
        var device = new RecordingTunDevice();
        var dispatcher = new FakeDispatcher
        {
            IcmpFactory = (_, _, _) => ValueTask.FromException<IEntryIcmpFlow>(
                new EntryFlowDispatchException(failure, "simulated ICMP dispatch failure")),
        };
        await using var engine = new ClientHostTunEngine(dispatcher);

        ClientHostTunPacketResult result = await engine.ProcessPacketAsync(
            Packets.BuildIpv6IcmpEcho(ClientV6, RemoteV6, 1, 1, [1]), device);

        Assert.Equal(expected, result.DropReason);
        Assert.Equal(0, device.WrittenCount);
        Assert.Equal(0, dispatcher.TcpCalls);
        Assert.Empty(dispatcher.UdpCalls);
        Assert.Equal(1, engine.GetStatus().DroppedByReason[expected]);
    }

    [Fact]
    public async Task Icmp_echo_failure_disposes_flow_and_maps_typed_failure()
    {
        var device = new RecordingTunDevice();
        var flow = new FakeIcmpFlow
        {
            EchoException = new EntryFlowDispatchException(EntryFlowFailure.Timeout, "echo timed out"),
        };
        var dispatcher = new FakeDispatcher { IcmpFactory = (_, _, _) => ValueTask.FromResult<IEntryIcmpFlow>(flow) };
        await using var engine = new ClientHostTunEngine(dispatcher);

        ClientHostTunPacketResult result = await engine.ProcessPacketAsync(
            Packets.BuildIpv4IcmpEcho(ClientV4, RemoteV4, 1, 1, [1]), device);

        Assert.Equal(ClientHostTunDropReason.Timeout, result.DropReason);
        Assert.Equal(1, flow.DisposeCalls);
        Assert.Equal(0, device.WrittenCount);
    }

    [Fact]
    public async Task Icmp_reply_larger_than_mtu_is_dropped()
    {
        var device = new RecordingTunDevice();
        var flow = new FakeIcmpFlow { Handler = _ => new byte[1280] };
        var dispatcher = new FakeDispatcher { IcmpFactory = (_, _, _) => ValueTask.FromResult<IEntryIcmpFlow>(flow) };
        var options = new ClientHostTunEngineOptions { Mtu = 1280 };
        await using var engine = new ClientHostTunEngine(dispatcher, options);

        ClientHostTunPacketResult result = await engine.ProcessPacketAsync(
            Packets.BuildIpv4IcmpEcho(ClientV4, RemoteV4, 1, 1, [1]), device);

        Assert.Equal(ClientHostTunDropReason.ReplyTooLarge, result.DropReason);
        Assert.Equal(0, device.WrittenCount);
        Assert.Equal(1, flow.DisposeCalls);
    }

    [Theory]
    [InlineData(4)]
    [InlineData(6)]
    public async Task Tcp_packets_fail_closed_and_never_reach_dispatcher(int version)
    {
        var device = new RecordingTunDevice();
        var dispatcher = new FakeDispatcher();
        await using var engine = new ClientHostTunEngine(dispatcher);
        byte[] tcp = [0, 80, 1, 187, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0x20, 0, 0, 0, 0, 0];
        byte[] packet = version == 4
            ? Packets.BuildIpv4(6, ClientV4, RemoteV4, tcp)
            : Packets.BuildIpv6(6, ClientV6, RemoteV6, tcp);

        ClientHostTunPacketResult result = await engine.ProcessPacketAsync(packet, device);

        Assert.False(result.Accepted);
        Assert.Equal(ClientHostTunDropReason.TcpUnsupported, result.DropReason);
        Assert.Equal(0, dispatcher.TcpCalls);
        Assert.Empty(dispatcher.UdpCalls);
        Assert.Empty(dispatcher.IcmpCalls);
        Assert.Equal(0, device.WrittenCount);
    }

    [Fact]
    public async Task Unsupported_icmp_types_and_ipv6_extension_protocols_fail_closed()
    {
        var device = new RecordingTunDevice();
        var dispatcher = new FakeDispatcher();
        await using var engine = new ClientHostTunEngine(dispatcher);

        byte[] icmpv4Unreachable = new byte[8];
        icmpv4Unreachable[0] = 3;
        WriteU16(icmpv4Unreachable, 2, Packets.Checksum(icmpv4Unreachable));
        byte[] v4UnsupportedIcmp = Packets.BuildIpv4(1, ClientV4, RemoteV4, icmpv4Unreachable);
        Assert.Equal(ClientHostTunDropReason.UnsupportedIcmp,
            (await engine.ProcessPacketAsync(v4UnsupportedIcmp, device)).DropReason);

        byte[] icmpv6Reply = new byte[8];
        icmpv6Reply[0] = 129;
        WriteU16(icmpv6Reply, 2, Packets.TransportChecksum(ClientV6, RemoteV6, 58, icmpv6Reply));
        byte[] v6UnsupportedIcmp = Packets.BuildIpv6(58, ClientV6, RemoteV6, icmpv6Reply);
        Assert.Equal(ClientHostTunDropReason.UnsupportedIcmp,
            (await engine.ProcessPacketAsync(v6UnsupportedIcmp, device)).DropReason);

        byte[] esp = Packets.BuildIpv6(50, ClientV6, RemoteV6, new byte[12]);
        Assert.Equal(ClientHostTunDropReason.UnsupportedProtocol,
            (await engine.ProcessPacketAsync(esp, device)).DropReason);
        Assert.Equal(0, dispatcher.TcpCalls);
        Assert.Empty(dispatcher.UdpCalls);
        Assert.Empty(dispatcher.IcmpCalls);
    }

    [Fact]
    public async Task Ipv6_hop_by_hop_extension_header_is_skipped_to_reach_udp()
    {
        var device = new RecordingTunDevice();
        var flow = new FakeUdpFlow();
        var dispatcher = new FakeDispatcher { UdpFactory = (_, _, _) => ValueTask.FromResult<IEntryUdpFlow>(flow) };
        await using var engine = new ClientHostTunEngine(dispatcher);
        byte[] udp = Packets.BuildUdpPayload(ClientV6, 40000, RemoteV6, 5353, [4, 5, 6]);
        byte[] extension = [17, 0, 0, 0, 0, 0, 0, 0];
        byte[] payload = [.. extension, .. udp];
        byte[] packet = Packets.BuildIpv6(0, ClientV6, RemoteV6, payload);

        ClientHostTunPacketResult result = await engine.ProcessPacketAsync(packet, device);

        Assert.True(result.Accepted);
        Assert.Equal(new byte[] { 4, 5, 6 }, Assert.Single(flow.Sent));
        (IPEndPoint source, IPEndPoint destination) = Assert.Single(dispatcher.UdpCalls);
        Assert.Equal(new IPEndPoint(ClientV6, 40000), source);
        Assert.Equal(new IPEndPoint(RemoteV6, 5353), destination);
    }

    [Fact]
    public async Task Fragmented_ipv4_and_ipv6_packets_are_dropped_without_dispatch()
    {
        var device = new RecordingTunDevice();
        var dispatcher = new FakeDispatcher();
        await using var engine = new ClientHostTunEngine(dispatcher);

        byte[] mf = Packets.BuildIpv4Udp(ClientV4, 53000, RemoteV4, 5353, [1]);
        WriteU16(mf, 6, 0x2000);
        Packets.RecomputeIpv4HeaderChecksum(mf);
        Assert.Equal(ClientHostTunDropReason.Fragmented,
            (await engine.ProcessPacketAsync(mf, device)).DropReason);

        byte[] offset = Packets.BuildIpv4Udp(ClientV4, 53000, RemoteV4, 5353, [1]);
        WriteU16(offset, 6, 0x0001);
        Packets.RecomputeIpv4HeaderChecksum(offset);
        Assert.Equal(ClientHostTunDropReason.Fragmented,
            (await engine.ProcessPacketAsync(offset, device)).DropReason);

        byte[] udp = Packets.BuildUdpPayload(ClientV6, 40000, RemoteV6, 5353, [2]);
        byte[] fragment = [17, 0, 0, 0, 0, 0, 0, 1];
        byte[] v6 = Packets.BuildIpv6(44, ClientV6, RemoteV6, [.. fragment, .. udp]);
        Assert.Equal(ClientHostTunDropReason.Fragmented,
            (await engine.ProcessPacketAsync(v6, device)).DropReason);

        Assert.Empty(dispatcher.UdpCalls);
        Assert.Empty(dispatcher.IcmpCalls);
        Assert.Equal(3, engine.GetStatus().DroppedByReason[ClientHostTunDropReason.Fragmented]);
    }

    [Fact]
    public async Task Malformed_lengths_headers_ports_and_oversize_packets_are_dropped()
    {
        var device = new RecordingTunDevice();
        var dispatcher = new FakeDispatcher();
        await using var engine = new ClientHostTunEngine(dispatcher);

        Assert.Equal(ClientHostTunDropReason.Malformed,
            (await engine.ProcessPacketAsync(ReadOnlyMemory<byte>.Empty, device)).DropReason);
        byte[] truncatedIpv4 = new byte[19];
        truncatedIpv4[0] = 0x45;
        Assert.Equal(ClientHostTunDropReason.Malformed,
            (await engine.ProcessPacketAsync(truncatedIpv4, device)).DropReason);
        byte[] unsupportedVersion = new byte[40];
        unsupportedVersion[0] = 0x50;
        Assert.Equal(ClientHostTunDropReason.UnsupportedVersion,
            (await engine.ProcessPacketAsync(unsupportedVersion, device)).DropReason);

        byte[] badVersion4Length = Packets.BuildIpv4(17, ClientV4, RemoteV4, new byte[8]);
        badVersion4Length[3] ^= 0x01;
        Assert.Equal(ClientHostTunDropReason.LengthMismatch,
            (await engine.ProcessPacketAsync(badVersion4Length, device)).DropReason);

        byte[] truncatedUdp = Packets.BuildIpv4(17, ClientV4, RemoteV4, [0, 1, 0, 2, 0, 0, 0, 0]);
        WriteU16(truncatedUdp, 20 + 4, 16);
        Packets.RecomputeIpv4HeaderChecksum(truncatedUdp);
        Assert.Equal(ClientHostTunDropReason.Malformed,
            (await engine.ProcessPacketAsync(truncatedUdp, device)).DropReason);

        byte[] zeroPort = Packets.BuildIpv4Udp(ClientV4, 0, RemoteV4, 5353, [1]);
        Assert.Equal(ClientHostTunDropReason.InvalidPort,
            (await engine.ProcessPacketAsync(zeroPort, device)).DropReason);

        byte[] v6ZeroLength = Packets.BuildIpv6(17, ClientV6, RemoteV6, new byte[8]);
        WriteU16(v6ZeroLength, 4, 0);
        Assert.Equal(ClientHostTunDropReason.Malformed,
            (await engine.ProcessPacketAsync(v6ZeroLength, device)).DropReason);

        byte[] nonUnicast = Packets.BuildIpv4Udp(IPAddress.Any, 53000, RemoteV4, 5353, [1]);
        Assert.Equal(ClientHostTunDropReason.NonUnicast,
            (await engine.ProcessPacketAsync(nonUnicast, device)).DropReason);

        var small = new ClientHostTunEngine(new FakeDispatcher(), new ClientHostTunEngineOptions { Mtu = 1280 });
        byte[] oversize = new byte[1281];
        oversize[0] = 0x45;
        Assert.Equal(ClientHostTunDropReason.PacketTooLarge,
            (await small.ProcessPacketAsync(oversize, device)).DropReason);
        await small.DisposeAsync();

        Assert.Empty(dispatcher.UdpCalls);
        Assert.Empty(dispatcher.IcmpCalls);
        Assert.Equal(8, engine.GetStatus().PacketsReceived);
        Assert.Equal(8, engine.GetStatus().PacketsDropped);
    }

    [Fact]
    public async Task Ipv6_packets_fail_closed_when_ipv6_capture_is_disabled()
    {
        var device = new RecordingTunDevice();
        var dispatcher = new FakeDispatcher();
        var options = new ClientHostTunEngineOptions { CaptureIpv6 = false };
        await using var engine = new ClientHostTunEngine(dispatcher, options);

        ClientHostTunPacketResult result = await engine.ProcessPacketAsync(
            Packets.BuildIpv6Udp(ClientV6, 40000, RemoteV6, 53, [1]), device);

        Assert.Equal(ClientHostTunDropReason.FamilyDisabled, result.DropReason);
        Assert.Empty(dispatcher.UdpCalls);
        Assert.False(engine.Options.CaptureIpv6);
        Assert.Throws<ArgumentException>(() => new ClientHostTunEngineOptions { CaptureIpv4 = false, CaptureIpv6 = false }.Validate());
        Assert.Throws<ArgumentException>(() => new ClientHostTunEngineOptions { Mtu = 1279 }.Validate());
        Assert.Throws<ArgumentException>(() => new ClientHostTunEngineOptions { MaxUdpFlows = 0 }.Validate());
        Assert.Throws<ArgumentException>(() => new ClientHostTunEngineOptions { UdpFlowIdleTimeout = TimeSpan.Zero }.Validate());
        Assert.Throws<ArgumentException>(() => new ClientHostTunEngineOptions { ReplyHopLimit = 0 }.Validate());
    }

    [Fact]
    public async Task Stop_releases_pending_udp_flows_cancels_inflight_dispatch_and_is_idempotent()
    {
        var device = new RecordingTunDevice();
        var flow = new FakeUdpFlow();
        var dispatcher = new FakeDispatcher { UdpFactory = (_, _, _) => ValueTask.FromResult<IEntryUdpFlow>(flow) };
        await using var engine = new ClientHostTunEngine(dispatcher);
        Assert.True((await engine.ProcessPacketAsync(
            Packets.BuildIpv4Udp(ClientV4, 53000, RemoteV4, 5353, [1]), device)).Accepted);
        Assert.Equal(1, engine.GetStatus().ActiveUdpFlows);

        await engine.StopAsync();
        await engine.StopAsync();

        Assert.Equal(ClientHostTunEngineState.Stopped, engine.State);
        Assert.Equal(0, engine.GetStatus().ActiveUdpFlows);
        Assert.Equal(1, flow.DisposeCalls);
        await Assert.ThrowsAsync<ObjectDisposedException>(async () =>
            await engine.ProcessPacketAsync(Packets.BuildIpv4Udp(ClientV4, 53000, RemoteV4, 5353, [2]), device));

        var pending = new TaskCompletionSource<IEntryUdpFlow>(TaskCreationOptions.RunContinuationsAsynchronously);
        var pendingDispatcher = new FakeDispatcher
        {
            UdpFactory = async (_, _, token) =>
            {
                try
                {
                    return await pending.Task.WaitAsync(token);
                }
                catch (OperationCanceledException)
                {
                    pending.TrySetException(new InvalidOperationException("cancelled"));
                    throw;
                }
            },
        };
        var pendingEngine = new ClientHostTunEngine(pendingDispatcher);
        ValueTask<ClientHostTunPacketResult> processing = pendingEngine.ProcessPacketAsync(
            Packets.BuildIpv4Udp(ClientV4, 53000, RemoteV4, 5353, [3]), device);
        await WaitUntilAsync(() => pendingDispatcher.UdpCalls.Length == 1);
        await pendingEngine.StopAsync();
        ClientHostTunPacketResult cancelled = await processing;
        Assert.Equal(ClientHostTunDropReason.FlowClosed, cancelled.DropReason);
        Assert.Equal(ClientHostTunEngineState.Stopped, pendingEngine.State);
        await pendingEngine.DisposeAsync();
        Assert.Equal(ClientHostTunEngineState.Disposed, pendingEngine.State);
    }

    [Fact]
    public async Task Concurrent_packets_for_same_tuple_open_exactly_one_flow_and_deliver_all_datagrams()
    {
        var device = new RecordingTunDevice();
        var flow = new FakeUdpFlow();
        int factoryCalls = 0;
        var dispatcher = new FakeDispatcher
        {
            UdpFactory = async (_, _, token) =>
            {
                Interlocked.Increment(ref factoryCalls);
                await Task.Delay(40, token);
                return flow;
            },
        };
        await using var engine = new ClientHostTunEngine(dispatcher);

        Task<ClientHostTunPacketResult>[] tasks = Enumerable.Range(0, 8)
            .Select(index => engine.ProcessPacketAsync(
                Packets.BuildIpv4Udp(ClientV4, 53000, RemoteV4, 5353, [(byte)index]), device).AsTask())
            .ToArray();
        ClientHostTunPacketResult[] results = await Task.WhenAll(tasks);

        Assert.All(results, result => Assert.True(result.Accepted));
        Assert.Equal(1, factoryCalls);
        Assert.Equal(8, flow.Sent.Length);
        Assert.Equal(new byte[] { 0, 1, 2, 3, 4, 5, 6, 7 }, flow.Sent.Select(static datagram => datagram[0]).Order());
        Assert.Equal(1, engine.GetStatus().ActiveUdpFlows);
    }

    [Fact]
    public async Task Dispose_releases_flows_and_transitions_to_disposed()
    {
        var device = new RecordingTunDevice();
        var flow = new FakeUdpFlow();
        var dispatcher = new FakeDispatcher { UdpFactory = (_, _, _) => ValueTask.FromResult<IEntryUdpFlow>(flow) };
        var engine = new ClientHostTunEngine(dispatcher);
        var states = new List<ClientHostTunEngineState>();
        engine.StatusChanged += status => states.Add(status.State);
        Assert.True((await engine.ProcessPacketAsync(
            Packets.BuildIpv4Udp(ClientV4, 53000, RemoteV4, 5353, [1]), device)).Accepted);

        await engine.DisposeAsync();
        await engine.DisposeAsync();

        Assert.Equal(ClientHostTunEngineState.Disposed, engine.State);
        Assert.Equal(1, flow.DisposeCalls);
        Assert.Equal(0, engine.GetStatus().ActiveUdpFlows);
        Assert.Contains(ClientHostTunEngineState.Disposed, states);
        await Assert.ThrowsAsync<ObjectDisposedException>(async () =>
            await engine.ProcessPacketAsync(Packets.BuildIpv4Udp(ClientV4, 53000, RemoteV4, 5353, [2]), device));
    }

    [Fact]
    public async Task Run_loop_reads_queued_packets_publishes_state_and_cleans_up_when_device_closes()
    {
        var device = new QueueTunDevice();
        byte[] payload = [1, 2, 3];
        var icmp = new FakeIcmpFlow { Handler = p => p.ToArray() };
        var udp = new FakeUdpFlow();
        var dispatcher = new FakeDispatcher
        {
            IcmpFactory = (_, _, _) => ValueTask.FromResult<IEntryIcmpFlow>(icmp),
            UdpFactory = (_, _, _) => ValueTask.FromResult<IEntryUdpFlow>(udp),
        };
        await using var engine = new ClientHostTunEngine(dispatcher);
        var states = new ConcurrentQueue<ClientHostTunEngineState>();
        engine.StatusChanged += status => states.Enqueue(status.State);

        device.Enqueue(Packets.BuildIpv4IcmpEcho(ClientV4, RemoteV4, 3, 4, payload));
        device.Enqueue(Packets.BuildIpv4Udp(ClientV4, 53000, RemoteV4, 5353, [9]));
        Task run = engine.RunAsync(device);
        await WaitUntilAsync(() => engine.GetStatus().PacketsWritten == 1 && engine.GetStatus().ActiveUdpFlows == 1);
        byte[] reply = await device.ReadWrittenAsync();
        Packets.AssertIpv4IcmpEchoReply(reply, RemoteV4, ClientV4, 3, 4, payload, expectedTtl: 64);
        Assert.Equal(ClientHostTunEngineState.Running, engine.State);
        device.CompleteIncoming();
        await run;

        Assert.Equal(ClientHostTunEngineState.Stopped, engine.State);
        Assert.Contains(ClientHostTunEngineState.Running, states);
        Assert.Contains(ClientHostTunEngineState.Stopped, states);
        Assert.Equal(1, udp.DisposeCalls);
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await engine.RunAsync(device));
    }

    [Fact]
    public async Task Run_loop_external_cancellation_stops_and_releases_udp_flows()
    {
        var device = new QueueTunDevice();
        var flow = new FakeUdpFlow();
        var dispatcher = new FakeDispatcher { UdpFactory = (_, _, _) => ValueTask.FromResult<IEntryUdpFlow>(flow) };
        await using var engine = new ClientHostTunEngine(dispatcher);
        using var cancellation = new CancellationTokenSource();
        device.Enqueue(Packets.BuildIpv4Udp(ClientV4, 53000, RemoteV4, 5353, [1]));

        Task run = engine.RunAsync(device, cancellation.Token);
        await WaitUntilAsync(() => engine.GetStatus().ActiveUdpFlows == 1);
        cancellation.Cancel();
        await run;

        Assert.Equal(ClientHostTunEngineState.Stopped, engine.State);
        Assert.Equal(0, engine.GetStatus().ActiveUdpFlows);
        Assert.Equal(1, flow.DisposeCalls);
    }

    [Fact]
    public async Task Run_loop_write_failure_faults_engine_releases_flows_and_rethrows()
    {
        var device = new QueueTunDevice { WriteException = new IOException("simulated TUN write failure") };
        var dispatcher = new FakeDispatcher();
        var engine = new ClientHostTunEngine(dispatcher);
        device.Enqueue(Packets.BuildIpv4IcmpEcho(ClientV4, RemoteV4, 1, 1, [1]));

        IOException error = await Assert.ThrowsAsync<IOException>(async () => await engine.RunAsync(device));

        Assert.Contains("simulated TUN write failure", error.Message, StringComparison.Ordinal);
        Assert.Equal(ClientHostTunEngineState.Faulted, engine.State);
        Assert.Contains("IOException", engine.GetStatus().Message, StringComparison.Ordinal);
        Assert.Equal(0, engine.GetStatus().ActiveUdpFlows);
        await engine.DisposeAsync();
        Assert.Equal(ClientHostTunEngineState.Disposed, engine.State);
    }

    [Fact]
    public void Client_host_dispatcher_requires_a_client_host_instance()
    {
        Assert.Throws<ArgumentNullException>(() => new ClientHostTunDispatcher(null!));
    }

    private static async Task WaitUntilAsync(Func<bool> condition, int timeoutMs = 3000)
    {
        long deadline = Environment.TickCount64 + timeoutMs;
        while (!condition())
        {
            if (Environment.TickCount64 > deadline)
                throw new Xunit.Sdk.XunitException("Timed out waiting for the TUN engine condition.");
            await Task.Delay(10);
        }
    }

    private static void WriteU16(byte[] buffer, int offset, int value) =>
        BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(offset, 2), (ushort)value);

    private sealed class RecordingTunDevice : IL3TunDevice
    {
        private readonly Channel<byte[]> _written = Channel.CreateUnbounded<byte[]>();
        private int _writtenCount;
        private Exception? _writeException;

        public string Name => "recording-tun";
        public int Mtu => 1500;
        public int WrittenCount => Volatile.Read(ref _writtenCount);
        public Exception? WriteException
        {
            get => _writeException;
            set => _writeException = value;
        }

        public ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromException<int>(new NotSupportedException("Use QueueTunDevice for the read loop."));

        public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (_writeException is not null)
                return ValueTask.FromException(new IOException("simulated write failure", _writeException));
            Interlocked.Increment(ref _writtenCount);
            _written.Writer.TryWrite(packet.ToArray());
            return ValueTask.CompletedTask;
        }

        public async Task<byte[]> ReadWrittenAsync(int timeoutMs = 3000)
        {
            using var timeout = new CancellationTokenSource(timeoutMs);
            return await _written.Reader.ReadAsync(timeout.Token);
        }

        public ValueTask DisposeAsync()
        {
            _written.Writer.TryComplete();
            return ValueTask.CompletedTask;
        }
    }

    private sealed class QueueTunDevice : IL3TunDevice
    {
        private readonly Channel<byte[]> _incoming = Channel.CreateUnbounded<byte[]>();
        private readonly Channel<byte[]> _written = Channel.CreateUnbounded<byte[]>();
        private Exception? _writeException;

        public string Name => "queue-tun";
        public int Mtu => 1500;
        public Exception? WriteException
        {
            get => _writeException;
            set => _writeException = value;
        }

        public void Enqueue(byte[] packet) => _incoming.Writer.TryWrite(packet);
        public void CompleteIncoming() => _incoming.Writer.TryComplete();

        public async ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            try
            {
                if (!await _incoming.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false)) return 0;
                if (!_incoming.Reader.TryRead(out byte[]? packet)) return 0;
                if (packet.Length > buffer.Length) throw new IOException("Packet larger than test buffer.");
                packet.CopyTo(buffer);
                return packet.Length;
            }
            catch (ChannelClosedException)
            {
                return 0;
            }
        }

        public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (_writeException is not null)
                return ValueTask.FromException(new IOException("simulated TUN write failure", _writeException));
            _written.Writer.TryWrite(packet.ToArray());
            return ValueTask.CompletedTask;
        }

        public async Task<byte[]> ReadWrittenAsync(int timeoutMs = 3000)
        {
            using var timeout = new CancellationTokenSource(timeoutMs);
            return await _written.Reader.ReadAsync(timeout.Token);
        }

        public ValueTask DisposeAsync()
        {
            _incoming.Writer.TryComplete();
            _written.Writer.TryComplete();
            return ValueTask.CompletedTask;
        }
    }

    private sealed class FakeUdpFlow : IEntryUdpFlow
    {
        private readonly Channel<EntryDatagram?> _inbound = Channel.CreateUnbounded<EntryDatagram?>();
        private readonly object _sentLock = new();
        private readonly List<byte[]> _sent = [];
        private int _disposeCalls;

        public Exception? SendException { get; set; }
        public Exception? ReceiveException { get; set; }
        public int DisposeCalls => Volatile.Read(ref _disposeCalls);

        public byte[][] Sent
        {
            get
            {
                lock (_sentLock) return [.. _sent];
            }
        }

        public void Enqueue(ReadOnlySpan<byte> payload) => _inbound.Writer.TryWrite(new EntryDatagram(payload.ToArray()));
        public void Complete() => _inbound.Writer.TryComplete();

        public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (SendException is not null) return ValueTask.FromException(SendException);
            lock (_sentLock) _sent.Add(datagram.ToArray());
            return ValueTask.CompletedTask;
        }

        public async ValueTask<EntryDatagram?> ReceiveAsync(CancellationToken cancellationToken = default)
        {
            if (ReceiveException is not null) throw ReceiveException;
            try
            {
                return await _inbound.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (ChannelClosedException)
            {
                return null;
            }
        }

        public ValueTask DisposeAsync()
        {
            Interlocked.Increment(ref _disposeCalls);
            _inbound.Writer.TryComplete();
            return ValueTask.CompletedTask;
        }
    }

    private sealed class FakeIcmpFlow : IEntryIcmpFlow
    {
        private readonly object _lock = new();
        private readonly List<byte[]> _echoes = [];
        private int _disposeCalls;

        public Func<ReadOnlyMemory<byte>, ReadOnlyMemory<byte>?> Handler { get; set; } =
            static payload => new ReadOnlyMemory<byte>(payload.ToArray());
        public Exception? EchoException { get; set; }
        public int DisposeCalls => Volatile.Read(ref _disposeCalls);

        public byte[][] Echoes
        {
            get
            {
                lock (_lock) return [.. _echoes];
            }
        }

        public ValueTask<ReadOnlyMemory<byte>?> EchoAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            lock (_lock) _echoes.Add(payload.ToArray());
            if (EchoException is not null) return ValueTask.FromException<ReadOnlyMemory<byte>?>(EchoException);
            return ValueTask.FromResult(Handler(payload));
        }

        public ValueTask DisposeAsync()
        {
            Interlocked.Increment(ref _disposeCalls);
            return ValueTask.CompletedTask;
        }
    }

    private sealed class FakeDispatcher : IClientHostTunDispatcher
    {
        private readonly object _lock = new();
        private readonly List<(IPEndPoint Source, IPEndPoint Destination)> _udpCalls = [];
        private readonly List<(IPEndPoint Source, IPAddress Destination)> _icmpCalls = [];
        private int _tcpCalls;

        public Func<IPEndPoint, IPEndPoint, CancellationToken, ValueTask<IEntryUdpFlow>> UdpFactory { get; set; } =
            static (_, _, _) => ValueTask.FromResult<IEntryUdpFlow>(new FakeUdpFlow());
        public Func<IPEndPoint, IPAddress, CancellationToken, ValueTask<IEntryIcmpFlow>> IcmpFactory { get; set; } =
            static (_, _, _) => ValueTask.FromResult<IEntryIcmpFlow>(new FakeIcmpFlow());
        public int TcpCalls => Volatile.Read(ref _tcpCalls);

        public (IPEndPoint Source, IPEndPoint Destination)[] UdpCalls
        {
            get
            {
                lock (_lock) return [.. _udpCalls];
            }
        }

        public (IPEndPoint Source, IPAddress Destination)[] IcmpCalls
        {
            get
            {
                lock (_lock) return [.. _icmpCalls];
            }
        }

        public ValueTask<IEntryTcpFlow> DispatchTunTcpAsync(
            IPEndPoint source, IPEndPoint destination, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _tcpCalls);
            return ValueTask.FromException<IEntryTcpFlow>(new InvalidOperationException("TCP dispatch must not be reached by the TUN engine."));
        }

        public ValueTask<IEntryUdpFlow> DispatchTunUdpAsync(
            IPEndPoint source, IPEndPoint destination, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            lock (_lock) _udpCalls.Add((source, destination));
            return UdpFactory(source, destination, cancellationToken);
        }

        public ValueTask<IEntryIcmpFlow> DispatchTunIcmpAsync(
            IPEndPoint source, IPAddress destination, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            lock (_lock) _icmpCalls.Add((source, destination));
            return IcmpFactory(source, destination, cancellationToken);
        }
    }

    private static class Packets
    {
        public static byte[] BuildUdpPayload(
            IPAddress source, int sourcePort, IPAddress destination, int destinationPort,
            ReadOnlySpan<byte> payload, bool includeChecksum = true)
        {
            byte[] udp = new byte[8 + payload.Length];
            BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(0, 2), (ushort)sourcePort);
            BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(2, 2), (ushort)destinationPort);
            BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(4, 2), (ushort)udp.Length);
            payload.CopyTo(udp.AsSpan(8));
            if (includeChecksum)
            {
                ushort checksum = TransportChecksum(source, destination, 17, udp);
                if (checksum == 0) checksum = 0xFFFF;
                BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(6, 2), checksum);
            }
            return udp;
        }

        public static byte[] BuildIpv4Udp(
            IPAddress source, int sourcePort, IPAddress destination, int destinationPort,
            ReadOnlySpan<byte> payload, bool includeChecksum = true) =>
            BuildIpv4(17, source, destination, BuildUdpPayload(
                source, sourcePort, destination, destinationPort, payload, includeChecksum));

        public static byte[] BuildIpv6Udp(
            IPAddress source, int sourcePort, IPAddress destination, int destinationPort,
            ReadOnlySpan<byte> payload, bool includeChecksum = true) =>
            BuildIpv6(17, source, destination, BuildUdpPayload(
                source, sourcePort, destination, destinationPort, payload, includeChecksum));

        public static byte[] BuildIpv4IcmpEcho(
            IPAddress source, IPAddress destination, int identifier, int sequence, ReadOnlySpan<byte> payload)
        {
            byte[] icmp = new byte[8 + payload.Length];
            icmp[0] = 8;
            BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(4, 2), (ushort)identifier);
            BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(6, 2), (ushort)sequence);
            payload.CopyTo(icmp.AsSpan(8));
            BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(2, 2), Checksum(icmp));
            return BuildIpv4(1, source, destination, icmp);
        }

        public static byte[] BuildIpv6IcmpEcho(
            IPAddress source, IPAddress destination, int identifier, int sequence, ReadOnlySpan<byte> payload)
        {
            byte[] icmp = new byte[8 + payload.Length];
            icmp[0] = 128;
            BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(4, 2), (ushort)identifier);
            BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(6, 2), (ushort)sequence);
            payload.CopyTo(icmp.AsSpan(8));
            BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(2, 2), TransportChecksum(source, destination, 58, icmp));
            return BuildIpv6(58, source, destination, icmp);
        }

        public static byte[] BuildIpv4(byte protocol, IPAddress source, IPAddress destination, ReadOnlySpan<byte> payload)
        {
            byte[] packet = new byte[20 + payload.Length];
            packet[0] = 0x45;
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), (ushort)packet.Length);
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(6, 2), 0x4000);
            packet[8] = 64;
            packet[9] = protocol;
            source.GetAddressBytes().CopyTo(packet, 12);
            destination.GetAddressBytes().CopyTo(packet, 16);
            payload.CopyTo(packet.AsSpan(20));
            RecomputeIpv4HeaderChecksum(packet);
            return packet;
        }

        public static byte[] BuildIpv6(byte nextHeader, IPAddress source, IPAddress destination, ReadOnlySpan<byte> payload)
        {
            byte[] packet = new byte[40 + payload.Length];
            packet[0] = 0x60;
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), (ushort)payload.Length);
            packet[6] = nextHeader;
            packet[7] = 64;
            source.GetAddressBytes().CopyTo(packet, 8);
            destination.GetAddressBytes().CopyTo(packet, 24);
            payload.CopyTo(packet.AsSpan(40));
            return packet;
        }

        public static void RecomputeIpv4HeaderChecksum(byte[] packet)
        {
            packet[10] = 0;
            packet[11] = 0;
            BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10, 2), Checksum(packet.AsSpan(0, 20)));
        }

        public static void AssertIpv4Udp(
            ReadOnlySpan<byte> packet, IPAddress source, int sourcePort, IPAddress destination, int destinationPort,
            ReadOnlySpan<byte> payload, byte expectedTtl)
        {
            AssertIpv4Header(packet, 17, 20 + 8 + payload.Length, source, destination, expectedTtl);
            ReadOnlySpan<byte> udp = packet.Slice(20);
            Assert.Equal((ushort)sourcePort, BinaryPrimitives.ReadUInt16BigEndian(udp.Slice(0, 2)));
            Assert.Equal((ushort)destinationPort, BinaryPrimitives.ReadUInt16BigEndian(udp.Slice(2, 2)));
            Assert.Equal((ushort)udp.Length, BinaryPrimitives.ReadUInt16BigEndian(udp.Slice(4, 2)));
            Assert.NotEqual((ushort)0, BinaryPrimitives.ReadUInt16BigEndian(udp.Slice(6, 2)));
            Assert.Equal(0, TransportChecksum(source, destination, 17, udp));
            Assert.Equal(payload.ToArray(), udp.Slice(8).ToArray());
        }

        public static void AssertIpv6Udp(
            ReadOnlySpan<byte> packet, IPAddress source, int sourcePort, IPAddress destination, int destinationPort,
            ReadOnlySpan<byte> payload, byte expectedHopLimit)
        {
            AssertIpv6Header(packet, 17, 8 + payload.Length, source, destination, expectedHopLimit);
            ReadOnlySpan<byte> udp = packet.Slice(40);
            Assert.Equal((ushort)sourcePort, BinaryPrimitives.ReadUInt16BigEndian(udp.Slice(0, 2)));
            Assert.Equal((ushort)destinationPort, BinaryPrimitives.ReadUInt16BigEndian(udp.Slice(2, 2)));
            Assert.Equal((ushort)udp.Length, BinaryPrimitives.ReadUInt16BigEndian(udp.Slice(4, 2)));
            Assert.NotEqual((ushort)0, BinaryPrimitives.ReadUInt16BigEndian(udp.Slice(6, 2)));
            Assert.Equal(0, TransportChecksum(source, destination, 17, udp));
            Assert.Equal(payload.ToArray(), udp.Slice(8).ToArray());
        }

        public static void AssertIpv4IcmpEchoReply(
            ReadOnlySpan<byte> packet, IPAddress source, IPAddress destination, int identifier, int sequence,
            ReadOnlySpan<byte> payload, byte expectedTtl)
        {
            AssertIpv4Header(packet, 1, 20 + 8 + payload.Length, source, destination, expectedTtl);
            ReadOnlySpan<byte> icmp = packet.Slice(20);
            Assert.Equal((byte)0, icmp[0]);
            Assert.Equal((byte)0, icmp[1]);
            Assert.Equal(0, Checksum(icmp));
            Assert.Equal((ushort)identifier, BinaryPrimitives.ReadUInt16BigEndian(icmp.Slice(4, 2)));
            Assert.Equal((ushort)sequence, BinaryPrimitives.ReadUInt16BigEndian(icmp.Slice(6, 2)));
            Assert.Equal(payload.ToArray(), icmp.Slice(8).ToArray());
        }

        public static void AssertIpv6IcmpEchoReply(
            ReadOnlySpan<byte> packet, IPAddress source, IPAddress destination, int identifier, int sequence,
            ReadOnlySpan<byte> payload, byte expectedHopLimit)
        {
            AssertIpv6Header(packet, 58, 8 + payload.Length, source, destination, expectedHopLimit);
            ReadOnlySpan<byte> icmp = packet.Slice(40);
            Assert.Equal((byte)129, icmp[0]);
            Assert.Equal((byte)0, icmp[1]);
            Assert.NotEqual((ushort)0, BinaryPrimitives.ReadUInt16BigEndian(icmp.Slice(2, 2)));
            Assert.Equal(0, TransportChecksum(source, destination, 58, icmp));
            Assert.Equal((ushort)identifier, BinaryPrimitives.ReadUInt16BigEndian(icmp.Slice(4, 2)));
            Assert.Equal((ushort)sequence, BinaryPrimitives.ReadUInt16BigEndian(icmp.Slice(6, 2)));
            Assert.Equal(payload.ToArray(), icmp.Slice(8).ToArray());
        }

        private static void AssertIpv4Header(
            ReadOnlySpan<byte> packet, byte protocol, int expectedTotalLength,
            IPAddress source, IPAddress destination, byte expectedTtl)
        {
            Assert.Equal(expectedTotalLength, packet.Length);
            Assert.Equal((byte)4, (byte)(packet[0] >> 4));
            Assert.Equal((byte)5, (byte)(packet[0] & 0x0F));
            Assert.Equal((ushort)packet.Length, BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(2, 2)));
            Assert.Equal((ushort)0, BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(6, 2)) & 0x3FFF);
            Assert.Equal(expectedTtl, packet[8]);
            Assert.Equal(protocol, packet[9]);
            Assert.Equal(0, Checksum(packet.Slice(0, 20)));
            Assert.Equal(source.GetAddressBytes(), packet.Slice(12, 4).ToArray());
            Assert.Equal(destination.GetAddressBytes(), packet.Slice(16, 4).ToArray());
        }

        private static void AssertIpv6Header(
            ReadOnlySpan<byte> packet, byte nextHeader, int expectedPayloadLength,
            IPAddress source, IPAddress destination, byte expectedHopLimit)
        {
            Assert.Equal(40 + expectedPayloadLength, packet.Length);
            Assert.Equal((byte)6, (byte)(packet[0] >> 4));
            Assert.Equal((ushort)expectedPayloadLength, BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(4, 2)));
            Assert.Equal(nextHeader, packet[6]);
            Assert.Equal(expectedHopLimit, packet[7]);
            Assert.Equal(source.GetAddressBytes(), packet.Slice(8, 16).ToArray());
            Assert.Equal(destination.GetAddressBytes(), packet.Slice(24, 16).ToArray());
        }

        public static ushort Checksum(ReadOnlySpan<byte> data)
        {
            uint sum = AddWords(0, data);
            while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
            return (ushort)~sum;
        }

        public static ushort TransportChecksum(
            IPAddress source, IPAddress destination, byte nextHeader, ReadOnlySpan<byte> data)
        {
            Span<byte> header = stackalloc byte[40];
            int headerLength = 0;
            source.GetAddressBytes().CopyTo(header);
            headerLength += source.GetAddressBytes().Length;
            destination.GetAddressBytes().CopyTo(header.Slice(headerLength));
            headerLength += destination.GetAddressBytes().Length;
            if (source.AddressFamily == AddressFamily.InterNetwork)
            {
                header[headerLength++] = 0;
                header[headerLength++] = nextHeader;
                BinaryPrimitives.WriteUInt16BigEndian(header.Slice(headerLength, 2), (ushort)data.Length);
                headerLength += 2;
            }
            else
            {
                BinaryPrimitives.WriteUInt32BigEndian(header.Slice(headerLength, 4), (uint)data.Length);
                headerLength += 4;
                header[headerLength++] = 0;
                header[headerLength++] = 0;
                header[headerLength++] = 0;
                header[headerLength++] = nextHeader;
            }
            uint sum = AddWords(0, header.Slice(0, headerLength));
            sum = AddWords(sum, data);
            while ((sum >> 16) != 0) sum = (sum & 0xFFFF) + (sum >> 16);
            return (ushort)~sum;
        }

        private static uint AddWords(uint sum, ReadOnlySpan<byte> data)
        {
            int index = 0;
            for (; index + 1 < data.Length; index += 2)
                sum += (uint)((data[index] << 8) | data[index + 1]);
            if (index < data.Length) sum += (uint)(data[index] << 8);
            return sum;
        }
    }
}
