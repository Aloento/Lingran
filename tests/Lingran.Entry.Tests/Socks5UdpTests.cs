using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Lingran.Entry.Tests;

public sealed class Socks5UdpTests
{
    [Fact]
    public async Task Udp_associate_preserves_destination_and_relays_datagrams_with_original_header()
    {
        var flow = new ChannelUdpFlow();
        var dispatcher = new TestDispatcher
        {
            OnUdp = (_, _) => ValueTask.FromResult<IEntryUdpFlow?>(flow),
        };
        await using var harness = await EntryTestHarness.StartAsync(dispatcher: dispatcher);
        using UdpAssociation association = await AssociateAsync(harness);

        IPEndPoint relay = association.Relay;
        Assert.Equal(IPAddress.Loopback, relay.Address);
        Assert.NotEqual(0, relay.Port);

        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        IPEndPoint clientEndPoint = (IPEndPoint)udp.Client.LocalEndPoint!;
        byte[] payload = Encoding.ASCII.GetBytes("first udp payload");
        byte[] packet = BuildDatagram(EntryTargetKind.Domain, "Udp.Example.Test.", 5353, payload);
        await udp.SendAsync(packet, packet.Length, relay);

        byte[] receivedByFlow = await TestIo.ReadBytesFromChannelAsync(flow.Sent, payload.Length);
        Assert.Equal(payload, receivedByFlow);

        EntryFlowRequest request = Assert.Single(dispatcher.UdpRequests);
        Assert.Equal(EntryProtocol.Socks5UdpAssociate, request.Protocol);
        Assert.Equal(EntryTransportProtocol.Udp, request.Transport);
        Assert.Equal(EntryTargetKind.Domain, request.TargetKind);
        Assert.Equal("Udp.Example.Test.", request.Host);
        Assert.Null(request.DestinationAddress);
        Assert.Equal(5353, request.DestinationPort);
        Assert.Equal(clientEndPoint, request.SourceEndPoint);
        Assert.Equal(harness.Server.BoundEndPoint, request.ListenerEndPoint);
        Assert.Equal(0, dispatcher.TcpCallCount);
        Assert.Equal(1, dispatcher.UdpCallCount);

        byte[] answer = Encoding.ASCII.GetBytes("server reply");
        Assert.True(flow.Responses.TryWrite(answer));
        using var timeout = TestTimeout.Create();
        UdpReceiveResult response = await udp.ReceiveAsync(timeout.Token);
        Assert.Equal(relay, response.RemoteEndPoint);
        Assert.Equal(BuildDatagram(EntryTargetKind.Domain, "Udp.Example.Test.", 5353, answer), response.Buffer);

        association.Tcp.Close();
        await TestWait.UntilAsync(() => flow.DisposeCount == 1);
    }

    [Fact]
    public async Task Repeated_destination_reuses_the_flow_and_excess_destinations_are_dropped()
    {
        var firstFlow = new ChannelUdpFlow();
        var secondFlow = new ChannelUdpFlow();
        var unusedFlow = new ChannelUdpFlow();
        var available = new Queue<ChannelUdpFlow>([firstFlow, secondFlow, unusedFlow]);
        var dispatcher = new TestDispatcher
        {
            OnUdp = (_, _) =>
            {
                if (available.Count == 0)
                    throw new InvalidOperationException("The association dispatched an extra UDP flow.");
                return ValueTask.FromResult<IEntryUdpFlow?>(available.Dequeue());
            },
        };
        var options = new EntryServerOptions
        {
            ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            MaxUdpFlowsPerAssociation = 2,
        };
        await using var harness = await EntryTestHarness.StartAsync(options, dispatcher);
        using UdpAssociation association = await AssociateAsync(harness);
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        IPEndPoint relay = association.Relay;

        byte[] firstPayload = Encoding.ASCII.GetBytes("first destination, first datagram");
        byte[] firstAgain = Encoding.ASCII.GetBytes("first destination, second datagram");
        await udp.SendAsync(BuildDatagram(EntryTargetKind.IPv4, "192.0.2.10", 53, firstPayload), relay);
        Assert.Equal(firstPayload, await TestIo.ReadBytesFromChannelAsync(firstFlow.Sent, firstPayload.Length));
        await udp.SendAsync(BuildDatagram(EntryTargetKind.IPv4, "192.0.2.10", 53, firstAgain), relay);
        Assert.Equal(firstAgain, await TestIo.ReadBytesFromChannelAsync(firstFlow.Sent, firstAgain.Length));
        Assert.Equal(1, dispatcher.UdpCallCount);

        byte[] secondPayload = Encoding.ASCII.GetBytes("second destination");
        byte[] secondDatagram = BuildDatagram(EntryTargetKind.Domain, "Second.Example.Test.", 5353, secondPayload);
        await udp.SendAsync(secondDatagram, relay);
        Assert.Equal(secondPayload, await TestIo.ReadBytesFromChannelAsync(secondFlow.Sent, secondPayload.Length));
        Assert.Equal(2, dispatcher.UdpCallCount);
        Assert.Equal("Second.Example.Test.", dispatcher.UdpRequests.ElementAt(1).Host);

        // The third destination exceeds the limit and is dropped. A later datagram for the
        // first destination still uses its existing flow, proving the earlier item was handled.
        byte[] droppedPayload = Encoding.ASCII.GetBytes("third destination");
        byte[] sentinel = Encoding.ASCII.GetBytes("later datagram for the first destination");
        await udp.SendAsync(BuildDatagram(EntryTargetKind.IPv4, "192.0.2.20", 53, droppedPayload), relay);
        await udp.SendAsync(BuildDatagram(EntryTargetKind.IPv4, "192.0.2.10", 53, sentinel), relay);
        Assert.Equal(sentinel, await TestIo.ReadBytesFromChannelAsync(firstFlow.Sent, sentinel.Length));
        Assert.Equal(2, dispatcher.UdpCallCount);
        Assert.False(unusedFlow.Sent.TryRead(out _));
        Assert.False(secondFlow.Sent.TryRead(out _));

        association.Tcp.Close();
        await TestWait.UntilAsync(() => firstFlow.DisposeCount == 1 && secondFlow.DisposeCount == 1);
    }

    [Fact]
    public async Task First_valid_datagram_pins_the_client_endpoint_for_responses()
    {
        var flow = new ChannelUdpFlow();
        var dispatcher = new TestDispatcher
        {
            OnUdp = (_, _) => ValueTask.FromResult<IEntryUdpFlow?>(flow),
        };
        await using var harness = await EntryTestHarness.StartAsync(dispatcher: dispatcher);
        using UdpAssociation association = await AssociateAsync(harness);
        using var first = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var second = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        IPEndPoint relay = association.Relay;

        byte[] accepted = Encoding.ASCII.GetBytes("datagram from the pinned endpoint");
        await first.SendAsync(BuildDatagram(EntryTargetKind.IPv4, "192.0.2.10", 53, accepted), relay);
        Assert.Equal(accepted, await TestIo.ReadBytesFromChannelAsync(flow.Sent, accepted.Length));

        byte[] spoofed = Encoding.ASCII.GetBytes("datagram from another local port");
        await second.SendAsync(BuildDatagram(EntryTargetKind.IPv4, "192.0.2.10", 53, spoofed), relay);
        byte[] followup = Encoding.ASCII.GetBytes("datagram after the rejected source");
        await first.SendAsync(BuildDatagram(EntryTargetKind.IPv4, "192.0.2.10", 53, followup), relay);
        Assert.Equal(followup, await TestIo.ReadBytesFromChannelAsync(flow.Sent, followup.Length));
        Assert.Equal(1, dispatcher.UdpCallCount);
        Assert.False(flow.Sent.TryRead(out _));

        byte[] answer = Encoding.ASCII.GetBytes("reply only to the pinned endpoint");
        Assert.True(flow.Responses.TryWrite(answer));
        using var timeout = TestTimeout.Create();
        UdpReceiveResult received = await first.ReceiveAsync(timeout.Token);
        Assert.Equal(relay, received.RemoteEndPoint);
        Assert.Equal(BuildDatagram(EntryTargetKind.IPv4, "192.0.2.10", 53, answer), received.Buffer);
        Assert.True(await TestIo.HasNoUdpDatagramAsync(second));

        association.Tcp.Close();
        await TestWait.UntilAsync(() => flow.DisposeCount == 1);
    }

    [Fact]
    public async Task Requested_client_port_is_enforced_for_datagram_sources()
    {
        var flow = new ChannelUdpFlow();
        var dispatcher = new TestDispatcher
        {
            OnUdp = (_, _) => ValueTask.FromResult<IEntryUdpFlow?>(flow),
        };
        await using var harness = await EntryTestHarness.StartAsync(dispatcher: dispatcher);
        using var allowed = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var other = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        IPEndPoint allowedEndPoint = (IPEndPoint)allowed.Client.LocalEndPoint!;
        using UdpAssociation association = await AssociateAsync(
            harness, EntryTargetKind.IPv4, "127.0.0.1", allowedEndPoint.Port);
        IPEndPoint relay = association.Relay;

        byte[] ignored = Encoding.ASCII.GetBytes("wrong source port");
        await other.SendAsync(BuildDatagram(EntryTargetKind.IPv4, "192.0.2.10", 53, ignored), relay);
        byte[] accepted = Encoding.ASCII.GetBytes("allowed source port");
        await allowed.SendAsync(BuildDatagram(EntryTargetKind.IPv4, "192.0.2.10", 53, accepted), relay);
        Assert.Equal(accepted, await TestIo.ReadBytesFromChannelAsync(flow.Sent, accepted.Length));
        Assert.False(flow.Sent.TryRead(out _));
        Assert.Equal(1, dispatcher.UdpCallCount);
        EntryFlowRequest request = Assert.Single(dispatcher.UdpRequests);
        Assert.Equal(allowedEndPoint, request.SourceEndPoint);
        Assert.Equal(0, dispatcher.TcpCallCount);
        Assert.True(await TestIo.HasNoUdpDatagramAsync(other));

        association.Tcp.Close();
        await TestWait.UntilAsync(() => flow.DisposeCount == 1);
    }

    [Theory]
    [InlineData(EntryTargetKind.Domain, "hint.example.test", 0, (byte)8)]
    [InlineData(EntryTargetKind.IPv4, "192.0.2.55", 53, (byte)2)]
    public async Task Invalid_udp_associate_hints_are_rejected_without_dispatch(
        EntryTargetKind kind, string host, int port, byte expectedReply)
    {
        var dispatcher = new TestDispatcher
        {
            OnUdp = (_, _) => throw new InvalidOperationException("An invalid hint reached the dispatcher."),
        };
        await using var harness = await EntryTestHarness.StartAsync(dispatcher: dispatcher);
        using TcpClient client = await TestIo.ConnectAsync(harness.Server);
        NetworkStream stream = client.GetStream();
        Assert.Equal(new byte[] { 5, 0 }, await Socks5TestWire.NegotiateNoAuthAsync(stream));
        await TestIo.WriteAsync(stream, Socks5TestWire.BuildRequest(3, kind, host, port));
        Socks5Reply reply = await Socks5TestWire.ReadReplyAsync(stream);
        Assert.Equal(expectedReply, reply.Reply);
        Assert.True(await TestIo.WaitForCloseAsync(stream));
        Assert.Equal(0, dispatcher.UdpCallCount);
        Assert.Equal(0, dispatcher.TcpCallCount);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Failed_or_missing_udp_dispatch_is_remembered_and_consumes_a_flow_slot(bool returnNull)
    {
        int attempts = 0;
        var dispatcher = new TestDispatcher
        {
            OnUdp = (_, _) =>
            {
                Interlocked.Increment(ref attempts);
                if (returnNull)
                    return ValueTask.FromResult<IEntryUdpFlow?>(null);
                return ValueTask.FromException<IEntryUdpFlow?>(new EntryFlowDispatchException(EntryFlowFailure.Denied));
            },
        };
        var options = new EntryServerOptions
        {
            ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            MaxUdpFlowsPerAssociation = 1,
        };
        await using var harness = await EntryTestHarness.StartAsync(options, dispatcher);
        using UdpAssociation association = await AssociateAsync(harness);
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        IPEndPoint relay = association.Relay;

        byte[] payload = Encoding.ASCII.GetBytes("first attempt");
        byte[] packet = BuildDatagram(EntryTargetKind.IPv4, "192.0.2.10", 53, payload);
        await udp.SendAsync(packet, relay);
        await TestWait.UntilAsync(() => Volatile.Read(ref attempts) == 1);
        await udp.SendAsync(packet, relay);
        await udp.SendAsync(BuildDatagram(EntryTargetKind.IPv4, "192.0.2.20", 53, payload), relay);
        await Task.Delay(200);
        Assert.Equal(1, Volatile.Read(ref attempts));
        Assert.Equal(1, dispatcher.UdpCallCount);
        EntryFlowRequest request = Assert.Single(dispatcher.UdpRequests);
        Assert.Equal("192.0.2.10", request.Host);

        association.Tcp.Close();
        await TestWait.UntilAsync(() => harness.Server.ActiveConnections == 0);
    }

    [Fact]
    public async Task Closing_the_control_connection_disposes_udp_flows_and_ends_the_association()
    {
        var flow = new ChannelUdpFlow();
        var dispatcher = new TestDispatcher
        {
            OnUdp = (_, _) => ValueTask.FromResult<IEntryUdpFlow?>(flow),
        };
        await using var harness = await EntryTestHarness.StartAsync(dispatcher: dispatcher);
        using UdpAssociation association = await AssociateAsync(harness);
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        IPEndPoint relay = association.Relay;

        byte[] payload = Encoding.ASCII.GetBytes("before the control connection closes");
        await udp.SendAsync(BuildDatagram(EntryTargetKind.IPv4, "192.0.2.10", 53, payload), relay);
        Assert.Equal(payload, await TestIo.ReadBytesFromChannelAsync(flow.Sent, payload.Length));
        Assert.Equal(1, dispatcher.UdpCallCount);

        association.Tcp.Close();
        await TestWait.UntilAsync(() => flow.DisposeCount == 1);
        try
        {
            await udp.SendAsync(BuildDatagram(EntryTargetKind.IPv4, "192.0.2.10", 53, payload), relay);
        }
        catch (SocketException)
        {
        }

        await Task.Delay(150);
        Assert.Equal(1, dispatcher.UdpCallCount);
        Assert.True(await TestIo.HasNoUdpDatagramAsync(udp));
    }

    [Fact]
    public async Task Malformed_udp_datagrams_are_dropped_without_dispatch()
    {
        var flow = new ChannelUdpFlow();
        var dispatcher = new TestDispatcher
        {
            OnUdp = (_, _) => ValueTask.FromResult<IEntryUdpFlow?>(flow),
        };
        await using var harness = await EntryTestHarness.StartAsync(dispatcher: dispatcher);
        using UdpAssociation association = await AssociateAsync(harness);
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        IPEndPoint relay = association.Relay;

        byte[] valid = BuildDatagram(EntryTargetKind.IPv4, "192.0.2.10", 53, Encoding.ASCII.GetBytes("sentinel"));
        byte[] wrongReserved = (byte[])valid.Clone();
        wrongReserved[0] = 1;
        byte[] fragmented = (byte[])valid.Clone();
        fragmented[2] = 1;
        byte[] unknownType = (byte[])valid.Clone();
        unknownType[3] = 9;
        byte[] zeroPort = (byte[])valid.Clone();
        zeroPort[8] = 0;
        zeroPort[9] = 0;
        byte[] truncated = valid[..7];
        byte[][] malformed = [wrongReserved, fragmented, unknownType, zeroPort, truncated];
        foreach (byte[] datagram in malformed)
            await udp.SendAsync(datagram, relay);

        byte[] sentinelPayload = Encoding.ASCII.GetBytes("only this payload reaches the dispatcher");
        await udp.SendAsync(BuildDatagram(EntryTargetKind.IPv4, "192.0.2.10", 53, sentinelPayload), relay);
        Assert.Equal(sentinelPayload, await TestIo.ReadBytesFromChannelAsync(flow.Sent, sentinelPayload.Length));
        await Task.Delay(100);
        Assert.False(flow.Sent.TryRead(out _));
        Assert.Equal(1, dispatcher.UdpCallCount);
        EntryFlowRequest request = Assert.Single(dispatcher.UdpRequests);
        Assert.Equal("192.0.2.10", request.Host);
        Assert.Equal(53, request.DestinationPort);

        association.Tcp.Close();
        await TestWait.UntilAsync(() => flow.DisposeCount == 1);
    }

    [Fact]
    public async Task Oversized_inbound_datagrams_are_dropped_and_oversized_responses_retire_the_flow()
    {
        var flow = new ChannelUdpFlow();
        var dispatcher = new TestDispatcher
        {
            OnUdp = (_, _) => ValueTask.FromResult<IEntryUdpFlow?>(flow),
        };
        var options = new EntryServerOptions
        {
            ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            MaxUdpDatagramBytes = 512,
        };
        await using var harness = await EntryTestHarness.StartAsync(options, dispatcher);
        using UdpAssociation association = await AssociateAsync(harness);
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        IPEndPoint relay = association.Relay;

        byte[] initial = Encoding.ASCII.GetBytes("initial");
        await udp.SendAsync(BuildDatagram(EntryTargetKind.IPv4, "192.0.2.10", 53, initial), relay);
        Assert.Equal(initial, await TestIo.ReadBytesFromChannelAsync(flow.Sent, initial.Length));

        // 10 bytes of IPv4 UDP header plus 503 payload bytes exceed the 512-byte datagram limit.
        byte[] oversizedInput = BuildDatagram(EntryTargetKind.IPv4, "192.0.2.10", 53, new byte[503]);
        Assert.Equal(513, oversizedInput.Length);
        await udp.SendAsync(oversizedInput, relay);
        byte[] sentinel = Encoding.ASCII.GetBytes("after the oversized datagram");
        await udp.SendAsync(BuildDatagram(EntryTargetKind.IPv4, "192.0.2.10", 53, sentinel), relay);
        Assert.Equal(sentinel, await TestIo.ReadBytesFromChannelAsync(flow.Sent, sentinel.Length));
        Assert.False(flow.Sent.TryRead(out _));
        Assert.Equal(1, dispatcher.UdpCallCount);

        // A response whose header and payload exceed the limit is not sent and retires the flow.
        Assert.True(flow.Responses.TryWrite(new byte[503]));
        Assert.True(await TestIo.HasNoUdpDatagramAsync(udp, 300));
        await udp.SendAsync(BuildDatagram(EntryTargetKind.IPv4, "192.0.2.10", 53, sentinel), relay);
        await Task.Delay(150);
        Assert.Equal(1, dispatcher.UdpCallCount);
        Assert.False(flow.Sent.TryRead(out _));

        association.Tcp.Close();
        await TestWait.UntilAsync(() => flow.DisposeCount == 1);
    }

    private static async Task<UdpAssociation> AssociateAsync(
        EntryTestHarness harness,
        EntryTargetKind hintKind = EntryTargetKind.IPv4,
        string hintHost = "0.0.0.0",
        int hintPort = 0)
    {
        TcpClient client = await TestIo.ConnectAsync(harness.Server);
        NetworkStream stream = client.GetStream();
        Assert.Equal(new byte[] { 5, 0 }, await Socks5TestWire.NegotiateNoAuthAsync(stream));
        await TestIo.WriteAsync(stream, Socks5TestWire.BuildRequest(3, hintKind, hintHost, hintPort));
        Socks5Reply reply = await Socks5TestWire.ReadReplyAsync(stream);
        Assert.Equal((byte)0, reply.Reply);
        Assert.NotEqual((byte)3, reply.AddressType);
        IPEndPoint relay = Socks5TestWire.ToEndPoint(reply);
        return new UdpAssociation(client, stream, relay);
    }

    [Fact]
    public async Task Alternating_ipv4_destination_headers_route_to_their_own_flows()
    {
        var flowA = new ChannelUdpFlow();
        var flowB = new ChannelUdpFlow();
        var available = new Queue<ChannelUdpFlow>([flowA, flowB]);
        var dispatcher = new TestDispatcher
        {
            OnUdp = (_, _) => ValueTask.FromResult<IEntryUdpFlow?>(available.Dequeue()),
        };
        await using var harness = await EntryTestHarness.StartAsync(dispatcher: dispatcher);
        using UdpAssociation association = await AssociateAsync(harness);
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        IPEndPoint relay = association.Relay;

        byte[] payloadA1 = Encoding.ASCII.GetBytes("A1");
        byte[] payloadB1 = Encoding.ASCII.GetBytes("B1");
        byte[] payloadA2 = Encoding.ASCII.GetBytes("A2");
        byte[] payloadB2 = Encoding.ASCII.GetBytes("B2");
        await udp.SendAsync(BuildDatagram(EntryTargetKind.IPv4, "192.0.2.10", 53, payloadA1), relay);
        Assert.Equal(payloadA1, await TestIo.ReadBytesFromChannelAsync(flowA.Sent, payloadA1.Length));
        await udp.SendAsync(BuildDatagram(EntryTargetKind.IPv4, "192.0.2.10", 5353, payloadB1), relay);
        Assert.Equal(payloadB1, await TestIo.ReadBytesFromChannelAsync(flowB.Sent, payloadB1.Length));
        // Returning to A must miss the last-header cache, reuse the existing A flow, and refresh the cache.
        await udp.SendAsync(BuildDatagram(EntryTargetKind.IPv4, "192.0.2.10", 53, payloadA2), relay);
        Assert.Equal(payloadA2, await TestIo.ReadBytesFromChannelAsync(flowA.Sent, payloadA2.Length));
        await udp.SendAsync(BuildDatagram(EntryTargetKind.IPv4, "192.0.2.10", 5353, payloadB2), relay);
        Assert.Equal(payloadB2, await TestIo.ReadBytesFromChannelAsync(flowB.Sent, payloadB2.Length));
        Assert.Equal(2, dispatcher.UdpCallCount);
        Assert.False(flowA.Sent.TryRead(out _));
        Assert.False(flowB.Sent.TryRead(out _));

        association.Tcp.Close();
        await TestWait.UntilAsync(() => flowA.DisposeCount == 1 && flowB.DisposeCount == 1);
    }

    private static byte[] BuildDatagram(EntryTargetKind kind, string host, int port, ReadOnlySpan<byte> payload)
    {
        var packet = new List<byte> { 0, 0, 0 };
        switch (kind)
        {
            case EntryTargetKind.Domain:
                byte[] name = Encoding.UTF8.GetBytes(host);
                packet.Add(3);
                packet.Add((byte)name.Length);
                packet.AddRange(name);
                break;
            case EntryTargetKind.IPv4:
                packet.Add(1);
                packet.AddRange(IPAddress.Parse(host).GetAddressBytes());
                break;
            case EntryTargetKind.IPv6:
                packet.Add(4);
                packet.AddRange(IPAddress.Parse(host).GetAddressBytes());
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(kind));
        }

        packet.Add((byte)(port >> 8));
        packet.Add((byte)port);
        packet.AddRange(payload.ToArray());
        return [.. packet];
    }

    private sealed record UdpAssociation(TcpClient Tcp, NetworkStream Stream, IPEndPoint Relay) : IDisposable
    {
        public void Dispose() => Tcp.Dispose();
    }
}
