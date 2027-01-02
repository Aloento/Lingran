using System.Buffers.Binary;

namespace Lingran.Client.Net.Tests;

public class IcmpPipelineTests
{
    private sealed class Harness : IAsyncDisposable
    {
        public readonly FakeTunDevice Device = new();
        public readonly FakeRouter Router = new();
        public readonly FakeDatagramTransport Direct = new();
        public readonly FakeDatagramTransport Proxy = new();
        public readonly FakeDnsInterceptor Dns = new();
        public readonly TestTcpTerminator Tcp = new();
        public readonly FakeIcmpEchoTransport Icmp = new();
        public readonly FakeClock Clock = new();
        public readonly TunPipeline Pipeline;
        private readonly CancellationTokenSource _cts = new();
        private Task _run = Task.CompletedTask;

        public Harness(TunPipelineOptions? options = null, bool withIcmp = true, bool withDirect = true, bool withProxy = true, bool withTcp = true, bool withDns = false)
        {
            Pipeline = new TunPipeline(
                Device,
                Router,
                options,
                withDns ? Dns : null,
                withDirect ? Direct : null,
                withProxy ? Proxy : null,
                withTcp ? Tcp : null,
                Clock,
                withIcmp ? Icmp : null);
        }

        public Task RunAsync()
        {
            _run = Pipeline.RunAsync(_cts.Token).AsTask();
            return _run;
        }

        public async Task StopAsync()
        {
            _cts.Cancel();
            await _run.WaitAsync(TimeSpan.FromSeconds(5));
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            try { await _run.WaitAsync(TimeSpan.FromSeconds(5)); } catch (TimeoutException) { }
            await Pipeline.DisposeAsync();
            _cts.Dispose();
        }
    }

    private sealed class LegacyDatagramTransport : IDatagramTransport
    {
        private readonly object _gate = new();
        private readonly List<(int LocalPort, DatagramEndpoint Remote, byte[] Payload)> _sent = new();

        public (int LocalPort, DatagramEndpoint Remote, byte[] Payload)[] Sent
        {
            get { lock (_gate) return _sent.ToArray(); }
        }

        public ValueTask SendAsync(int localPort, DatagramEndpoint remote, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
        {
            lock (_gate) _sent.Add((localPort, remote, payload.ToArray()));
            return ValueTask.CompletedTask;
        }

        public ValueTask<UpstreamDatagram?> ReceiveAsync(CancellationToken cancellationToken = default)
            => ValueTask.FromResult<UpstreamDatagram?>(null);

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private static byte[] EchoRequest(IpVersion version, ushort identifier = 0x1234, ushort sequence = 0x0007, ReadOnlySpan<byte> payload = default)
        => version == IpVersion.IPv4
            ? IpPacketWriter.BuildIcmpEchoRequest(version, Packets.ClientA, Packets.Server, identifier, sequence, payload)
            : IpPacketWriter.BuildIcmpEchoRequest(version, Packets.ClientV6, Packets.ServerV6, identifier, sequence, payload);

    private static void CorruptIcmpChecksum(byte[] packet)
    {
        ParsedIpPacket ip = IpPacketCodec.Parse(packet);
        packet[ip.PayloadOffset + 2] ^= 0xFF;
    }

    private static byte[] AddIpv6HopByHopHeader(byte[] ipv6Packet)
    {
        ParsedIpPacket ip = IpPacketCodec.Parse(ipv6Packet);
        byte[] result = new byte[ipv6Packet.Length + 8];
        Buffer.BlockCopy(ipv6Packet, 0, result, 0, 40);
        BinaryPrimitives.WriteUInt16BigEndian(result.AsSpan(4), (ushort)(ip.PayloadLength + 8));
        result[6] = 0; // Hop-by-Hop Options.
        result[40] = ip.Protocol;
        result[41] = 0; // Header Ext Len 0 => eight bytes.
        Buffer.BlockCopy(ipv6Packet, 40, result, 48, ipv6Packet.Length - 40);
        return result;
    }

    [Fact]
    public async Task UdpProxyTransportReceivesExactFlowKeyForIpv4AndIpv6()
    {
        await using var h = new Harness(new TunPipelineOptions { AllowIpv6 = true });
        h.Router.Handler = (_, _) => FlowDecision.Proxy("proxy");
        byte[] v4 = Packets.Udp4(Packets.ClientA, 5000, Packets.Server, Packets.EchoPort, "v4"u8);
        byte[] v6 = Packets.Udp6(Packets.ClientV6, 5001, Packets.ServerV6, Packets.EchoPort, "v6"u8);

        await h.Pipeline.ProcessPacketAsync(v4);
        await h.Pipeline.ProcessPacketAsync(v6);

        SentDatagram[] sent = h.Proxy.Sent;
        Assert.Equal(2, sent.Length);
        Assert.Equal(new FlowKey(AddressFamily.InterNetwork, IpProtocol.Udp, Packets.ClientA, 5000, Packets.Server, Packets.EchoPort), sent[0].Flow);
        Assert.Equal(new FlowKey(AddressFamily.InterNetworkV6, IpProtocol.Udp, Packets.ClientV6, 5001, Packets.ServerV6, Packets.EchoPort), sent[1].Flow);
        Assert.Equal(new DatagramEndpoint(Packets.Server, Packets.EchoPort), sent[0].Remote);
        Assert.Equal(new DatagramEndpoint(Packets.ServerV6, Packets.EchoPort), sent[1].Remote);
        Assert.Equal("v4"u8.ToArray(), sent[0].Payload);
        Assert.Equal("v6"u8.ToArray(), sent[1].Payload);
        Assert.Equal(0, h.Direct.SentCount);
        PipelineSnapshot snap = h.Pipeline.Counters.GetSnapshot();
        Assert.Equal(2, snap.UdpForwarded);
        Assert.Equal(0, snap.Dropped);
    }

    [Fact]
    public async Task LegacyDatagramTransportReceivesEndpointThroughDefaultFlowOverload()
    {
        var device = new FakeTunDevice();
        var router = new FakeRouter { Handler = (_, _) => FlowDecision.Direct() };
        var legacy = new LegacyDatagramTransport();
        await using var pipeline = new TunPipeline(device, router, new TunPipelineOptions { AllowIpv6 = true }, null, legacy);
        byte[] v4 = Packets.Udp4(Packets.ClientA, 5000, Packets.Server, Packets.EchoPort, "legacy4"u8);
        byte[] v6 = Packets.Udp6(Packets.ClientV6, 5001, Packets.ServerV6, Packets.EchoPort, "legacy6"u8);

        await pipeline.ProcessPacketAsync(v4);
        await pipeline.ProcessPacketAsync(v6);

        var sent = legacy.Sent;
        Assert.Equal(2, sent.Length);
        Assert.Equal(new DatagramEndpoint(Packets.Server, Packets.EchoPort), sent[0].Remote);
        Assert.Equal(new DatagramEndpoint(Packets.ServerV6, Packets.EchoPort), sent[1].Remote);
        Assert.Equal("legacy4"u8.ToArray(), sent[0].Payload);
        Assert.Equal("legacy6"u8.ToArray(), sent[1].Payload);
        Assert.InRange(sent[0].LocalPort, 40000, 49999);
        Assert.InRange(sent[1].LocalPort, 40000, 49999);
        Assert.NotEqual(sent[0].LocalPort, sent[1].LocalPort);
        Assert.Equal(2, pipeline.Counters.GetSnapshot().UdpForwarded);
    }

    [Theory]
    [InlineData(IpVersion.IPv4, false)]
    [InlineData(IpVersion.IPv6, true)]
    public async Task IcmpEchoRoundTripsForIpv4AndIpv6(IpVersion version, bool ipv6)
    {
        const byte replySuffix = 0x5A;
        await using var h = new Harness(new TunPipelineOptions { AllowIpv6 = ipv6, ReplyHopLimit = 37 });
        IpAddress source = ipv6 ? Packets.ClientV6 : Packets.ClientA;
        IpAddress destination = ipv6 ? Packets.ServerV6 : Packets.Server;
        byte[] requestPayload = "ping-data-123"u8.ToArray();
        byte[] expectedReplyPayload = requestPayload.Append(replySuffix).ToArray();
        h.Icmp.Handler = (_, payload, _) =>
        {
            byte[] reply = payload.ToArray().Append(replySuffix).ToArray();
            return ValueTask.FromResult<ReadOnlyMemory<byte>?>(reply);
        };
        byte[] request = IpPacketWriter.BuildIcmpEchoRequest(version, source, destination, 0x1234, 0x0007, requestPayload, hopLimit: 55);

        await h.Pipeline.ProcessPacketAsync(request);

        byte[] reply = await h.Device.ReadWrittenAsync();
        ParsedIpPacket ip = IpPacketCodec.Parse(reply);
        ParsedIcmpMessage icmp = IcmpCodec.Parse(reply, ip);
        Assert.Equal(version, ip.Version);
        Assert.Equal(destination, ip.Source);
        Assert.Equal(source, ip.Destination);
        Assert.Equal(version == IpVersion.IPv4 ? IpProtocol.Icmp : IpProtocol.IcmpV6, ip.Protocol);
        Assert.Equal((byte)37, ip.HopLimit);
        Assert.Equal(version == IpVersion.IPv4 ? IcmpCodec.EchoReplyIPv4 : IcmpCodec.EchoReplyIPv6, icmp.Type);
        Assert.Equal((byte)0, icmp.Code);
        Assert.Equal((ushort)0x1234, icmp.Identifier);
        Assert.Equal((ushort)0x0007, icmp.SequenceNumber);
        Assert.Equal(expectedReplyPayload, icmp.GetPayload(reply).ToArray());
        Assert.True(IcmpCodec.VerifyChecksum(ip.AddressFamily, ip.Source, ip.Destination, reply.AsSpan(ip.PayloadOffset, ip.PayloadLength)));
        Assert.Equal((long)reply.Length, h.Pipeline.Counters.GetSnapshot().BytesOut);

        var (flow, payload) = Assert.Single(h.Icmp.Requests);
        Assert.Equal(new FlowKey(ip.AddressFamily, ip.Protocol, source, 0, destination, 0), flow);
        Assert.Equal(requestPayload, payload);
        PipelineSnapshot snap = h.Pipeline.Counters.GetSnapshot();
        Assert.Equal(1, snap.IcmpEchoRequests);
        Assert.Equal(1, snap.IcmpForwarded);
        Assert.Equal(1, snap.IcmpReplied);
        Assert.Equal(0, snap.IcmpEchoDropped);
        Assert.Equal(0, snap.IcmpEchoTimedOut);
        Assert.Equal(0, snap.Icmp);
        Assert.Equal(0, snap.Dropped);
        Assert.Equal(1, snap.PacketsIn);
        Assert.Equal(1, snap.PacketsOut);
        Assert.False(h.Device.TryReadWritten(out _));
    }

    [Fact]
    public async Task IcmpEchoNullAndTimeoutDropWithoutWriteback()
    {
        await using (var nullReply = new Harness())
        {
            nullReply.Icmp.Handler = static (_, _, _) => ValueTask.FromResult<ReadOnlyMemory<byte>?>(null);
            await nullReply.Pipeline.ProcessPacketAsync(EchoRequest(IpVersion.IPv4, payload: "no reply"u8));
            PipelineSnapshot snap = nullReply.Pipeline.Counters.GetSnapshot();
            Assert.Equal(1, snap.IcmpEchoRequests);
            Assert.Equal(1, snap.IcmpForwarded);
            Assert.Equal(0, snap.IcmpReplied);
            Assert.Equal(1, snap.IcmpEchoDropped);
            Assert.Equal(0, snap.IcmpEchoTimedOut);
            Assert.Equal(1, snap.Icmp);
            Assert.Equal(1, snap.Dropped);
            Assert.Equal(0, nullReply.Device.WriteCalls);
            Assert.Equal(0, nullReply.Device.PendingWrites);
        }

        await using (var throwingTimeout = new Harness(new TunPipelineOptions { AllowIpv6 = true, IcmpEchoTimeout = TimeSpan.FromMilliseconds(50) }))
        {
            throwingTimeout.Icmp.Handler = static async (_, _, ct) =>
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, ct).ConfigureAwait(false);
                return (ReadOnlyMemory<byte>?)null;
            };
            await throwingTimeout.Pipeline.ProcessPacketAsync(EchoRequest(IpVersion.IPv6, payload: "slow"u8));
            PipelineSnapshot snap = throwingTimeout.Pipeline.Counters.GetSnapshot();
            Assert.Equal(1, snap.IcmpEchoRequests);
            Assert.Equal(1, snap.IcmpForwarded);
            Assert.Equal(0, snap.IcmpReplied);
            Assert.Equal(1, snap.IcmpEchoDropped);
            Assert.Equal(1, snap.IcmpEchoTimedOut);
            Assert.Equal(1, snap.Icmp);
            Assert.Equal(1, snap.Dropped);
            Assert.Equal(1, throwingTimeout.Icmp.Calls);
            Assert.Equal(0, throwingTimeout.Device.WriteCalls);
            Assert.Equal(0, snap.PacketsOut);
        }

        await using (var swallowingTimeout = new Harness(new TunPipelineOptions { IcmpEchoTimeout = TimeSpan.FromMilliseconds(50) }))
        {
            swallowingTimeout.Icmp.Handler = static async (_, _, ct) =>
            {
                try { await Task.Delay(Timeout.InfiniteTimeSpan, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { }
                return (ReadOnlyMemory<byte>?)null;
            };
            await swallowingTimeout.Pipeline.ProcessPacketAsync(EchoRequest(IpVersion.IPv4, payload: "swallowed"u8));
            PipelineSnapshot snap = swallowingTimeout.Pipeline.Counters.GetSnapshot();
            Assert.Equal(1, snap.IcmpEchoDropped);
            Assert.Equal(1, snap.IcmpEchoTimedOut);
            Assert.Equal(0, snap.IcmpReplied);
            Assert.Equal(0, swallowingTimeout.Device.WriteCalls);
        }
    }

    [Fact]
    public async Task NonEchoIcmpAndInvalidChecksumsAreDroppedAndCounted()
    {
        await using var h = new Harness(new TunPipelineOptions { AllowIpv6 = true });
        byte[] echoReply4 = IpPacketWriter.BuildIcmpEchoReply(IpVersion.IPv4, Packets.Server, Packets.ClientA, 1, 2, "x"u8);
        byte[] echoReply6 = IpPacketWriter.BuildIcmpEchoReply(IpVersion.IPv6, Packets.ServerV6, Packets.ClientV6, 1, 2, "x"u8);
        byte[] request4 = EchoRequest(IpVersion.IPv4, payload: "bad4"u8);
        byte[] request6 = EchoRequest(IpVersion.IPv6, payload: "bad6"u8);
        CorruptIcmpChecksum(request4);
        CorruptIcmpChecksum(request6);
        byte[] short4 = EchoRequest(IpVersion.IPv4);
        BinaryPrimitives.WriteUInt16BigEndian(short4.AsSpan(2), (ushort)(20 + 4));
        short4 = short4.AsSpan(0, 24).ToArray();
        Packets.FixIPv4HeaderChecksum(short4);
        byte[] short6 = EchoRequest(IpVersion.IPv6);
        BinaryPrimitives.WriteUInt16BigEndian(short6.AsSpan(4), 4);
        short6 = short6.AsSpan(0, 44).ToArray();

        await h.Pipeline.ProcessPacketAsync(echoReply4);
        await h.Pipeline.ProcessPacketAsync(echoReply6);
        await h.Pipeline.ProcessPacketAsync(request4);
        await h.Pipeline.ProcessPacketAsync(request6);
        await h.Pipeline.ProcessPacketAsync(short4);
        await h.Pipeline.ProcessPacketAsync(short6);

        PipelineSnapshot snap = h.Pipeline.Counters.GetSnapshot();
        Assert.Equal(2, snap.Icmp);
        Assert.Equal(2, snap.BadChecksum);
        Assert.Equal(2, snap.Malformed);
        Assert.Equal(6, snap.Dropped);
        Assert.Equal(0, snap.IcmpEchoRequests);
        Assert.Equal(0, snap.IcmpForwarded);
        Assert.Equal(0, snap.IcmpReplied);
        Assert.Equal(0, h.Icmp.Calls);
        Assert.Equal(0, h.Device.WriteCalls);
        Assert.Equal(0, snap.PacketsOut);
    }

    [Fact]
    public async Task ChecksumOffloadOptionSkipsIcmpVerificationButReplyIsChecksummed()
    {
        await using var h = new Harness(new TunPipelineOptions { VerifyTransportChecksums = false });
        byte[] request = EchoRequest(IpVersion.IPv4, payload: "offload"u8);
        CorruptIcmpChecksum(request);

        await h.Pipeline.ProcessPacketAsync(request);

        byte[] reply = await h.Device.ReadWrittenAsync();
        ParsedIpPacket ip = IpPacketCodec.Parse(reply);
        ParsedIcmpMessage icmp = IcmpCodec.Parse(reply, ip);
        Assert.True(icmp.IsEchoReply);
        Assert.Equal("offload"u8.ToArray(), icmp.GetPayload(reply).ToArray());
        PipelineSnapshot snap = h.Pipeline.Counters.GetSnapshot();
        Assert.Equal(1, snap.IcmpReplied);
        Assert.Equal(0, snap.BadChecksum);
        Assert.Equal(0, snap.Dropped);
    }

    [Fact]
    public async Task IcmpEchoRespectsIpv6GateAndCanInjectTransportLater()
    {
        await using (var disabled = new Harness())
        {
            await disabled.Pipeline.ProcessPacketAsync(EchoRequest(IpVersion.IPv6, payload: "v6"u8));
            PipelineSnapshot snap = disabled.Pipeline.Counters.GetSnapshot();
            Assert.Equal(1, snap.Ipv6Disabled);
            Assert.Equal(1, snap.Dropped);
            Assert.Equal(0, snap.IcmpEchoRequests);
            Assert.Equal(0, disabled.Icmp.Calls);
            Assert.Equal(0, disabled.Device.WriteCalls);
        }

        await using var h = new Harness(new TunPipelineOptions { AllowIpv6 = true }, withIcmp: false);
        byte[] request = EchoRequest(IpVersion.IPv6, payload: "late"u8);
        await h.Pipeline.ProcessPacketAsync(request);
        PipelineSnapshot dropped = h.Pipeline.Counters.GetSnapshot();
        Assert.Null(h.Pipeline.IcmpEchoTransport);
        Assert.Equal(1, dropped.IcmpEchoRequests);
        Assert.Equal(0, dropped.IcmpForwarded);
        Assert.Equal(1, dropped.IcmpEchoDropped);
        Assert.Equal(1, dropped.Icmp);
        Assert.Equal(1, dropped.Dropped);
        Assert.Equal(0, h.Device.WriteCalls);

        h.Pipeline.IcmpEchoTransport = h.Icmp;
        Assert.Same(h.Icmp, h.Pipeline.IcmpEchoTransport);
        await h.Pipeline.ProcessPacketAsync(request);
        byte[] reply = await h.Device.ReadWrittenAsync();
        Assert.True(IcmpCodec.Parse(reply, IpPacketCodec.Parse(reply)).IsEchoReply);
        PipelineSnapshot replied = h.Pipeline.Counters.GetSnapshot();
        Assert.Equal(2, replied.IcmpEchoRequests);
        Assert.Equal(1, replied.IcmpForwarded);
        Assert.Equal(1, replied.IcmpReplied);
        Assert.Equal(1, replied.IcmpEchoDropped);
        Assert.Equal(1, replied.Icmp);
    }

    [Fact]
    public async Task IcmpReplyBuildAndWriteFailuresAreCountedWithoutEscaping()
    {
        await using var h = new Harness();
        h.Icmp.Handler = static (_, _, _) => ValueTask.FromResult<ReadOnlyMemory<byte>?>(new byte[IcmpCodec.MaxEchoPayloadIPv4 + 1]);
        await h.Pipeline.ProcessPacketAsync(EchoRequest(IpVersion.IPv4, payload: "x"u8));
        PipelineSnapshot snap = h.Pipeline.Counters.GetSnapshot();
        Assert.Equal(1, snap.IcmpEchoRequests);
        Assert.Equal(1, snap.IcmpEchoDropped);
        Assert.Equal(1, snap.Icmp);
        Assert.Equal(1, snap.Dropped);
        Assert.Equal(0, snap.PacketsOut);
        Assert.Equal(0, h.Device.WriteCalls);

        h.Icmp.Handler = static (_, payload, _) => ValueTask.FromResult<ReadOnlyMemory<byte>?>(payload.ToArray());
        h.Device.WriteException = new IOException("tun write down");
        await h.Pipeline.ProcessPacketAsync(EchoRequest(IpVersion.IPv4, payload: "y"u8));
        snap = h.Pipeline.Counters.GetSnapshot();
        Assert.Equal(2, snap.IcmpEchoRequests);
        Assert.Equal(2, snap.IcmpEchoDropped);
        Assert.Equal(1, snap.WriteFailed);
        Assert.Equal(2, snap.Dropped);
        Assert.Equal(0, snap.IcmpReplied);
        Assert.Equal(0, h.Device.WriteCalls);

        h.Device.WriteException = null;
        await h.Pipeline.ProcessPacketAsync(EchoRequest(IpVersion.IPv4, payload: "z"u8));
        snap = h.Pipeline.Counters.GetSnapshot();
        Assert.Equal(3, snap.IcmpEchoRequests);
        Assert.Equal(2, snap.IcmpEchoDropped);
        Assert.Equal(1, snap.IcmpReplied);
        Assert.Equal(2, snap.Dropped);
        Assert.Equal(1, snap.PacketsOut);
        byte[] successReply = await h.Device.ReadWrittenAsync();
        Assert.True(IcmpCodec.Parse(successReply, IpPacketCodec.Parse(successReply)).IsEchoReply);
    }

    [Fact]
    public async Task BlockedIcmpEchoDoesNotStarveUdpOrTcpInTheReadLoop()
    {
        await using var h = new Harness();
        h.Router.Handler = (_, _) => FlowDecision.Proxy();
        TaskCompletionSource entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        h.Icmp.Handler = async (_, payload, ct) =>
        {
            entered.TrySetResult();
            await release.Task.WaitAsync(ct).ConfigureAwait(false);
            return (ReadOnlyMemory<byte>?)payload.ToArray();
        };
        byte[] syn = Packets.Tcp4(Packets.ClientA, 40000, Packets.Server, 443, 1000, 0, TcpFlags.Syn);
        byte[] synAck = Packets.Tcp4(Packets.Server, 443, Packets.ClientA, 40000, 5000, 1001, TcpFlags.Syn | TcpFlags.Ack);
        h.Tcp.Handler = _ => ValueTask.FromResult(TcpTerminationResult.FromPacket(synAck));
        h.Device.Enqueue(EchoRequest(IpVersion.IPv4, payload: "blocked-echo"u8));
        Task run = h.RunAsync();
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));

        h.Device.Enqueue(Packets.Udp4(Packets.ClientA, 5000, Packets.Server, Packets.EchoPort, "hello"u8));
        await TestWait.UntilAsync(() => h.Proxy.SentCount == 1, because: "UDP flow processed while ICMP echo is pending");
        SentDatagram sent = h.Proxy.Sent[0];
        h.Proxy.PushData(sent.LocalPort, sent.Remote, "world"u8.ToArray());
        byte[] udpReply = await h.Device.ReadWrittenAsync();
        Assert.Equal("world"u8.ToArray(), Packets.DecodeUdp(udpReply).Payload);

        h.Device.Enqueue(syn);
        byte[] tcpReply = await h.Device.ReadWrittenAsync();
        Assert.Equal(synAck, tcpReply);

        release.TrySetResult();
        byte[] icmpReply = await h.Device.ReadWrittenAsync();
        ParsedIpPacket icmpIp = IpPacketCodec.Parse(icmpReply);
        ParsedIcmpMessage icmp = IcmpCodec.Parse(icmpReply, icmpIp);
        Assert.True(icmp.IsEchoReply);
        Assert.Equal("blocked-echo"u8.ToArray(), icmp.GetPayload(icmpReply).ToArray());

        h.Device.Close();
        await run.WaitAsync(TimeSpan.FromSeconds(5));
        PipelineSnapshot snap = h.Pipeline.Counters.GetSnapshot();
        Assert.Equal(1, snap.IcmpEchoRequests);
        Assert.Equal(1, snap.IcmpForwarded);
        Assert.Equal(1, snap.IcmpReplied);
        Assert.Equal(0, snap.IcmpEchoDropped);
        Assert.Equal(1, snap.UdpForwarded);
        Assert.Equal(1, snap.TcpDelegated);
        Assert.Equal(1, snap.TcpReplyPackets);
        Assert.Equal(3, snap.PacketsOut);
        Assert.Equal(0, snap.Dropped);
        Assert.Equal(0, snap.DeviceReadErrors);
    }

    [Fact]
    public async Task ConcurrentIcmpRepliesAreSerializedByTheDeviceWriteLock()
    {
        await using var h = new Harness();
        h.Device.WriteDelay = TimeSpan.FromMilliseconds(25);
        TaskCompletionSource entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        int calls = 0;
        h.Icmp.Handler = async (_, payload, ct) =>
        {
            if (Interlocked.Increment(ref calls) == 2) entered.TrySetResult();
            await release.Task.WaitAsync(ct).ConfigureAwait(false);
            return (ReadOnlyMemory<byte>?)payload.ToArray();
        };
        h.Device.Enqueue(EchoRequest(IpVersion.IPv4, sequence: 1, payload: "one"u8));
        h.Device.Enqueue(EchoRequest(IpVersion.IPv4, sequence: 2, payload: "two"u8));
        Task run = h.RunAsync();
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        release.TrySetResult();
        byte[] first = await h.Device.ReadWrittenAsync();
        byte[] second = await h.Device.ReadWrittenAsync();
        h.Device.Close();
        await run.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.Equal(1, h.Device.MaxConcurrentWrites);
        Assert.NotEqual(first, second);
        string[] payloads = new[] { first, second }
            .Select(packet => Convert.ToHexString(IcmpCodec.Parse(packet, IpPacketCodec.Parse(packet)).GetPayload(packet)))
            .OrderBy(text => text)
            .ToArray();
        Assert.Equal(new[] { Convert.ToHexString("one"u8), Convert.ToHexString("two"u8) }.OrderBy(text => text).ToArray(), payloads);
        PipelineSnapshot snap = h.Pipeline.Counters.GetSnapshot();
        Assert.Equal(2, snap.IcmpReplied);
        Assert.Equal(2, snap.PacketsOut);
        Assert.Equal(0, snap.Dropped);
    }

    [Fact]
    public async Task Ipv6IcmpEchoBehindHopByHopExtensionHeaderIsAnswered()
    {
        await using var h = new Harness(new TunPipelineOptions { AllowIpv6 = true });
        byte[] request = EchoRequest(IpVersion.IPv6, 0x1111, 0x2222, "ext"u8);
        h.Device.Enqueue(AddIpv6HopByHopHeader(request));
        Task run = h.RunAsync();
        byte[] reply = await h.Device.ReadWrittenAsync();
        h.Device.Close();
        await run.WaitAsync(TimeSpan.FromSeconds(5));

        ParsedIpPacket ip = IpPacketCodec.Parse(reply);
        ParsedIcmpMessage icmp = IcmpCodec.Parse(reply, ip);
        Assert.True(icmp.IsEchoReply);
        Assert.Equal((ushort)0x1111, icmp.Identifier);
        Assert.Equal((ushort)0x2222, icmp.SequenceNumber);
        Assert.Equal("ext"u8.ToArray(), icmp.GetPayload(reply).ToArray());
        Assert.Equal(1, h.Pipeline.Counters.GetSnapshot().IcmpReplied);
    }

    [Fact]
    public async Task Ipv6EndToEndRunLoopHandlesUdpTcpAndIcmpEcho()
    {
        await using var h = new Harness(new TunPipelineOptions { AllowIpv6 = true, ReplyHopLimit = 45 });
        h.Router.Handler = (_, _) => FlowDecision.Proxy();
        byte[] udp = Packets.Udp6(Packets.ClientV6, 6000, Packets.ServerV6, Packets.EchoPort, "v6 udp"u8);
        byte[] icmp = EchoRequest(IpVersion.IPv6, 0x2222, 0x3333, "v6 echo"u8);
        byte[] syn = Packets.Tcp6(Packets.ClientV6, 40001, Packets.ServerV6, 443, 1000, 0, TcpFlags.Syn);
        byte[] synAck = Packets.Tcp6(Packets.ServerV6, 443, Packets.ClientV6, 40001, 5000, 1001, TcpFlags.Syn | TcpFlags.Ack);
        h.Tcp.Handler = _ => ValueTask.FromResult(TcpTerminationResult.FromPacket(synAck));
        h.Device.Enqueue(udp);
        h.Device.Enqueue(icmp);
        h.Device.Enqueue(syn);
        Task run = h.RunAsync();

        await TestWait.UntilAsync(() => h.Proxy.SentCount == 1, because: "IPv6 UDP forwarded");
        SentDatagram sent = h.Proxy.Sent[0];
        Assert.Equal(new FlowKey(AddressFamily.InterNetworkV6, IpProtocol.Udp, Packets.ClientV6, 6000, Packets.ServerV6, Packets.EchoPort), sent.Flow);
        h.Proxy.PushData(sent.LocalPort, sent.Remote, "v6 reply"u8.ToArray());

        byte[]? udpReply = null;
        byte[]? icmpReply = null;
        byte[]? tcpReply = null;
        for (int i = 0; i < 3; i++)
        {
            byte[] packet = await h.Device.ReadWrittenAsync();
            ParsedIpPacket ip = IpPacketCodec.Parse(packet);
            if (ip.Protocol == IpProtocol.Udp) udpReply = packet;
            else if (ip.Protocol == IpProtocol.IcmpV6) icmpReply = packet;
            else if (ip.Protocol == IpProtocol.Tcp) tcpReply = packet;
        }

        Assert.NotNull(udpReply);
        Assert.NotNull(icmpReply);
        Assert.NotNull(tcpReply);
        var (udpIp, udpHeader, udpPayload) = Packets.DecodeUdp(udpReply!);
        Assert.Equal(Packets.ClientV6, udpIp.Destination);
        Assert.Equal(Packets.ServerV6, udpIp.Source);
        Assert.Equal(6000, udpHeader.DestinationPort);
        Assert.Equal("v6 reply"u8.ToArray(), udpPayload);
        ParsedIpPacket icmpIp = IpPacketCodec.Parse(icmpReply!);
        ParsedIcmpMessage icmpMessage = IcmpCodec.Parse(icmpReply!, icmpIp);
        Assert.True(icmpMessage.IsEchoReply);
        Assert.Equal((ushort)0x2222, icmpMessage.Identifier);
        Assert.Equal((ushort)0x3333, icmpMessage.SequenceNumber);
        Assert.Equal("v6 echo"u8.ToArray(), icmpMessage.GetPayload(icmpReply!).ToArray());
        Assert.Equal((byte)45, icmpIp.HopLimit);
        Assert.Equal(synAck, tcpReply);

        h.Device.Close();
        await run.WaitAsync(TimeSpan.FromSeconds(5));
        PipelineSnapshot snap = h.Pipeline.Counters.GetSnapshot();
        Assert.Equal(1, snap.IcmpEchoRequests);
        Assert.Equal(1, snap.IcmpForwarded);
        Assert.Equal(1, snap.IcmpReplied);
        Assert.Equal(1, snap.UdpForwarded);
        Assert.Equal(1, snap.TcpDelegated);
        Assert.Equal(1, snap.TcpReplyPackets);
        Assert.Equal(3, snap.PacketsOut);
        Assert.Equal(0, snap.Dropped);
        Assert.Equal(0, snap.Ipv6Disabled);
    }

    [Fact]
    public async Task SlowUdpSendDoesNotBlockTcpProcessingInRunLoop()
    {
        await using var h = new Harness();
        h.Router.Handler = (_, _) => FlowDecision.Proxy();
        TaskCompletionSource udpEntered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        h.Proxy.SendHandler = async (_, ct) =>
        {
            udpEntered.TrySetResult();
            await release.Task.WaitAsync(ct).ConfigureAwait(false);
        };
        byte[] syn = Packets.Tcp4(Packets.ClientA, 40000, Packets.Server, 443, 1000, 0, TcpFlags.Syn);
        byte[] synAck = Packets.Tcp4(Packets.Server, 443, Packets.ClientA, 40000, 5000, 1001, TcpFlags.Syn | TcpFlags.Ack);
        h.Tcp.Handler = _ => ValueTask.FromResult(TcpTerminationResult.FromPacket(synAck));
        h.Device.Enqueue(Packets.Udp4(Packets.ClientA, 5000, Packets.Server, Packets.EchoPort, "blocked"u8));
        Task run = h.RunAsync();
        await udpEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));

        h.Device.Enqueue(syn);
        byte[] tcpReply = await h.Device.ReadWrittenAsync();
        Assert.Equal(synAck, tcpReply);

        release.TrySetResult();
        h.Device.Close();
        await run.WaitAsync(TimeSpan.FromSeconds(5));
        PipelineSnapshot snap = h.Pipeline.Counters.GetSnapshot();
        Assert.Equal(1, snap.UdpForwarded);
        Assert.Equal(1, snap.TcpDelegated);
        Assert.Equal(1, snap.TcpReplyPackets);
        Assert.Equal(0, snap.UdpQueueFull);
        Assert.Equal(0, snap.Dropped);
    }

    [Fact]
    public async Task FullUdpDispatchQueueDropsNewDatagramsWithoutBlockingLoop()
    {
        await using var h = new Harness(new TunPipelineOptions { UdpDispatchQueueCapacity = 1 });
        h.Router.Handler = (_, _) => FlowDecision.Proxy();
        TaskCompletionSource udpEntered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        h.Proxy.SendHandler = async (_, ct) =>
        {
            udpEntered.TrySetResult();
            await release.Task.WaitAsync(ct).ConfigureAwait(false);
        };
        h.Device.Enqueue(Packets.Udp4(Packets.ClientA, 5000, Packets.Server, Packets.EchoPort, "first"u8));
        Task run = h.RunAsync();
        await udpEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        for (int i = 0; i < 3; i++)
        {
            h.Device.Enqueue(Packets.Udp4(Packets.ClientA, 5001 + i, Packets.Server, Packets.EchoPort, "queued"u8));
        }
        await TestWait.UntilAsync(() => h.Pipeline.Counters.GetSnapshot().UdpQueueFull == 2, because: "queue full drops new UDP packets");
        release.TrySetResult();
        h.Device.Close();
        await run.WaitAsync(TimeSpan.FromSeconds(5));
        PipelineSnapshot snap = h.Pipeline.Counters.GetSnapshot();
        Assert.Equal(2, snap.UdpForwarded);
        Assert.Equal(2, snap.UdpQueueFull);
        Assert.Equal(2, snap.Dropped);
        Assert.Equal(2, snap.PacketsIn);
        Assert.Equal(2, h.Proxy.SentCount);
    }
}
