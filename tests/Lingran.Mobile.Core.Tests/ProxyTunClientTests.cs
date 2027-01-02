// privacy-scan: allow-file ip.private reason="Synthetic TUN source and destination address fixtures; not deployed hosts"
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using Lingran.Client.Net;
using Lingran.ClientHost;
using Lingran.Entry;
using Lingran.L3;
using Lingran.Mobile.Core.L3;
using Lingran.Mobile.Core.Proxy;
using Lingran.TcpStack;
using Xunit;
using NetIpAddress = Lingran.Client.Net.IpAddress;

namespace Lingran.Mobile.Core.Tests;

public sealed class ProxyTunClientTests
{
    private static FlowKey UdpFlow(int sourcePort, string destination = "203.0.113.5", int destinationPort = 53, string source = "10.111.0.2") =>
        new(AddressFamily.InterNetwork, 17, NetIpAddress.Parse(source), sourcePort, NetIpAddress.Parse(destination), destinationPort);

    private static FlowKey IcmpFlow(string source, string destination, AddressFamily family) =>
        new(family, family == AddressFamily.InterNetwork ? (byte)1 : (byte)58, NetIpAddress.Parse(source), 0, NetIpAddress.Parse(destination), 0);

    private static async Task WaitUntilAsync(Func<bool> condition, string what)
    {
        DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(5);
        while (!condition())
        {
            if (DateTime.UtcNow > deadline) throw new TimeoutException("Timed out waiting for " + what + ".");
            await Task.Delay(10);
        }
    }

    private static ValueTask<ReadOnlyMemory<byte>?> ThrowIcmpAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken) =>
        throw new IOException("echo failed");

    [Fact]
    public async Task Start_validates_full_lease_builds_pipeline_and_stop_releases_everything()
    {
        FakeHost host = new();
        FakeTunDevice device = new() { BlockWhenEmpty = true };
        L3LeaseSnapshot? observed = null;
        ProxyTunClient client = new(_ => ValueTask.FromResult<IProxyTunHost>(host), new MobileProxyTunClientOptions { Mtu = 1400 });
        List<L3TunClientState> states = [];
        client.StatusChanged += status => { lock (states) states.Add(status.State); };
        Assert.Equal(L3TunClientState.Ready, client.Status.State);
        Assert.Null(client.PipelineCounters);

        await client.StartAsync((lease, _) => { observed = lease; return ValueTask.FromResult<IL3TunDevice>(device); });

        L3LeaseSnapshot snapshot = observed ?? throw new InvalidOperationException("The lease was not supplied.");
        Assert.Equal(1UL, snapshot.LeaseId);
        Assert.Equal(L3LeaseState.Active, snapshot.State);
        Assert.Equal(L3AddressFamilies.All, snapshot.FamilyMask);
        Assert.Equal((ushort)1400, snapshot.Mtu);
        Assert.Equal((ushort)300, snapshot.TtlSeconds);
        Assert.Equal("10.111.0.2", snapshot.Ipv4Address.ToString());
        Assert.Equal("fd00:111::2", snapshot.Ipv6Address.ToString());
        Assert.Equal(TimeSpan.Zero, snapshot.CreatedAt);
        Assert.Equal(TimeSpan.FromSeconds(300), snapshot.ExpiresAt);
        Assert.Equal(L3TunClientState.Running, client.Status.State);
        Assert.Equal(1, host.StartCalls);
        TunPipeline pipeline = client.Pipeline ?? throw new InvalidOperationException("The pipeline was not created.");
        Assert.True(pipeline.Options.AllowIpv6);
        Assert.False(pipeline.Options.InterceptDns);
        Assert.Same(client.Terminator, pipeline.TcpTerminator);
        Assert.Same(client.Terminator, client.Terminator);
        Assert.Equal(ClientHostState.Running, client.HostStatus!.State);
        Assert.NotNull(client.PipelineCounters);
        Assert.NotNull(client.TcpStatistics);
        Assert.NotNull(client.HostTraffic);
        Assert.Equal(0, client.ActiveUdpSessions);
        ProxyTunDataCounters counters = client.DataCounters ?? throw new InvalidOperationException("The counters were not exposed.");
        Assert.Equal(0, counters.ActiveUdpSessions);
        Assert.Equal(0, counters.TcpFlowsActive);
        lock (states)
        {
            Assert.Contains(L3TunClientState.Connecting, states);
            Assert.Contains(L3TunClientState.Running, states);
        }

        await Assert.ThrowsAsync<InvalidOperationException>(async () => await client.StartAsync((_, _) => ValueTask.FromResult<IL3TunDevice>(new FakeTunDevice())));
        Assert.Equal(1, host.StartCalls);

        await client.StopAsync();
        Assert.Equal(L3TunClientState.Stopped, client.Status.State);
        Assert.Equal("The VPN is stopped.", client.Status.Message);
        Assert.Equal(1, host.StopCalls);
        Assert.Equal(1, host.DisposeCalls);
        Assert.Equal(1, device.DisposeCount);
        Assert.Null(client.Pipeline);
        Assert.Null(client.PipelineCounters);
        Assert.Null(client.DataCounters);
        lock (states) Assert.Contains(L3TunClientState.Stopped, states);

        await client.StopAsync();
        Assert.Equal(1, host.StopCalls);
        Assert.Equal(1, device.DisposeCount);

        await client.DisposeAsync();
        await client.DisposeAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await client.StartAsync((_, _) => ValueTask.FromResult<IL3TunDevice>(new FakeTunDevice())));
    }

    [Fact]
    public async Task Start_failure_in_host_reports_safe_fault_and_disposes_host()
    {
        FakeHost host = new() { StartError = new InvalidOperationException("internal-secret-detail") };
        ProxyTunClient client = new(_ => ValueTask.FromResult<IProxyTunHost>(host));
        InvalidOperationException error = await Assert.ThrowsAsync<InvalidOperationException>(async () => await client.StartAsync((_, _) => ValueTask.FromResult<IL3TunDevice>(new FakeTunDevice())));
        Assert.Equal("internal-secret-detail", error.Message);
        Assert.Equal(L3TunClientState.Faulted, client.Status.State);
        Assert.Equal("The VPN connection could not be established.", client.Status.Message);
        Assert.DoesNotContain("internal-secret-detail", client.Status.Message);
        Assert.Equal(1, host.StartCalls);
        Assert.Equal(1, host.DisposeCalls);
        Assert.Null(client.Pipeline);
        await client.StopAsync();
        Assert.Equal(L3TunClientState.Faulted, client.Status.State);
    }

    [Fact]
    public async Task Start_failure_in_tun_establishment_disposes_host_without_leaking_device()
    {
        FakeHost host = new();
        ProxyTunClient client = new(_ => ValueTask.FromResult<IProxyTunHost>(host));
        IOException error = await Assert.ThrowsAsync<IOException>(async () => await client.StartAsync((_, _) => { throw new IOException("no tun"); }));
        Assert.Equal("no tun", error.Message);
        Assert.Equal(L3TunClientState.Faulted, client.Status.State);
        Assert.Equal("The VPN connection could not be established.", client.Status.Message);
        Assert.Equal(1, host.DisposeCalls);
        Assert.Equal(1, host.StopCalls);
        Assert.Null(client.Pipeline);
    }

    [Fact]
    public async Task Pipeline_that_ends_early_faults_and_releases_resources()
    {
        FakeHost host = new();
        FakeTunDevice device = new() { BlockWhenEmpty = false };
        ProxyTunClient client = new(_ => ValueTask.FromResult<IProxyTunHost>(host));
        await client.StartAsync((_, _) => ValueTask.FromResult<IL3TunDevice>(device));
        await WaitUntilAsync(() => client.Status.State == L3TunClientState.Faulted, "faulted status");
        Assert.Equal("The VPN connection stopped unexpectedly.", client.Status.Message);
        Assert.Equal(1, device.DisposeCount);
        Assert.Equal(1, host.StopCalls);
        Assert.Equal(1, host.DisposeCalls);
        Assert.Null(client.Pipeline);
        await client.DisposeAsync();
        Assert.Equal(L3TunClientState.Stopped, client.Status.State);
    }

    [Fact]
    public async Task Cancelled_start_keeps_client_ready_and_client_can_restart_after_stop()
    {
        FakeHost firstHost = new();
        FakeHost activeHost = firstHost;
        ProxyTunClient client = new(_ => ValueTask.FromResult<IProxyTunHost>(activeHost));
        using CancellationTokenSource cancelled = new();
        cancelled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await client.StartAsync((_, _) => ValueTask.FromResult<IL3TunDevice>(new FakeTunDevice()), cancelled.Token));
        Assert.Equal(L3TunClientState.Ready, client.Status.State);
        Assert.Equal(0, firstHost.StartCalls);

        FakeTunDevice first = new() { BlockWhenEmpty = true };
        await client.StartAsync((_, _) => ValueTask.FromResult<IL3TunDevice>(first));
        await client.StopAsync();
        FakeHost secondHost = new();
        activeHost = secondHost;
        FakeTunDevice second = new() { BlockWhenEmpty = true };
        await client.StartAsync((_, _) => ValueTask.FromResult<IL3TunDevice>(second));
        Assert.Equal(L3TunClientState.Running, client.Status.State);
        Assert.Equal(1, secondHost.StartCalls);
        Assert.Equal(1, first.DisposeCount);
        Assert.Equal(0, second.DisposeCount);
        await client.StopAsync();
        Assert.Equal(1, second.DisposeCount);
        Assert.Equal(1, secondHost.StopCalls);
        Assert.Equal(1, secondHost.DisposeCalls);
    }

    [Fact]
    public async Task Stop_during_start_cancels_host_start_and_cleans_up_to_stopped()
    {
        FakeHost host = new() { StartGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously) };
        ProxyTunClient client = new(_ => ValueTask.FromResult<IProxyTunHost>(host));
        bool tunRequested = false;
        ValueTask start = client.StartAsync((_, _) => { tunRequested = true; return ValueTask.FromResult<IL3TunDevice>(new FakeTunDevice()); });
        await WaitUntilAsync(() => host.StartCalls == 1, "host start entered");
        Assert.Equal(L3TunClientState.Connecting, client.Status.State);
        await client.StopAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await start);
        Assert.Equal(L3TunClientState.Stopped, client.Status.State);
        Assert.False(tunRequested);
        Assert.Equal(1, host.DisposeCalls);
        Assert.Null(client.Pipeline);
        await client.DisposeAsync();
    }

    [Fact]
    public async Task Running_tunnel_forwards_udp_and_icmp_packets_through_client_host_flows()
    {
        FakeHost host = new();
        FakeUdpFlow udpFlow = new();
        FakeIcmpFlow icmpFlow = new()
        {
            EchoImpl = (payload, _) => ValueTask.FromResult<ReadOnlyMemory<byte>?>(payload.ToArray().Append((byte)0x5A).ToArray()),
        };
        host.UdpOpener = (source, destination, _) =>
        {
            Assert.Equal("10.111.0.2:5000", source.ToString());
            Assert.Equal("203.0.113.10:9000", destination.ToString());
            return ValueTask.FromResult<IEntryUdpFlow>(udpFlow);
        };
        IPEndPoint? icmpSource = null;
        IPAddress? icmpDestination = null;
        host.IcmpOpener = (source, destination, _) =>
        {
            icmpSource = source;
            icmpDestination = destination;
            return ValueTask.FromResult<IEntryIcmpFlow>(icmpFlow);
        };
        FakeTunDevice device = new() { BlockWhenEmpty = true };
        ProxyTunClient client = new(_ => ValueTask.FromResult<IProxyTunHost>(host));
        await client.StartAsync((_, _) => ValueTask.FromResult<IL3TunDevice>(device));

        byte[] udpRequest = IpPacketWriter.BuildUdp(IpVersion.IPv4, NetIpAddress.Parse("10.111.0.2"), 5000, NetIpAddress.Parse("203.0.113.10"), 9000, "hello-udp"u8);
        device.Enqueue(udpRequest);
        await WaitUntilAsync(() => { lock (udpFlow.Sent) return udpFlow.Sent.Count == 1; }, "udp flow send");
        Assert.Equal("hello-udp"u8.ToArray(), Assert.Single(udpFlow.Sent));
        udpFlow.Reply("udp-reply"u8.ToArray());
        await WaitUntilAsync(() => device.Written.Count == 1, "udp reply written");
        byte[] udpReply = device.Written[0];
        ParsedIpPacket udpIp = IpPacketCodec.Parse(udpReply);
        Assert.Equal(IpProtocol.Udp, udpIp.Protocol);
        Assert.Equal("203.0.113.10", udpIp.Source.ToString());
        Assert.Equal("10.111.0.2", udpIp.Destination.ToString());
        ParsedUdpDatagram udp = UdpCodec.Parse(udpReply, udpIp);
        Assert.Equal(9000, udp.SourcePort);
        Assert.Equal(5000, udp.DestinationPort);
        Assert.Equal("udp-reply"u8.ToArray(), udp.GetPayload(udpReply).ToArray());

        byte[] icmpRequest = IpPacketWriter.BuildIcmpEchoRequest(IpVersion.IPv4, NetIpAddress.Parse("10.111.0.2"), NetIpAddress.Parse("203.0.113.10"), 0x1234, 0x0007, "ping-data"u8);
        device.Enqueue(icmpRequest);
        await WaitUntilAsync(() => device.Written.Count == 2, "icmp reply written");
        Assert.NotNull(icmpSource);
        Assert.Equal(0, icmpSource!.Port);
        Assert.Equal("10.111.0.2", icmpSource.Address.ToString());
        Assert.Equal("203.0.113.10", icmpDestination!.ToString());
        Assert.Equal(1, icmpFlow.DisposeCount);
        byte[] icmpReply = device.Written[1];
        ParsedIpPacket icmpIp = IpPacketCodec.Parse(icmpReply);
        Assert.Equal(IpProtocol.Icmp, icmpIp.Protocol);
        ParsedIcmpMessage icmp = IcmpCodec.Parse(icmpReply, icmpIp);
        Assert.Equal(IcmpCodec.EchoReplyIPv4, icmp.Type);
        Assert.Equal((ushort)0x1234, icmp.Identifier);
        Assert.Equal((ushort)0x0007, icmp.SequenceNumber);
        Assert.Equal("ping-data"u8.ToArray().Append((byte)0x5A).ToArray(), icmp.GetPayload(icmpReply).ToArray());

        Assert.Equal(1, client.DataCounters!.UdpDatagramsSent);
        Assert.Equal(1, client.DataCounters!.UdpRepliesForwarded);
        Assert.Equal(1, client.DataCounters!.IcmpReplies);
        Assert.Equal(0, client.DataCounters!.TcpFlowsOpened);
        await client.StopAsync();
        Assert.Equal(1, udpFlow.DisposeCount);
        Assert.Equal(1, device.DisposeCount);
    }

    [Fact]
    public async Task Udp_per_local_port_opens_mapped_flow_forwards_zero_length_and_releases()
    {
        MobileProxyTunClientOptions options = new() { MaxUdpSessions = 2, MaxQueuedReplies = 8 };
        List<(IPEndPoint Source, IPEndPoint Destination)> opens = [];
        List<FakeUdpFlow> flows = [];
        ProxyDatagramTransport transport = new((source, destination, _) =>
        {
            opens.Add((source, destination));
            FakeUdpFlow flow = new();
            flows.Add(flow);
            return ValueTask.FromResult<IEntryUdpFlow>(flow);
        }, options);
        FlowKey a = UdpFlow(40000);
        FlowKey b = UdpFlow(40001, "203.0.113.6", 5353);
        byte[] payload = [1, 2, 3];
        await transport.SendAsync(1001, a, payload);
        await transport.SendAsync(1002, b, ReadOnlyMemory<byte>.Empty);
        Assert.Equal(2, opens.Count);
        Assert.Equal("10.111.0.2:40000", opens[0].Source.ToString());
        Assert.Equal("203.0.113.5:53", opens[0].Destination.ToString());
        Assert.Equal("10.111.0.2:40001", opens[1].Source.ToString());
        Assert.Equal("203.0.113.6:5353", opens[1].Destination.ToString());
        Assert.Equal(payload, Assert.Single(flows[0].Sent));
        Assert.Empty(Assert.Single(flows[1].Sent));
        Assert.Equal(2, transport.ActiveSessions);
        Assert.Equal(2, transport.SessionsOpened);
        Assert.Equal(2, transport.DatagramsSent);

        await transport.SendAsync(1001, a, new byte[] { 4, 5 });
        Assert.Equal(2, opens.Count);
        Assert.Equal(2, flows[0].Sent.Count);

        await Assert.ThrowsAsync<InvalidOperationException>(async () => await transport.SendAsync(1001, b, new byte[] { 9 }));
        await Assert.ThrowsAsync<NotSupportedException>(async () => await transport.SendAsync(1001, new DatagramEndpoint(NetIpAddress.Parse("203.0.113.5"), 53), payload));

        flows[0].Reply([]);
        flows[1].Reply([9, 8]);
        UpstreamDatagram? one = await transport.ReceiveAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        UpstreamDatagram? two = await transport.ReceiveAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.NotNull(one);
        Assert.NotNull(two);
        UpstreamDatagram[] received = [one!.Value, two!.Value];
        UpstreamDatagram zero = Assert.Single(received, r => r.LocalPort == 1001);
        Assert.Empty(zero.Payload.ToArray());
        Assert.Equal("203.0.113.5", zero.Remote.Address.ToString());
        Assert.Equal(53, zero.Remote.Port);
        Assert.Equal(DatagramStatus.Data, zero.Status);
        UpstreamDatagram data = Assert.Single(received, r => r.LocalPort == 1002);
        Assert.Equal(new byte[] { 9, 8 }, data.Payload.ToArray());
        Assert.Equal("203.0.113.6", data.Remote.Address.ToString());
        Assert.Equal(5353, data.Remote.Port);
        await WaitUntilAsync(() => transport.RepliesForwarded == 2, "replies forwarded");
        Assert.Equal(0, transport.RepliesDropped);

        transport.Release(1001);
        transport.Release(1001);
        transport.Release(65000);
        await WaitUntilAsync(() => flows[0].DisposeCount == 1, "released flow disposal");
        Assert.Equal(1, transport.ActiveSessions);
        await transport.DisposeAsync();
        await transport.DisposeAsync();
        Assert.Equal(0, transport.ActiveSessions);
        Assert.Equal(1, flows[1].DisposeCount);
        Assert.Null(await transport.ReceiveAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public async Task Udp_table_full_send_failure_and_receive_failure_are_isolated_to_the_flow()
    {
        MobileProxyTunClientOptions options = new() { MaxUdpSessions = 1, MaxQueuedReplies = 4 };
        List<FakeUdpFlow> flows = [];
        Exception? openError = null;
        ProxyDatagramTransport transport = new((_, _, _) =>
        {
            if (openError is not null) throw openError;
            FakeUdpFlow flow = new();
            flows.Add(flow);
            return ValueTask.FromResult<IEntryUdpFlow>(flow);
        }, options);
        FlowKey a = UdpFlow(40000);
        FlowKey b = UdpFlow(40001, "203.0.113.6", 5353);
        await transport.SendAsync(1001, a, new byte[] { 1 });
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await transport.SendAsync(1002, b, new byte[] { 1 }));
        Assert.Equal(1, transport.TableFullRejections);
        Assert.Equal(0, transport.TransportFailures);

        flows[0].SendError = new IOException("send failed");
        await Assert.ThrowsAsync<IOException>(async () => await transport.SendAsync(1001, a, new byte[] { 2 }));
        Assert.Equal(1, transport.TransportFailures);
        await WaitUntilAsync(() => flows[0].DisposeCount == 1, "failed flow disposal");
        Assert.Equal(0, transport.ActiveSessions);

        await transport.SendAsync(1002, b, new byte[] { 3 });
        Assert.Equal(2, flows.Count);
        flows[1].Replies.Writer.TryComplete(new IOException("receive failed"));
        await WaitUntilAsync(() => flows[1].DisposeCount == 1, "broken flow disposal");
        Assert.Equal(2, transport.TransportFailures);
        Assert.Equal(0, transport.ActiveSessions);

        openError = new InvalidOperationException("open failed");
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await transport.SendAsync(1003, b, new byte[] { 4 }));
        Assert.Equal(3, transport.TransportFailures);
        Assert.Equal(0, transport.ActiveSessions);
        await transport.DisposeAsync();
        Assert.Null(await transport.ReceiveAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public async Task Udp_full_reply_queue_drops_and_retires_flow_without_blocking_pump()
    {
        MobileProxyTunClientOptions options = new() { MaxUdpSessions = 2, MaxQueuedReplies = 1 };
        FakeUdpFlow flow = new();
        ProxyDatagramTransport transport = new((_, _, _) => ValueTask.FromResult<IEntryUdpFlow>(flow), options);
        await transport.SendAsync(1001, UdpFlow(40000), new byte[] { 1 });
        flow.Reply([10]);
        await WaitUntilAsync(() => transport.RepliesForwarded == 1, "first reply queued");
        flow.Reply([20]);
        await WaitUntilAsync(() => flow.DisposeCount == 1, "overflow flow disposal");
        Assert.Equal(1, transport.RepliesDropped);
        Assert.Equal(0, transport.ActiveSessions);
        UpstreamDatagram? reply = await transport.ReceiveAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.NotNull(reply);
        Assert.Equal(1001, reply!.Value.LocalPort);
        Assert.Equal(new byte[] { 10 }, reply.Value.Payload.ToArray());
        await transport.DisposeAsync();
    }

    [Fact]
    public async Task Icmp_routes_ipv4_and_ipv6_echo_through_opened_flow_and_always_disposes()
    {
        List<(IPEndPoint Source, IPAddress Destination)> opens = [];
        List<FakeIcmpFlow> flows = [];
        Queue<Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask<ReadOnlyMemory<byte>?>>> behaviors = new();
        bool returnNull = false;
        ProxyIcmpTransport transport = new((source, destination, _) =>
        {
            opens.Add((source, destination));
            if (returnNull) return ValueTask.FromResult<IEntryIcmpFlow>(null!);
            FakeIcmpFlow flow = new() { EchoImpl = behaviors.Dequeue() };
            flows.Add(flow);
            return ValueTask.FromResult<IEntryIcmpFlow>(flow);
        }, new MobileProxyTunClientOptions());
        FlowKey v4 = IcmpFlow("10.111.0.2", "203.0.113.9", AddressFamily.InterNetwork);
        FlowKey v6 = IcmpFlow("fd00:111::2", "2001:db8::9", AddressFamily.InterNetworkV6);

        behaviors.Enqueue((payload, _) => ValueTask.FromResult<ReadOnlyMemory<byte>?>(new byte[] { 7, 8, (byte)payload.Length }));
        ReadOnlyMemory<byte>? reply = await transport.EchoAsync(v4, new byte[] { 1, 2, 3 });
        Assert.NotNull(reply);
        Assert.Equal(new byte[] { 7, 8, 3 }, reply!.Value.ToArray());
        Assert.Single(opens);
        Assert.Equal(0, opens[0].Source.Port);
        // privacy-scan: allow-next-line ip.private reason="Synthetic TUN source address fixture; not a deployed host"
        Assert.Equal("10.111.0.2", opens[0].Source.Address.ToString());
        Assert.Equal("203.0.113.9", opens[0].Destination.ToString());
        Assert.Equal(1, flows[0].DisposeCount);
        Assert.Equal(1, transport.Replies);
        Assert.Equal(0, transport.Active);
        Assert.Equal(0, transport.Failures);

        behaviors.Enqueue((_, _) => ValueTask.FromResult<ReadOnlyMemory<byte>?>(null));
        Assert.Null(await transport.EchoAsync(v6, new byte[] { 4 }));
        Assert.Equal(2, opens.Count);
        Assert.Equal(0, opens[1].Source.Port);
        Assert.Equal("fd00:111::2", opens[1].Source.Address.ToString());
        Assert.Equal(AddressFamily.InterNetworkV6, opens[1].Destination.AddressFamily);
        Assert.Equal("2001:db8::9", opens[1].Destination.ToString());
        Assert.Equal(1, flows[1].DisposeCount);
        Assert.Equal(1, transport.EmptyReplies);
        Assert.Equal(1, transport.Replies);
        Assert.Equal(0, transport.Active);

        behaviors.Enqueue(ThrowIcmpAsync);
        Assert.Null(await transport.EchoAsync(v4, new byte[] { 5 }));
        Assert.Equal(1, flows[2].DisposeCount);
        Assert.Equal(1, transport.Failures);
        Assert.Equal(0, transport.Active);

        returnNull = true;
        Assert.Null(await transport.EchoAsync(v4, new byte[] { 6 }));
        Assert.Equal(2, transport.Failures);
        Assert.Equal(0, transport.Active);
        transport.Dispose();
        Assert.Null(await transport.EchoAsync(v4, new byte[] { 7 }));
    }

    [Fact]
    public async Task Icmp_limits_concurrency_and_times_out_without_leaking_flows()
    {
        List<FakeIcmpFlow> flows = [];
        int opens = 0;
        ValueTask<IEntryIcmpFlow> Open(IPEndPoint source, IPAddress destination, CancellationToken ct)
        {
            Interlocked.Increment(ref opens);
            FakeIcmpFlow flow = new()
            {
                EchoImpl = async (_, token) => { await Task.Delay(Timeout.Infinite, token); return null; },
            };
            flows.Add(flow);
            return ValueTask.FromResult<IEntryIcmpFlow>(flow);
        }
        ProxyIcmpTransport transport = new(Open, new MobileProxyTunClientOptions { MaxConcurrentIcmp = 1, IcmpTimeout = TimeSpan.FromMilliseconds(150) });
        // privacy-scan: allow-next-line ip.private reason="Synthetic TUN source address fixture; not a deployed host"
        FlowKey key = IcmpFlow("10.111.0.2", "203.0.113.9", AddressFamily.InterNetwork);
        ValueTask<ReadOnlyMemory<byte>?> first = transport.EchoAsync(key, new byte[] { 1 });
        await WaitUntilAsync(() => Volatile.Read(ref opens) == 1, "first icmp flow open");
        ValueTask<ReadOnlyMemory<byte>?> second = transport.EchoAsync(key, new byte[] { 2 });
        Assert.Null(await second);
        Assert.Equal(1, transport.Busy);
        Assert.Equal(1, opens);
        ReadOnlyMemory<byte>? firstReply = await first.AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Null(firstReply);
        Assert.Equal(1, transport.TimedOut);
        Assert.Equal(1, flows[0].DisposeCount);
        Assert.Equal(0, transport.Active);
        Assert.Equal(0, transport.Failures);
        transport.Dispose();
        Assert.Null(await transport.EchoAsync(key, new byte[] { 3 }));
        Assert.Equal(2, transport.Busy);
    }

    [Fact]
    public async Task Icmp_caller_cancellation_returns_null_and_disposes_flow()
    {
        FakeIcmpFlow? flow = null;
        int opens = 0;
        ProxyIcmpTransport transport = new((_, _, _) =>
        {
            Interlocked.Increment(ref opens);
            flow = new FakeIcmpFlow { EchoImpl = async (_, token) => { await Task.Delay(Timeout.Infinite, token); return null; } };
            return ValueTask.FromResult<IEntryIcmpFlow>(flow);
        }, new MobileProxyTunClientOptions { IcmpTimeout = TimeSpan.FromSeconds(10) });
        // privacy-scan: allow-next-line ip.private reason="Synthetic TUN source address fixture; not a deployed host"
        FlowKey key = IcmpFlow("10.111.0.2", "203.0.113.9", AddressFamily.InterNetwork);
        using CancellationTokenSource cts = new();
        ValueTask<ReadOnlyMemory<byte>?> pending = transport.EchoAsync(key, new byte[] { 1 }, cts.Token);
        await WaitUntilAsync(() => Volatile.Read(ref opens) == 1, "icmp flow open");
        cts.Cancel();
        Assert.Null(await pending.AsTask().WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.Equal(1, transport.TimedOut);
        Assert.Equal(1, flow!.DisposeCount);
        Assert.Equal(0, transport.Active);
        transport.Dispose();
    }

    [Fact]
    public async Task Tcp_handler_wraps_entry_flow_as_half_close_capable_stream_and_disposes_once()
    {
        // privacy-scan: allow-next-line ip.private reason="Synthetic TUN source address fixture; not a deployed host"
        IPEndPoint source = new(IPAddress.Parse("10.111.0.2"), 40000);
        IPEndPoint destination = new(IPAddress.Parse("203.0.113.5"), 443);
        FakeTcpFlow flow = new();
        flow.ReadQueue.Enqueue([1, 2, 3]);
        IPEndPoint? seenSource = null;
        IPEndPoint? seenDestination = null;
        ProxyTcpHandler handler = new((s, d, _) =>
        {
            seenSource = s;
            seenDestination = d;
            return ValueTask.FromResult<IEntryTcpFlow>(flow);
        });
        Stream stream = await handler.HandleAsync(new TcpFlowContext(1, destination, source, Stream.Null, CancellationToken.None), CancellationToken.None);
        Assert.Same(source, seenSource);
        Assert.Same(destination, seenDestination);
        Assert.Equal(1, handler.FlowsOpened);
        Assert.Equal(1, handler.FlowsActive);
        Assert.True(stream.CanRead);
        Assert.True(stream.CanWrite);
        Assert.False(stream.CanSeek);

        byte[] buffer = new byte[8];
        int read = await stream.ReadAsync(buffer.AsMemory(0, 8));
        Assert.Equal(3, read);
        Assert.Equal(new byte[] { 1, 2, 3 }, buffer[..3]);
        await stream.WriteAsync(new byte[] { 4, 5 });
        Assert.Equal(new byte[] { 4, 5 }, Assert.Single(flow.Written));
        await ((IHalfCloseableStream)stream).CompleteWritingAsync();
        Assert.Equal(1, flow.CompletedWrites);
        await stream.FlushAsync();
        stream.Flush();

        Assert.Throws<NotSupportedException>(() => stream.Read(buffer, 0, 8));
        Assert.Throws<NotSupportedException>(() => stream.Write(new byte[] { 1 }, 0, 1));
        Assert.Throws<NotSupportedException>(() => stream.Seek(0, SeekOrigin.Begin));
        Assert.Throws<NotSupportedException>(() => stream.SetLength(1));

        await stream.DisposeAsync();
        await stream.DisposeAsync();
        Assert.Equal(1, flow.DisposeCount);
        Assert.Equal(0, handler.FlowsActive);

        FakeTcpFlow syncFlow = new();
        ProxyTcpHandler syncHandler = new((_, _, _) => ValueTask.FromResult<IEntryTcpFlow>(syncFlow));
        Stream syncStream = await syncHandler.HandleAsync(new TcpFlowContext(2, destination, source, Stream.Null, CancellationToken.None), CancellationToken.None);
        syncStream.Dispose();
        syncStream.Dispose();
        Assert.Equal(1, syncFlow.DisposeCount);
        Assert.Equal(0, syncHandler.FlowsActive);

        ProxyTcpHandler failing = new((_, _, _) => { throw new IOException("open failed"); });
        await Assert.ThrowsAsync<IOException>(async () => await failing.HandleAsync(new TcpFlowContext(3, destination, source, Stream.Null, CancellationToken.None), CancellationToken.None));
        Assert.Equal(1, failing.FlowsFailed);
        Assert.Equal(0, failing.FlowsActive);
        ProxyTcpHandler nullHandler = new((_, _, _) => ValueTask.FromResult<IEntryTcpFlow>(null!));
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await nullHandler.HandleAsync(new TcpFlowContext(4, destination, source, Stream.Null, CancellationToken.None), CancellationToken.None));
        Assert.Equal(1, nullHandler.FlowsFailed);
        Assert.Equal(0, nullHandler.FlowsActive);
    }

    private sealed class FakeHost : IProxyTunHost
    {
        public int StartCalls;
        public int StopCalls;
        public int DisposeCalls;
        public Exception? StartError;
        public TaskCompletionSource? StartGate { get; set; }
        public Func<IPEndPoint, IPEndPoint, CancellationToken, ValueTask<IEntryUdpFlow>>? UdpOpener { get; set; }
        public Func<IPEndPoint, IPEndPoint, CancellationToken, ValueTask<IEntryTcpFlow>>? TcpOpener { get; set; }
        public Func<IPEndPoint, IPAddress, CancellationToken, ValueTask<IEntryIcmpFlow>>? IcmpOpener { get; set; }

        public async ValueTask StartAsync(CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref StartCalls);
            if (StartGate is not null) await StartGate.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            if (StartError is not null) throw StartError;
        }

        public ValueTask StopAsync(CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref StopCalls);
            return ValueTask.CompletedTask;
        }

        public ValueTask DisposeAsync()
        {
            Interlocked.Increment(ref DisposeCalls);
            return ValueTask.CompletedTask;
        }

        public ValueTask<IEntryTcpFlow> DispatchTunTcpAsync(IPEndPoint source, IPEndPoint destination, CancellationToken cancellationToken = default) =>
            TcpOpener is not null ? TcpOpener(source, destination, cancellationToken) : throw new NotSupportedException();

        public ValueTask<IEntryUdpFlow> DispatchTunUdpAsync(IPEndPoint source, IPEndPoint destination, CancellationToken cancellationToken = default) =>
            UdpOpener is not null ? UdpOpener(source, destination, cancellationToken) : throw new NotSupportedException();

        public ValueTask<IEntryIcmpFlow> DispatchTunIcmpAsync(IPEndPoint source, IPAddress destination, CancellationToken cancellationToken = default) =>
            IcmpOpener is not null ? IcmpOpener(source, destination, cancellationToken) : throw new NotSupportedException();

        public ClientHostStatus Status => new(ClientHostState.Running, null, 0, []);
        public ClientHostTrafficSnapshot CaptureTraffic() => new(0, 0, 0, 0, []);
    }

    private sealed class FakeUdpFlow : IEntryUdpFlow
    {
        private int _disposeCount;
        public List<byte[]> Sent { get; } = [];
        public Channel<byte[]> Replies { get; } = Channel.CreateUnbounded<byte[]>();
        public Exception? SendError { get; set; }
        public int DisposeCount => Volatile.Read(ref _disposeCount);

        public void Reply(byte[] payload) => Replies.Writer.TryWrite(payload);

        public ValueTask SendAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
        {
            if (SendError is not null) throw SendError;
            lock (Sent) Sent.Add(payload.ToArray());
            return ValueTask.CompletedTask;
        }

        public async ValueTask<EntryDatagram?> ReceiveAsync(CancellationToken cancellationToken = default)
        {
            while (await Replies.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
            {
                if (Replies.Reader.TryRead(out byte[]? payload)) return new EntryDatagram(payload);
            }
            return null;
        }

        public ValueTask DisposeAsync()
        {
            Interlocked.Increment(ref _disposeCount);
            Replies.Writer.TryComplete();
            return ValueTask.CompletedTask;
        }
    }

    private sealed class FakeIcmpFlow : IEntryIcmpFlow
    {
        private int _disposeCount;
        public Func<ReadOnlyMemory<byte>, CancellationToken, ValueTask<ReadOnlyMemory<byte>?>> EchoImpl { get; set; } = (_, _) => ValueTask.FromResult<ReadOnlyMemory<byte>?>(null);
        public int DisposeCount => Volatile.Read(ref _disposeCount);

        public ValueTask<ReadOnlyMemory<byte>?> EchoAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default) =>
            EchoImpl(payload, cancellationToken);

        public ValueTask DisposeAsync()
        {
            Interlocked.Increment(ref _disposeCount);
            return ValueTask.CompletedTask;
        }
    }

    private sealed class FakeTcpFlow : IEntryTcpFlow
    {
        private int _disposeCount;
        public Queue<byte[]> ReadQueue { get; } = new();
        public List<byte[]> Written { get; } = [];
        public int CompletedWrites;
        public int DisposeCount => Volatile.Read(ref _disposeCount);

        public ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (ReadQueue.Count == 0) return ValueTask.FromResult(0);
            byte[] data = ReadQueue.Dequeue();
            int count = Math.Min(data.Length, buffer.Length);
            data.AsSpan(0, count).CopyTo(buffer.Span);
            return ValueTask.FromResult(count);
        }

        public ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            lock (Written) Written.Add(buffer.ToArray());
            return ValueTask.CompletedTask;
        }

        public ValueTask CompleteWritesAsync(CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref CompletedWrites);
            return ValueTask.CompletedTask;
        }

        public ValueTask DisposeAsync()
        {
            Interlocked.Increment(ref _disposeCount);
            return ValueTask.CompletedTask;
        }
    }
}
