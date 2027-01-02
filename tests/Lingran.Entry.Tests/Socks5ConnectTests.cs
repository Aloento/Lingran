using System.Net;
using System.Net.Sockets;

namespace Lingran.Entry.Tests;

public class Socks5ConnectTests
{
    [Fact]
    public async Task Connect_preserves_exact_domain_dispatches_once_and_relays_end_to_end()
    {
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync();
        var flow = new ChannelTcpFlow();
        harness.Dispatcher.OnTcp = (_, _) => ValueTask.FromResult<IEntryTcpFlow?>(flow);
        using TcpClient client = await harness.ConnectAsync();
        NetworkStream stream = client.GetStream();

        Assert.Equal(new byte[] { 5, 0 }, await Socks5TestWire.NegotiateNoAuthAsync(stream));
        await TestIo.WriteAsync(stream, Socks5TestWire.BuildRequest(1, EntryTargetKind.Domain, "Mixed.Example.Test.", 8443));
        Socks5Reply reply = await Socks5TestWire.ReadReplyAsync(stream);

        Assert.Equal((byte)0, reply.Reply);
        Assert.Equal((byte)1, reply.AddressType);
        IPEndPoint bound = Socks5TestWire.ToEndPoint(reply);
        Assert.Equal(IPAddress.Loopback, bound.Address);
        Assert.Equal(harness.Server.BoundEndPoint.Port, bound.Port);

        EntryFlowRequest request = Assert.Single(harness.Dispatcher.TcpRequests);
        Assert.Equal(EntryProtocol.Socks5Connect, request.Protocol);
        Assert.Equal(EntryTransportProtocol.Tcp, request.Transport);
        Assert.Equal(EntryTargetKind.Domain, request.TargetKind);
        Assert.Equal("Mixed.Example.Test.", request.Host);
        Assert.Null(request.DestinationAddress);
        Assert.Equal(8443, request.DestinationPort);
        Assert.Equal(8443, request.Destination.Port);
        IPEndPoint clientLocal = Assert.IsType<IPEndPoint>(client.Client.LocalEndPoint);
        Assert.Equal(new IPEndPoint(IPAddress.Loopback, clientLocal.Port), request.SourceEndPoint);
        Assert.Equal(harness.Server.BoundEndPoint, request.ListenerEndPoint);
        Assert.Equal(1, harness.Dispatcher.TcpCallCount);
        Assert.Equal(0, harness.Dispatcher.UdpCallCount);
        Assert.False(flow.WritesCompleted.IsCompleted);

        await TestIo.WriteAsync(stream, new byte[] { 1, 2, 3 });
        Assert.Equal(new byte[] { 1, 2, 3 }, await TestIo.ReadBytesFromChannelAsync(flow.Written, 3));
        await flow.Responses.WriteAsync(new byte[] { 9, 8, 7 });
        Assert.Equal(new byte[] { 9, 8, 7 }, await TestIo.ReadExactAsync(stream, 3));

        client.Client.Shutdown(SocketShutdown.Send);
        await flow.WritesCompleted.WaitAsync(TestTimeout.Default);
        Assert.Equal(1, flow.CompleteWritesCount);
        flow.Responses.Complete();
        Assert.True(await TestIo.WaitForCloseAsync(stream));
        await TestWait.UntilAsync(() => flow.DisposeCount == 1);
        Assert.Equal(1, flow.DisposeCount);
        Assert.Equal(1, harness.Dispatcher.TcpCallCount);
    }

    [Fact]
    public async Task Pipelined_bytes_after_the_connect_request_are_forwarded_unchanged()
    {
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync();
        var flow = new ChannelTcpFlow();
        harness.Dispatcher.OnTcp = (_, _) => ValueTask.FromResult<IEntryTcpFlow?>(flow);
        using TcpClient client = await harness.ConnectAsync();
        NetworkStream stream = client.GetStream();
        Assert.Equal(new byte[] { 5, 0 }, await Socks5TestWire.NegotiateNoAuthAsync(stream));
        byte[] request = Socks5TestWire.BuildRequest(1, EntryTargetKind.Domain, "Pipelined.Example.Test", 443);
        byte[] payload = [4, 5, 6, 7, 8];

        await TestIo.WriteAsync(stream, [.. request, .. payload]);
        Assert.Equal((byte)0, (await Socks5TestWire.ReadReplyAsync(stream)).Reply);
        Assert.Equal(payload, await TestIo.ReadBytesFromChannelAsync(flow.Written, payload.Length));

        flow.Responses.Complete();
        client.Client.Shutdown(SocketShutdown.Send);
        Assert.True(await TestIo.WaitForCloseAsync(stream));
        await TestWait.UntilAsync(() => flow.DisposeCount == 1);
    }

    [Fact]
    public async Task Pipelined_bytes_larger_than_handshake_reader_buffer_are_forwarded_unchanged()
    {
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync();
        var flow = new ChannelTcpFlow();
        harness.Dispatcher.OnTcp = (_, _) => ValueTask.FromResult<IEntryTcpFlow?>(flow);
        using TcpClient client = await harness.ConnectAsync();
        NetworkStream stream = client.GetStream();
        Assert.Equal(new byte[] { 5, 0 }, await Socks5TestWire.NegotiateNoAuthAsync(stream));
        byte[] request = Socks5TestWire.BuildRequest(1, EntryTargetKind.Domain, "Pipelined.Example.Test", 443);
        byte[] payload = new byte[(16 * 1024) + 517];
        for (int i = 0; i < payload.Length; i++) payload[i] = (byte)((i * 31) + 7);

        await TestIo.WriteAsync(stream, [.. request, .. payload]);
        Assert.Equal((byte)0, (await Socks5TestWire.ReadReplyAsync(stream)).Reply);
        byte[] forwarded = await TestIo.ReadBytesFromChannelAsync(flow.Written, payload.Length);
        Assert.Equal(payload, forwarded);

        flow.Responses.Complete();
        client.Client.Shutdown(SocketShutdown.Send);
        Assert.True(await TestIo.WaitForCloseAsync(stream));
        await TestWait.UntilAsync(() => flow.DisposeCount == 1);
    }

    [Fact]
    public async Task Staged_receive_buffer_ramp_keeps_relay_working_before_and_after_transition()
    {
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync(new EntryServerOptions
        {
            ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            AcceptedReceiveBufferBytes = 32 * 1024,
            AcceptedReceiveBufferSteadyBytes = 128 * 1024,
            AcceptedReceiveBufferRampMilliseconds = 80,
        });
        var flow = new ChannelTcpFlow();
        harness.Dispatcher.OnTcp = (_, _) => ValueTask.FromResult<IEntryTcpFlow?>(flow);
        using TcpClient client = await harness.ConnectAsync();
        NetworkStream stream = client.GetStream();
        Assert.Equal(new byte[] { 5, 0 }, await Socks5TestWire.NegotiateNoAuthAsync(stream));
        await TestIo.WriteAsync(stream, Socks5TestWire.BuildRequest(1, EntryTargetKind.Domain, "Ramp.Example.Test", 443));
        Assert.Equal((byte)0, (await Socks5TestWire.ReadReplyAsync(stream)).Reply);

        byte[] before = [1, 2, 3, 4];
        await TestIo.WriteAsync(stream, before);
        Assert.Equal(before, await TestIo.ReadBytesFromChannelAsync(flow.Written, before.Length));
        await Task.Delay(140);
        byte[] after = [9, 8, 7, 6, 5];
        await TestIo.WriteAsync(stream, after);
        Assert.Equal(after, await TestIo.ReadBytesFromChannelAsync(flow.Written, after.Length));
        await flow.Responses.WriteAsync([11, 12, 13]);
        Assert.Equal(new byte[] { 11, 12, 13 }, await TestIo.ReadExactAsync(stream, 3));

        flow.Responses.Complete();
        client.Client.Shutdown(SocketShutdown.Send);
        Assert.True(await TestIo.WaitForCloseAsync(stream));
        await TestWait.UntilAsync(() => flow.DisposeCount == 1);
    }

    [Fact]
    public async Task Receive_buffer_ramp_by_forwarded_bytes_keeps_relay_working()
    {
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync(new EntryServerOptions
        {
            ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            AcceptedReceiveBufferBytes = 32 * 1024,
            AcceptedReceiveBufferSteadyBytes = 128 * 1024,
            AcceptedReceiveBufferRampAfterBytes = 4096,
        });
        var flow = new ChannelTcpFlow();
        harness.Dispatcher.OnTcp = (_, _) => ValueTask.FromResult<IEntryTcpFlow?>(flow);
        using TcpClient client = await harness.ConnectAsync();
        NetworkStream stream = client.GetStream();
        Assert.Equal(new byte[] { 5, 0 }, await Socks5TestWire.NegotiateNoAuthAsync(stream));
        await TestIo.WriteAsync(stream, Socks5TestWire.BuildRequest(1, EntryTargetKind.Domain, "RampBytes.Example.Test", 443));
        Assert.Equal((byte)0, (await Socks5TestWire.ReadReplyAsync(stream)).Reply);

        byte[] first = new byte[4096];
        for (int i = 0; i < first.Length; i++) first[i] = (byte)i;
        await TestIo.WriteAsync(stream, first);
        Assert.Equal(first, await TestIo.ReadBytesFromChannelAsync(flow.Written, first.Length));
        await Task.Delay(50);
        byte[] second = [7, 6, 5, 4];
        await TestIo.WriteAsync(stream, second);
        Assert.Equal(second, await TestIo.ReadBytesFromChannelAsync(flow.Written, second.Length));

        flow.Responses.Complete();
        client.Client.Shutdown(SocketShutdown.Send);
        Assert.True(await TestIo.WaitForCloseAsync(stream));
        await TestWait.UntilAsync(() => flow.DisposeCount == 1);
    }

    [Theory]
    [InlineData("192.0.2.10", 80, EntryTargetKind.IPv4)]
    [InlineData("2001:db8::10", 443, EntryTargetKind.IPv6)]
    public async Task Connect_preserves_numeric_literal_targets(string host, int port, EntryTargetKind kind)
    {
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync();
        var flow = new ChannelTcpFlow();
        harness.Dispatcher.OnTcp = (_, _) => ValueTask.FromResult<IEntryTcpFlow?>(flow);
        using TcpClient client = await harness.ConnectAsync();
        NetworkStream stream = client.GetStream();
        Assert.Equal(new byte[] { 5, 0 }, await Socks5TestWire.NegotiateNoAuthAsync(stream));

        await TestIo.WriteAsync(stream, Socks5TestWire.BuildRequest(1, kind, host, port));
        Assert.Equal((byte)0, (await Socks5TestWire.ReadReplyAsync(stream)).Reply);

        EntryFlowRequest request = Assert.Single(harness.Dispatcher.TcpRequests);
        Assert.Equal(kind, request.TargetKind);
        Assert.Equal(host, request.Host);
        Assert.Equal(port, request.DestinationPort);
        Assert.Equal(IPAddress.Parse(host), request.DestinationAddress);
        flow.Responses.Complete();
        client.Client.Shutdown(SocketShutdown.Send);
        Assert.True(await TestIo.WaitForCloseAsync(stream));
        await TestWait.UntilAsync(() => flow.DisposeCount == 1);
    }

    [Theory]
    [InlineData(EntryFlowFailure.Denied, (byte)0x02)]
    [InlineData(EntryFlowFailure.Unavailable, (byte)0x03)]
    [InlineData(EntryFlowFailure.Timeout, (byte)0x06)]
    [InlineData(EntryFlowFailure.InvalidTarget, (byte)0x08)]
    [InlineData(EntryFlowFailure.Failed, (byte)0x01)]
    public async Task Connect_maps_dispatcher_failures_to_socks_replies(EntryFlowFailure failure, byte expected)
    {
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync();
        harness.Dispatcher.OnTcp = (_, _) => ValueTask.FromException<IEntryTcpFlow?>(new EntryFlowDispatchException(failure));
        using TcpClient client = await harness.ConnectAsync();
        NetworkStream stream = client.GetStream();
        Assert.Equal(new byte[] { 5, 0 }, await Socks5TestWire.NegotiateNoAuthAsync(stream));
        await TestIo.WriteAsync(stream, Socks5TestWire.BuildRequest(1, EntryTargetKind.Domain, "Failure.Example.Test", 80));

        Socks5Reply reply = await Socks5TestWire.ReadReplyAsync(stream);
        Assert.Equal(expected, reply.Reply);
        Assert.Equal((byte)1, reply.AddressType);
        Assert.Equal(new byte[4], reply.Address);
        Assert.Equal(0, reply.Port);
        Assert.True(await TestIo.WaitForCloseAsync(stream));
        Assert.Equal(1, harness.Dispatcher.TcpCallCount);
    }

    [Fact]
    public async Task Unexpected_dispatcher_exception_is_a_sanitized_general_failure()
    {
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync();
        harness.Dispatcher.OnTcp = (_, _) => ValueTask.FromException<IEntryTcpFlow?>(
            new InvalidOperationException("Synthetic detail that must not reach the peer."));
        using TcpClient client = await harness.ConnectAsync();
        NetworkStream stream = client.GetStream();
        Assert.Equal(new byte[] { 5, 0 }, await Socks5TestWire.NegotiateNoAuthAsync(stream));
        await TestIo.WriteAsync(stream, Socks5TestWire.BuildRequest(1, EntryTargetKind.Domain, "Failure.Example.Test", 80));

        Socks5Reply reply = await Socks5TestWire.ReadReplyAsync(stream);
        Assert.Equal((byte)1, reply.Reply);
        Assert.True(await TestIo.WaitForCloseAsync(stream));
        Assert.Equal(1, harness.Dispatcher.TcpCallCount);
    }

    [Fact]
    public async Task Null_flow_is_a_general_failure_and_closes_the_connection()
    {
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync();
        harness.Dispatcher.OnTcp = (_, _) => ValueTask.FromResult<IEntryTcpFlow?>(null);
        using TcpClient client = await harness.ConnectAsync();
        NetworkStream stream = client.GetStream();
        Assert.Equal(new byte[] { 5, 0 }, await Socks5TestWire.NegotiateNoAuthAsync(stream));
        await TestIo.WriteAsync(stream, Socks5TestWire.BuildRequest(1, EntryTargetKind.Domain, "Failure.Example.Test", 80));

        Socks5Reply reply = await Socks5TestWire.ReadReplyAsync(stream);
        Assert.Equal((byte)1, reply.Reply);
        Assert.True(await TestIo.WaitForCloseAsync(stream));
        Assert.Equal(1, harness.Dispatcher.TcpCallCount);
    }

    [Fact]
    public async Task Bind_command_is_rejected_without_dispatching()
    {
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync();
        using TcpClient client = await harness.ConnectAsync();
        NetworkStream stream = client.GetStream();
        Assert.Equal(new byte[] { 5, 0 }, await Socks5TestWire.NegotiateNoAuthAsync(stream));
        await TestIo.WriteAsync(stream, Socks5TestWire.BuildRequest(2, EntryTargetKind.Domain, "Bind.Example.Test", 80));

        Assert.Equal((byte)7, (await Socks5TestWire.ReadReplyAsync(stream)).Reply);
        Assert.True(await TestIo.WaitForCloseAsync(stream));
        Assert.Equal(0, harness.Dispatcher.TcpCallCount);
    }

    [Fact]
    public async Task Unknown_address_type_is_rejected_without_dispatching()
    {
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync();
        using TcpClient client = await harness.ConnectAsync();
        NetworkStream stream = client.GetStream();
        Assert.Equal(new byte[] { 5, 0 }, await Socks5TestWire.NegotiateNoAuthAsync(stream));
        await TestIo.WriteAsync(stream, new byte[] { 5, 1, 0, 5 });

        Assert.Equal((byte)8, (await Socks5TestWire.ReadReplyAsync(stream)).Reply);
        Assert.True(await TestIo.WaitForCloseAsync(stream));
        Assert.Equal(0, harness.Dispatcher.TcpCallCount);
    }

    [Fact]
    public async Task Zero_target_port_is_rejected_without_dispatching()
    {
        await using EntryTestHarness harness = await EntryTestHarness.StartAsync();
        using TcpClient client = await harness.ConnectAsync();
        NetworkStream stream = client.GetStream();
        Assert.Equal(new byte[] { 5, 0 }, await Socks5TestWire.NegotiateNoAuthAsync(stream));
        await TestIo.WriteAsync(stream, Socks5TestWire.BuildRequest(1, EntryTargetKind.Domain, "Zero-Port.Example.Test", 0));

        Assert.Equal((byte)1, (await Socks5TestWire.ReadReplyAsync(stream)).Reply);
        Assert.True(await TestIo.WaitForCloseAsync(stream));
        Assert.Equal(0, harness.Dispatcher.TcpCallCount);
    }
}
