using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.Entry.Tests;

public sealed class EntryServerLimitsTests
{
    [Theory]
    [InlineData(1, 4)]
    [InlineData(4, 1)]
    public async Task Admission_limits_reject_excess_connections_and_release_the_slot_after_close(
        int maxConnections, int maxPerSource)
    {
        var dispatcher = new TestDispatcher();
        var options = new EntryServerOptions
        {
            ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            MaxConnections = maxConnections,
            MaxConnectionsPerSource = maxPerSource,
        };
        await using var harness = await EntryTestHarness.StartAsync(options, dispatcher);
        using var first = await TestIo.ConnectAsync(harness.Server);
        await TestWait.UntilAsync(() => harness.Server.ActiveConnections == 1);

        using (TcpClient rejected = await TestIo.ConnectAsync(harness.Server))
        {
            Assert.True(await TestIo.WaitForCloseAsync(rejected.GetStream()));
        }

        Assert.Equal(1, harness.Server.ActiveConnections);
        first.Close();
        await TestWait.UntilAsync(() => harness.Server.ActiveConnections == 0);

        using var replacement = await TestIo.ConnectAsync(harness.Server);
        Assert.Equal(new byte[] { 5, 0 }, await Socks5TestWire.NegotiateNoAuthAsync(replacement.GetStream()));
        Assert.Equal(1, harness.Server.ActiveConnections);
        Assert.Equal(0, dispatcher.TcpCallCount);
    }

    [Fact]
    public async Task Source_acl_rejects_unlisted_loopback_before_admission()
    {
        var dispatcher = new TestDispatcher();
        var options = new EntryServerOptions
        {
            ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            AllowedSources = EntrySourceAcl.Create("192.0.2.0/24"),
        };
        await using var harness = await EntryTestHarness.StartAsync(options, dispatcher);
        using var client = await TestIo.ConnectAsync(harness.Server);
        Assert.True(await TestIo.WaitForCloseAsync(client.GetStream()));
        Assert.Equal(0, harness.Server.ActiveConnections);
        Assert.Equal(0, dispatcher.TcpCallCount);
        Assert.Equal(0, dispatcher.UdpCallCount);
    }

    [Fact]
    public async Task Silent_client_is_closed_after_the_handshake_timeout()
    {
        var options = new EntryServerOptions
        {
            ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            HandshakeTimeout = TimeSpan.FromMilliseconds(200),
        };
        await using var harness = await EntryTestHarness.StartAsync(options, new TestDispatcher());
        // The server starts its handshake timer as soon as it accepts the socket. Measure from
        // before the connection attempt so a delayed test continuation cannot hide that wait.
        Stopwatch watch = Stopwatch.StartNew();
        using var client = await TestIo.ConnectAsync(harness.Server);
        Assert.True(await TestIo.WaitForCloseAsync(client.GetStream()));
        watch.Stop();
        Assert.True(watch.Elapsed >= TimeSpan.FromMilliseconds(100),
            $"The silent connection closed after only {watch.Elapsed}.");
        await TestWait.UntilAsync(() => harness.Server.ActiveConnections == 0);
    }

    [Fact]
    public async Task Stopping_the_server_closes_clients_and_disposes_active_flows()
    {
        var flow = new ChannelTcpFlow();
        var dispatcher = new TestDispatcher
        {
            OnTcp = (_, _) => ValueTask.FromResult<IEntryTcpFlow?>(flow),
        };
        await using var harness = await EntryTestHarness.StartAsync(dispatcher: dispatcher);
        using var client = await TestIo.ConnectAsync(harness.Server);
        NetworkStream stream = client.GetStream();
        Assert.Equal(new byte[] { 5, 0 }, await Socks5TestWire.NegotiateNoAuthAsync(stream));
        await TestIo.WriteAsync(stream, Socks5TestWire.BuildRequest(1, EntryTargetKind.Domain, "Tunnel.Example.Test.", 443));
        Assert.Equal((byte)0, (await Socks5TestWire.ReadReplyAsync(stream)).Reply);

        await harness.Server.StopAsync().WaitAsync(TestTimeout.Default);

        Assert.False(harness.Server.IsRunning);
        Assert.Equal(0, harness.Server.ActiveConnections);
        Assert.Equal(1, flow.DisposeCount);
        Assert.True(await TestIo.WaitForCloseAsync(stream));
    }

    [Fact]
    public async Task Upload_bandwidth_limit_paces_relay_data()
    {
        var flow = new ChannelTcpFlow();
        var dispatcher = new TestDispatcher
        {
            OnTcp = (_, _) => ValueTask.FromResult<IEntryTcpFlow?>(flow),
        };
        var options = new EntryServerOptions
        {
            ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            MaxUploadBytesPerSecond = 32_000,
        };
        await using var harness = await EntryTestHarness.StartAsync(options, dispatcher);
        using var client = await TestIo.ConnectAsync(harness.Server);
        NetworkStream stream = client.GetStream();
        Assert.Equal(new byte[] { 5, 0 }, await Socks5TestWire.NegotiateNoAuthAsync(stream));
        await TestIo.WriteAsync(stream, Socks5TestWire.BuildRequest(1, EntryTargetKind.Domain, "Rate.Example.Test.", 443));
        Assert.Equal((byte)0, (await Socks5TestWire.ReadReplyAsync(stream)).Reply);

        byte[] payload = CreatePayload(64_000);
        Stopwatch watch = Stopwatch.StartNew();
        await TestIo.WriteAsync(stream, payload);
        byte[] received = await TestIo.ReadBytesFromChannelAsync(flow.Written, payload.Length);
        watch.Stop();

        Assert.Equal(payload, received);
        Assert.True(watch.Elapsed >= TimeSpan.FromMilliseconds(800),
            $"64 KB passed a 32 KB/s upload limit in only {watch.Elapsed}.");
        client.Close();
        flow.Responses.Complete();
        await TestWait.UntilAsync(() => flow.DisposeCount == 1);
    }

    [Fact]
    public async Task Download_bandwidth_limit_paces_relay_data()
    {
        var flow = new ChannelTcpFlow();
        var dispatcher = new TestDispatcher
        {
            OnTcp = (_, _) => ValueTask.FromResult<IEntryTcpFlow?>(flow),
        };
        var options = new EntryServerOptions
        {
            ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            MaxDownloadBytesPerSecond = 32_000,
        };
        await using var harness = await EntryTestHarness.StartAsync(options, dispatcher);
        using var client = await TestIo.ConnectAsync(harness.Server);
        NetworkStream stream = client.GetStream();
        Assert.Equal(new byte[] { 5, 0 }, await Socks5TestWire.NegotiateNoAuthAsync(stream));
        await TestIo.WriteAsync(stream, Socks5TestWire.BuildRequest(1, EntryTargetKind.Domain, "Rate.Example.Test.", 443));
        Assert.Equal((byte)0, (await Socks5TestWire.ReadReplyAsync(stream)).Reply);

        byte[] payload = CreatePayload(64_000);
        Stopwatch watch = Stopwatch.StartNew();
        Assert.True(flow.Responses.TryWrite(payload));
        byte[] received = await TestIo.ReadExactAsync(stream, payload.Length);
        watch.Stop();

        Assert.Equal(payload, received);
        Assert.True(watch.Elapsed >= TimeSpan.FromMilliseconds(800),
            $"64 KB passed a 32 KB/s download limit in only {watch.Elapsed}.");
        client.Close();
        flow.Responses.Complete();
        await TestWait.UntilAsync(() => flow.DisposeCount == 1);
    }

    private static byte[] CreatePayload(int length)
    {
        byte[] payload = new byte[length];
        for (int i = 0; i < payload.Length; i++)
            payload[i] = (byte)(i * 31 + 7);
        return payload;
    }
}
