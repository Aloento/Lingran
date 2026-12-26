using System.Text;
using TsubasaSharp.RelayPaths;
using TsubasaSharp.UpstreamStreams;
using Xunit;

namespace TsubasaSharp.RelayRuntime.Tests;

public sealed class StreamBridgeTests
{
    private sealed class BridgeFixture : IDisposable
    {
        public long NowMs { get; private set; }
        public SimulatedNetwork Network { get; } = new();
        public RelayPathSession ClientSession { get; }
        public RelayPathSession ServerSession { get; }
        public StreamRelayBridge Client { get; }
        public StreamRelayBridge Server { get; }

        public BridgeFixture(bool shortForms = false, bool useDefaultStreamOptions = false)
        {
            RelayRuntimeOptions clientOptions = new()
            {
                SessionId = 7, MaxDatagramBytes = 1500, UseShortStreamFrames = shortForms,
                PathDeadAfter = TimeSpan.FromSeconds(10), ProbeEvery = TimeSpan.FromSeconds(1),
            };
            RelayRuntimeOptions serverOptions = new()
            {
                SessionId = 7, Role = RelayRuntimeRole.Server, MaxDatagramBytes = 1500,
                UseShortStreamFrames = shortForms, PathDeadAfter = TimeSpan.FromSeconds(10),
                ProbeEvery = TimeSpan.FromSeconds(1),
            };
            ClientSession = new RelayPathSession(clientOptions, Network);
            ServerSession = new RelayPathSession(serverOptions, Network);
            ClientSession.InstallKeys(0, RuntimePair.Key(1), RuntimePair.Key(2));
            ServerSession.InstallKeys(0, RuntimePair.Key(2), RuntimePair.Key(1));
            ClientSession.ConfigurePath(0, RuntimePair.C0, RuntimePair.S0, TimeSpan.Zero);
            ServerSession.ConfigurePath(0, RuntimePair.S0, RuntimePair.C0, TimeSpan.Zero);
            if (useDefaultStreamOptions)
            {
                Client = new StreamRelayBridge(ClientSession, clock: () => TimeSpan.FromMilliseconds(NowMs));
                Server = new StreamRelayBridge(ServerSession, clock: () => TimeSpan.FromMilliseconds(NowMs));
            }
            else
            {
                StreamConnectionOptions clientStream = new()
                {
                    IsClient = true, NowMilliseconds = () => NowMs, Reads312 = shortForms, Reads310 = shortForms,
                };
                StreamConnectionOptions serverStream = new()
                {
                    IsClient = false, NowMilliseconds = () => NowMs, Reads312 = shortForms, Reads310 = shortForms,
                };
                Client = new StreamRelayBridge(ClientSession, clientStream, () => TimeSpan.FromMilliseconds(NowMs));
                Server = new StreamRelayBridge(ServerSession, serverStream, () => TimeSpan.FromMilliseconds(NowMs));
            }
            Network.Bind(RuntimePair.C0, (packet, now) => Client.Receive(packet.Wire.Span, packet.Remote, packet.Local, now, packet.SourceSocket));
            Network.Bind(RuntimePair.S0, (packet, now) => Server.Receive(packet.Wire.Span, packet.Remote, packet.Local, now, packet.SourceSocket));
        }

        public void Pump() => Network.Pump(TimeSpan.FromMilliseconds(NowMs));

        public void Advance(int milliseconds)
        {
            NowMs += milliseconds;
            Client.Tick(TimeSpan.FromMilliseconds(NowMs));
            Server.Tick(TimeSpan.FromMilliseconds(NowMs));
            Pump();
        }

        public async Task<(StreamChannel Local, StreamChannel Remote)> OpenAsync(string address = "echo")
        {
            StreamChannel local = Client.Open(address);
            ValueTask<StreamChannel> pending = Server.AcceptAsync();
            Pump();
            StreamChannel remote = await pending.AsTask().WaitAsync(TimeSpan.FromSeconds(5));
            return (local, remote);
        }

        public void Dispose()
        {
            Client.Dispose();
            Server.Dispose();
            ClientSession.Dispose();
            ServerSession.Dispose();
        }
    }

    private static byte[] Utf8(string value) => Encoding.UTF8.GetBytes(value);

    private static byte[] Pattern(int length)
    {
        byte[] data = new byte[length];
        for (int i = 0; i < length; i++) data[i] = (byte)((i * 31 + 7) & 0xFF);
        return data;
    }

    private static async Task<byte[]> ReadToEndAsync(StreamChannel channel, int maxBytes = 1_000_000)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var output = new MemoryStream();
        byte[] buffer = new byte[331];
        while (true)
        {
            int n = await channel.ReadAsync(buffer, timeout.Token);
            if (n == 0) break;
            output.Write(buffer, 0, n);
            Assert.True(output.Length <= maxBytes, "bounded stream read");
        }
        return output.ToArray();
    }

    [Fact]
    public async Task OpenAcceptBidirectionalDataAndFinAcrossRelayPaths()
    {
        using var pair = new BridgeFixture();
        var (local, remote) = await pair.OpenAsync();
        Assert.Equal("echo", remote.Address);
        Assert.True(local.IsLocal);
        Assert.False(remote.IsLocal);

        await remote.WriteAsync(Utf8("hello"));
        remote.CompleteWrites();
        pair.Pump();
        byte[] buffer = new byte[16];
        int n = await local.ReadAsync(buffer).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(5, n);
        Assert.Equal("hello", Encoding.UTF8.GetString(buffer, 0, n));
        Assert.Equal(0, await local.ReadAsync(buffer).AsTask().WaitAsync(TimeSpan.FromSeconds(5)));

        await local.WriteAsync(Utf8("world"));
        local.CompleteWrites();
        pair.Pump();
        byte[] received = await ReadToEndAsync(remote);
        Assert.Equal(Utf8("world"), received);
        Assert.True(local.WritesCompleted);
        Assert.True(remote.WritesCompleted);
        Assert.True(pair.ClientSession.Snapshot(0).SentPackets > 0);
        Assert.True(pair.ServerSession.Snapshot(0).Receive.Packets > 0);
        Assert.True(pair.ClientSession.Snapshot(0).HasAuthenticated);
        Assert.Equal(RuntimePair.C0, pair.ServerSession.Snapshot(0).Remote);
    }

    [Fact]
    public async Task LargePayloadIsSegmentedIntoDatagramBoundedStreamPacketsAndReassembled()
    {
        using var pair = new BridgeFixture();
        var (local, remote) = await pair.OpenAsync();
        byte[] payload = Pattern(12_000);
        await local.WriteAsync(payload).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        local.CompleteWrites();
        pair.Pump();
        byte[] received = await ReadToEndAsync(remote);
        Assert.Equal(payload, received);
        Assert.True(pair.ClientSession.Snapshot(0).SentPackets >= 10);
        Assert.True(pair.ServerSession.Snapshot(0).Receive.Bytes > (ulong)payload.Length);
    }

    [Fact]
    public async Task LostStreamPacketsRecoverAfterAdvancingBridgeTickAndPump()
    {
        using var pair = new BridgeFixture(useDefaultStreamOptions: true);
        var (local, remote) = await pair.OpenAsync();
        pair.Pump();
        int dropped = 0;
        pair.Network.Drop = datagram =>
        {
            if (datagram.Local != RuntimePair.C0) return false;
            dropped++;
            return true;
        };
        byte[] payload = Pattern(2400);
        await local.WriteAsync(payload).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        local.CompleteWrites();
        pair.Pump();
        Assert.True(pair.Client.Connection.UnacknowledgedPacketCount > 0);
        Assert.Empty(pair.Network.TakeQueued());

        pair.Network.Drop = null;
        pair.Advance(1000);
        byte[] received = await ReadToEndAsync(remote);
        Assert.Equal(payload, received);
        Assert.Equal(0, pair.Client.Connection.UnacknowledgedPacketCount);
        Assert.True(dropped > 0);
    }

    [Fact]
    public async Task Cap312CompactInnerFormsRoundTripThroughShortRelayBodies()
    {
        using var pair = new BridgeFixture(shortForms: true);
        var (local, remote) = await pair.OpenAsync();
        byte[] payload = Pattern(4096);
        await local.WriteAsync(payload).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        local.CompleteWrites();
        pair.Pump();
        byte[] received = await ReadToEndAsync(remote);
        Assert.Equal(payload, received);
        Assert.True(pair.Client.Connection.PeerReadsCompactStream);
        Assert.True(pair.Server.Connection.PeerReadsCompactStream);
    }

    [Fact]
    public void BridgeRejectsMismatchedRoleAndOversizeStreamOptions()
    {
        using var pair = new BridgeFixture();
        Assert.Throws<ArgumentException>(() => new StreamRelayBridge(pair.ClientSession, new StreamConnectionOptions { IsClient = false }));
        Assert.Throws<ArgumentException>(() => new StreamRelayBridge(pair.ClientSession, new StreamConnectionOptions
        {
            IsClient = true, MaxPacketSize = pair.Client.MaxStreamPacketBytes + 1,
        }));
        Assert.Throws<ArgumentNullException>(() => new StreamRelayBridge(null!));
        Assert.Equal(1465, pair.Client.MaxStreamPacketBytes);
        Assert.Throws<ArgumentOutOfRangeException>(() => pair.ClientSession.ActivePathLimit = 64);
        Assert.Throws<ArgumentOutOfRangeException>(() => pair.ClientSession.ActivePathLimit = -1);
        using var tinySession = new RelayPathSession(
            new RelayRuntimeOptions { SessionId = 8, MaxDatagramBytes = 64 },
            new RelayDatagramTransport(_ => { }));
        InvalidOperationException tooSmall = Assert.Throws<InvalidOperationException>(() => new StreamRelayBridge(tinySession));
        Assert.Contains("MaxDatagramBytes", tooSmall.Message);
    }
}
