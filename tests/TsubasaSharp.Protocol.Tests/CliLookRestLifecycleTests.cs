using System.Net;
using System.Net.Sockets;
using TsubasaSharp.Cli;
using TsubasaSharp.Client.Relay;
using TsubasaSharp.Crypto;
using TsubasaSharp.Protocol;
using TsubasaSharp.Transport;
namespace TsubasaSharp.Protocol.Tests;

public sealed class CliLookRestLifecycleTests
{
    private const string SamplePassword = "look-rest-relay-password-0123456789012345";
    private const ulong LookCapabilities = (ProtocolV2.LookImplementedCapabilities & ~ProtocolV2.CapTwoKeys) | ProtocolV2.CapDatagramPacket;

    [Fact]
    public async Task QuicLookRelay_StreamsAndUdpFlowsComeBackToTheSameRestingSession()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(75));
        byte[] psk = PasswordKeyDerivation.DerivePsk(SamplePassword);
        using var lookSite = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        await using var host = new RelayTransportHost(new IPEndPoint(IPAddress.Loopback, 0), psk, 8, null, null,
            lookSite: (IPEndPoint)lookSite.Client.LocalEndPoint!, lookRestSilence: TimeSpan.FromMilliseconds(650));
        await host.StartAsync(timeout.Token);
        await using var echo = new EchoFixture();
        RelayStreamClient? client = null;
        try
        {
            client = await RelayStreamClient.ConnectAsync(host.LocalEndPoint, psk, options: new RelayStreamClientOptions
            {
                LookName = "www.example.test",
                LookReturning = true,
                LookRestDelay = TimeSpan.FromMilliseconds(250),
                LookRestRetention = TimeSpan.FromSeconds(30),
                Paths = 2,
                HandshakeTimeout = TimeSpan.FromSeconds(15),
            }, ct: timeout.Token);
            uint sessionId = client.SessionId;
            Assert.Equal(LookCapabilities, client.NegotiatedCapabilities & ~ProtocolV2.CapTwoKeys);
            Assert.True(client.SupportsCapBack);
            Assert.Equal(TransportRestState.Active, host.GetRestStatus(sessionId)!.State);

            await RoundTripTcpAsync(client, echo.TcpPort, 0x11, timeout.Token);
            await WaitForRestAsync(client, host, sessionId, timeout.Token);
            Assert.True(client.IsAlive);
            Assert.True(client.IsResting);
            Assert.True(host.IsSessionResting(sessionId));
            Assert.Equal(TransportRestState.Resting, host.GetRestStatus(sessionId)!.State);
            Assert.Equal(sessionId, client.SessionId);
            Assert.Equal(LookCapabilities, client.NegotiatedCapabilities & ~ProtocolV2.CapTwoKeys);
            Assert.Empty(client.ActivePaths);

            // The first request after rest must authenticate Back on fresh sockets, then resume
            // the very same upstream stream connection without opening a new relay session.
            await RoundTripTcpAsync(client, echo.TcpPort, 0x22, timeout.Token);
            Assert.Equal(sessionId, client.SessionId);
            Assert.False(client.IsResting);
            Assert.Contains((byte)0, client.ActivePaths);
            Assert.Contains((byte)1, client.ActivePaths);
            Assert.Equal(new byte[] { 0, 1 }, host.GetActivePaths(sessionId).Order());

            // UDP flows count as application work and keep the session awake; closing the
            // flow makes the next idle interval eligible for another Back flow.
            await using (RelayUdpFlow flow = await client.OpenUdpAsync("127.0.0.1", echo.UdpPort, timeout.Token))
            {
                byte[] datagram = new byte[512];
                new Random(241).NextBytes(datagram);
                await flow.SendAsync(datagram, timeout.Token);
                RelayUdpDatagram? reply = await flow.ReceiveAsync(TimeSpan.FromSeconds(10), timeout.Token);
                Assert.True(reply.HasValue);
                Assert.Equal(datagram, reply.Value.Payload.ToArray());
                Assert.False(client.IsResting);
            }
            await WaitForRestAsync(client, host, sessionId, timeout.Token);
            await RoundTripTcpAsync(client, echo.TcpPort, 0x33, timeout.Token);
            Assert.Equal(sessionId, client.SessionId);
            Assert.Equal(LookCapabilities, client.NegotiatedCapabilities & ~ProtocolV2.CapTwoKeys);
            Assert.False((client.NegotiatedCapabilities & (ProtocolV2.CapCarry | ProtocolV2.CapHops)) != 0);
        }
        finally
        {
            if (client is not null) await client.DisposeAsync();
        }
    }

    [Fact]
    public async Task LookWithoutCapBack_DoesNotRestOrAdvertiseComeBack()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        byte[] psk = PasswordKeyDerivation.DerivePsk(SamplePassword);
        using var lookSite = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        await using var host = new RelayTransportHost(new IPEndPoint(IPAddress.Loopback, 0), psk, 8, null, null,
            lookSite: (IPEndPoint)lookSite.Client.LocalEndPoint!, lookRestSilence: TimeSpan.FromMilliseconds(300));
        await host.StartAsync(timeout.Token);
        await using var echo = new EchoFixture();
        await using RelayStreamClient client = await RelayStreamClient.ConnectAsync(host.LocalEndPoint, psk, options: new RelayStreamClientOptions
        {
            LookName = "www.example.test",
            LookRests = false,
            LookRestDelay = TimeSpan.FromMilliseconds(100),
            HandshakeTimeout = TimeSpan.FromSeconds(15),
        }, ct: timeout.Token);
        // CapTwoKeys and CapAnyCut are independent of CapBack and are negotiated even without resting.
        Assert.Equal(ProtocolV2.UpstreamImplementedCapabilities | ProtocolV2.CapDatagramPacket, client.NegotiatedCapabilities & ~(ProtocolV2.CapTwoKeys | ProtocolV2.CapAnyCut));
        Assert.Equal(0UL, client.NegotiatedCapabilities & ProtocolV2.CapBack);
        Assert.False(client.SupportsCapBack);
        await RoundTripTcpAsync(client, echo.TcpPort, 0x44, timeout.Token);
        await Task.Delay(800, timeout.Token);
        Assert.False(client.IsResting);
        Assert.False(host.IsSessionResting(client.SessionId));
        await RoundTripTcpAsync(client, echo.TcpPort, 0x55, timeout.Token);
    }

    private static async Task RoundTripTcpAsync(RelayStreamClient client, int port, byte seed, CancellationToken ct)
    {
        byte[] payload = new byte[4096];
        new Random(seed).NextBytes(payload);
        await using Stream stream = await client.OpenStreamAsync("127.0.0.1", port, ct);
        await stream.WriteAsync(payload, ct);
        byte[] echoed = new byte[payload.Length];
        await stream.ReadExactlyAsync(echoed, ct);
        Assert.Equal(payload, echoed);
    }

    private static async Task WaitForRestAsync(RelayStreamClient client, RelayTransportHost host, uint sessionId, CancellationToken ct)
    {
        DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(10);
        while (DateTime.UtcNow < deadline && !(client.IsResting && host.IsSessionResting(sessionId)))
            await Task.Delay(20, ct);
        Assert.True(client.IsResting, "client did not put its idle look session to rest");
        Assert.True(host.IsSessionResting(sessionId), "server did not retain the idle CapBack session");
    }

    private sealed class EchoFixture : IAsyncDisposable
    {
        private readonly TcpListener _tcp = new(IPAddress.Loopback, 0);
        private readonly UdpClient _udp = new(new IPEndPoint(IPAddress.Loopback, 0));
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _tcpLoop;
        private readonly Task _udpLoop;

        public EchoFixture()
        {
            _tcp.Start();
            TcpPort = ((IPEndPoint)_tcp.LocalEndpoint).Port;
            UdpPort = ((IPEndPoint)_udp.Client.LocalEndPoint!).Port;
            _tcpLoop = Task.Run(TcpLoopAsync);
            _udpLoop = Task.Run(UdpLoopAsync);
        }

        public int TcpPort { get; }
        public int UdpPort { get; }

        private async Task TcpLoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient accepted;
                try { accepted = await _tcp.AcceptTcpClientAsync(_cts.Token); }
                catch (Exception) { return; }
                _ = Task.Run(async () =>
                {
                    using (accepted)
                    {
                        try
                        {
                            NetworkStream stream = accepted.GetStream();
                            byte[] buffer = new byte[16 * 1024];
                            while (true)
                            {
                                int n = await stream.ReadAsync(buffer, _cts.Token);
                                if (n == 0) break;
                                await stream.WriteAsync(buffer.AsMemory(0, n), _cts.Token);
                            }
                        }
                        catch (Exception) { }
                    }
                });
            }
        }

        private async Task UdpLoopAsync()
        {
            try
            {
                while (!_cts.IsCancellationRequested)
                {
                    UdpReceiveResult datagram = await _udp.ReceiveAsync(_cts.Token);
                    await _udp.SendAsync(datagram.Buffer, datagram.RemoteEndPoint, _cts.Token);
                }
            }
            catch (Exception) { }
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            _tcp.Stop();
            _udp.Dispose();
            try { await _tcpLoop; } catch { }
            try { await _udpLoop; } catch { }
            _cts.Dispose();
        }
    }
}
