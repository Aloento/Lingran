using System.Net;
using System.Net.Sockets;
using TsubasaSharp.Carrier;
using TsubasaSharp.Cli;
using TsubasaSharp.Client.Relay;
using TsubasaSharp.Crypto;
using TsubasaSharp.Obfs;
using TsubasaSharp.Protocol;

namespace TsubasaSharp.Protocol.Tests;

public sealed class CliCapCarryTests
{
    private const string InnerPassword = "cap-carry-inner-session-password-0123456789";
    private const string OuterPassword = "cap-carry-outer-chain-password-different-9876543210";

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CarriedProxy_TcpAndUdpEchoThroughFinalCarryListener_WithPublicInnerCapsAndCarryOuter(bool obfuscated)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(75));
        CancellationToken ct = timeout.Token;
        byte[] innerPsk = PasswordKeyDerivation.DerivePsk(InnerPassword);
        byte[] outerPsk = PasswordKeyDerivation.DerivePsk(OuterPassword);
        await using var echo = new EchoFixture();
        int port = FreeUdpPort();
        var endpoint = new IPEndPoint(IPAddress.Loopback, port);
        using ObfsCodec? clientObfs = obfuscated ? new ObfsCodec(outerPsk) : null;
        using ObfsCodec? serverObfs = obfuscated ? new ObfsCodec(outerPsk) : null;
        await using var exit = new RelayCarriedExit(new[] { endpoint }, innerPsk, outerPsk, 8, obfs: serverObfs);
        await exit.StartAsync(ct);
        RelayStreamClient? client = null;
        try
        {
            client = await RelayStreamClient.ConnectCarriedAsync(endpoint, outerPsk, innerPsk, obfs: clientObfs, options: new RelayStreamClientOptions
            {
                Carrier = CarrierSelectionMode.Udp,
                HandshakeTimeout = TimeSpan.FromSeconds(15),
                Paths = 2,
            }, ct: ct);
            Assert.True(client.SupportsCapCarry);
            Assert.Equal(ProtocolV2.UpstreamImplementedCapabilities | ProtocolV2.CapDatagramPacket, client.NegotiatedCapabilities);
            Assert.Equal(ProtocolV2.CarryOuterCapabilities | ProtocolV2.CapProbed, client.OuterNegotiatedCapabilities);
            Assert.True(client.ActivePaths.Count >= 1);
            Assert.Contains((byte)0, client.ActivePaths);
            Assert.True(client.SupportsCapDatagram);

            byte[] tcpPayload = new byte[32_768];
            new Random(8501).NextBytes(tcpPayload);
            await using (Stream stream = await client.OpenStreamAsync("127.0.0.1", echo.TcpPort, ct))
            {
                await stream.WriteAsync(tcpPayload, ct);
                byte[] echoed = new byte[tcpPayload.Length];
                await stream.ReadExactlyAsync(echoed, ct);
                Assert.Equal(tcpPayload, echoed);
            }

            await using (RelayUdpFlow flow = await client.OpenUdpAsync("127.0.0.1", echo.UdpPort, ct))
            {
                byte[] datagram = new byte[512];
                new Random(8502).NextBytes(datagram);
                await flow.SendAsync(datagram, ct);
                RelayUdpDatagram? received = await flow.ReceiveAsync(TimeSpan.FromSeconds(10), ct);
                Assert.True(received.HasValue);
                Assert.Equal(datagram, received.Value.Payload.ToArray());
            }
            Assert.True(exit.ActiveChannelCount >= 1);
        }
        finally
        {
            if (client is not null) await client.DisposeAsync();
        }
        await WaitUntilAsync(() => exit.ActiveChannelCount == 0, TimeSpan.FromSeconds(10), ct);
    }

    [Fact]
    public async Task RunRelay_WithCarryListen_KeepsOrdinaryExitAndServesCarriedClientsConcurrently()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(75));
        CancellationToken ct = timeout.Token;
        byte[] innerPsk = PasswordKeyDerivation.DerivePsk(InnerPassword);
        byte[] carryPsk = PasswordKeyDerivation.DerivePsk(OuterPassword);
        await using var echo = new EchoFixture();
        var ordinaryEndpoint = new IPEndPoint(IPAddress.Loopback, FreeUdpPort());
        var carryEndpoint = new IPEndPoint(IPAddress.Loopback, FreeUdpPort());
        using var stopRelay = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<int> relay = Task.Run(() => StreamRelayRuntime.RunRelayAsync(ordinaryEndpoint, innerPsk, stopRelay.Token,
            transport: CarrierSelectionMode.Udp, onReady: () => ready.TrySetResult(), maxPeers: 8,
            carryListens: new[] { carryEndpoint }, carryPsk: carryPsk), ct);
        RelayStreamClient? ordinaryClient = null;
        RelayStreamClient? carriedClient = null;
        try
        {
            await ready.Task.WaitAsync(TimeSpan.FromSeconds(20), ct);
            ordinaryClient = await RelayStreamClient.ConnectAsync(ordinaryEndpoint, innerPsk, options: new RelayStreamClientOptions
            {
                Carrier = CarrierSelectionMode.Udp,
                HandshakeTimeout = TimeSpan.FromSeconds(15),
            }, ct: ct);
            carriedClient = await RelayStreamClient.ConnectCarriedAsync(carryEndpoint, carryPsk, innerPsk, options: new RelayStreamClientOptions
            {
                Carrier = CarrierSelectionMode.Udp,
                HandshakeTimeout = TimeSpan.FromSeconds(15),
            }, ct: ct);
            Assert.Equal(ProtocolV2.UpstreamImplementedCapabilities | ProtocolV2.CapDatagramPacket, ordinaryClient.NegotiatedCapabilities);
            Assert.True(carriedClient.SupportsCapCarry);
            Assert.Equal(ProtocolV2.CarryOuterCapabilities | ProtocolV2.CapProbed, carriedClient.OuterNegotiatedCapabilities);
            Assert.Equal(ProtocolV2.UpstreamImplementedCapabilities | ProtocolV2.CapDatagramPacket, carriedClient.NegotiatedCapabilities);

            foreach (RelayStreamClient proxy in new[] { ordinaryClient, carriedClient })
            {
                byte[] tcpPayload = new byte[8192];
                new Random(8510).NextBytes(tcpPayload);
                await using Stream stream = await proxy.OpenStreamAsync("127.0.0.1", echo.TcpPort, ct);
                await stream.WriteAsync(tcpPayload, ct);
                byte[] echoed = new byte[tcpPayload.Length];
                await stream.ReadExactlyAsync(echoed, ct);
                Assert.Equal(tcpPayload, echoed);
            }
        }
        finally
        {
            if (ordinaryClient is not null) await ordinaryClient.DisposeAsync();
            if (carriedClient is not null) await carriedClient.DisposeAsync();
            stopRelay.Cancel();
            Assert.Equal(0, await relay.WaitAsync(TimeSpan.FromSeconds(20), CancellationToken.None));
        }
    }

    [Fact]
    public async Task Middle_ForwardsCarriedChannelsAndStreamsToFinalCarryListener()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(75));
        CancellationToken ct = timeout.Token;
        byte[] innerPsk = PasswordKeyDerivation.DerivePsk(InnerPassword);
        byte[] carryPsk = PasswordKeyDerivation.DerivePsk(OuterPassword);
        byte[] downstreamPsk = PasswordKeyDerivation.DerivePsk("cap-carry-middle-downstream-password-55667788");
        await using var echo = new EchoFixture();
        var finalEndpoint = new IPEndPoint(IPAddress.Loopback, FreeUdpPort());
        await using var exit = new RelayCarriedExit(new[] { finalEndpoint }, innerPsk, carryPsk, 8);
        await exit.StartAsync(ct);
        await using var middle = new RelayTransportHost(new IPEndPoint(IPAddress.Loopback, 0), downstreamPsk, 8, null, null,
            middle: new RelayMiddleOptions(finalEndpoint, carryPsk));
        await middle.StartAsync(ct);
        RelayStreamClient? client = null;
        try
        {
            client = await RelayStreamClient.ConnectCarriedAsync(middle.LocalEndPoint, downstreamPsk, innerPsk, options: new RelayStreamClientOptions
            {
                Carrier = CarrierSelectionMode.Udp,
                HandshakeTimeout = TimeSpan.FromSeconds(15),
            }, ct: ct);
            Assert.True(client.SupportsCapCarry);
            Assert.Equal(ProtocolV2.UpstreamImplementedCapabilities | ProtocolV2.CapDatagramPacket, client.NegotiatedCapabilities);
            Assert.Equal(ProtocolV2.CarryOuterCapabilities | ProtocolV2.CapProbed, client.OuterNegotiatedCapabilities);

            byte[] tcpPayload = new byte[24_576];
            new Random(8503).NextBytes(tcpPayload);
            await using (Stream stream = await client.OpenStreamAsync("127.0.0.1", echo.TcpPort, ct))
            {
                await stream.WriteAsync(tcpPayload, ct);
                byte[] echoed = new byte[tcpPayload.Length];
                await stream.ReadExactlyAsync(echoed, ct);
                Assert.Equal(tcpPayload, echoed);
            }
            await using (RelayUdpFlow flow = await client.OpenUdpAsync("127.0.0.1", echo.UdpPort, ct))
            {
                byte[] datagram = new byte[384];
                new Random(8504).NextBytes(datagram);
                await flow.SendAsync(datagram, ct);
                RelayUdpDatagram? received = await flow.ReceiveAsync(TimeSpan.FromSeconds(10), ct);
                Assert.True(received.HasValue);
                Assert.Equal(datagram, received.Value.Payload.ToArray());
            }
            Assert.True(exit.ActiveChannelCount >= 1);
        }
        finally
        {
            if (client is not null) await client.DisposeAsync();
        }
    }

    [Fact]
    public void Parse_CarryListenAndViaFlagsAreValidated()
    {
        RunOptions exit = CommandLine.Parse(new[] { "relay", "--listen", "127.0.0.1:4444", "--password", InnerPassword,
            "--carry-listen", "127.0.0.1:41000-41002", "--carry-password", OuterPassword });
        Assert.NotNull(exit.CarryListens);
        Assert.Equal(3, exit.CarryListens!.Count);
        Assert.Equal(41000, exit.CarryListens[0].Port);
        Assert.Equal(41002, exit.CarryListens[2].Port);
        Assert.Equal(OuterPassword, exit.CarryPassword);

        RunOptions proxy = CommandLine.Parse(new[] { "socks5", "--listen", "127.0.0.1:1080", "--via", "127.0.0.1:5000",
            "--via-password", OuterPassword, "--password", InnerPassword, "--obfs" });
        Assert.Equal(5000, proxy.Target!.Port);
        Assert.NotNull(proxy.Via);
        Assert.Equal(OuterPassword, proxy.ViaPassword);
        Assert.Equal(ObfsPrefixStyle.Auto, proxy.Obfs);

        Assert.Throws<CommandLineException>(() => CommandLine.Parse(new[] { "relay", "--listen", "127.0.0.1:4444", "--password", InnerPassword,
            "--carry-listen", "127.0.0.1:41002-41000", "--carry-password", OuterPassword }));
        Assert.Throws<CommandLineException>(() => CommandLine.Parse(new[] { "socks5", "--listen", "127.0.0.1:1080", "--via", "127.0.0.1:5000", "--password", InnerPassword }));
        Assert.Throws<CommandLineException>(() => CommandLine.Parse(new[] { "socks5", "--listen", "127.0.0.1:1080", "--server", "127.0.0.1:5000", "--via", "127.0.0.1:5001", "--via-password", OuterPassword, "--password", InnerPassword }));
        Assert.Throws<CommandLineException>(() => CommandLine.Parse(new[] { "socks5", "--listen", "127.0.0.1:1080", "--via", "127.0.0.1:5000", "--via-password", OuterPassword, "--password", InnerPassword, "--hops" }));
    }

    private static int FreeUdpPort()
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)socket.LocalEndPoint!).Port;
    }

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout, CancellationToken ct)
    {
        long deadline = Environment.TickCount64 + (long)timeout.TotalMilliseconds;
        while (!condition())
        {
            if (Environment.TickCount64 >= deadline) throw new TimeoutException("condition did not become true in time");
            await Task.Delay(20, ct);
        }
    }

    private sealed class EchoFixture : IAsyncDisposable
    {
        private readonly TcpListener _tcp;
        private readonly UdpClient _udp;
        private readonly CancellationTokenSource _stop = new();
        private readonly Task _tcpTask;
        private readonly Task _udpTask;
        public int TcpPort => ((IPEndPoint)_tcp.LocalEndpoint).Port;
        public int UdpPort => ((IPEndPoint)_udp.Client.LocalEndPoint!).Port;

        public EchoFixture()
        {
            _tcp = new TcpListener(IPAddress.Loopback, 0);
            _tcp.Start();
            _udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            _tcpTask = RunTcpAsync();
            _udpTask = RunUdpAsync();
        }

        private async Task RunTcpAsync()
        {
            try
            {
                while (!_stop.IsCancellationRequested)
                {
                    TcpClient accepted = await _tcp.AcceptTcpClientAsync(_stop.Token);
                    _ = Task.Run(async () =>
                    {
                        using (accepted)
                        {
                            try
                            {
                                NetworkStream stream = accepted.GetStream();
                                byte[] buffer = new byte[8192];
                                int read;
                                while ((read = await stream.ReadAsync(buffer, _stop.Token)) > 0)
                                    await stream.WriteAsync(buffer.AsMemory(0, read), _stop.Token);
                                accepted.Client.Shutdown(SocketShutdown.Send);
                            }
                            catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or ObjectDisposedException) { }
                        }
                    });
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException) { }
        }

        private async Task RunUdpAsync()
        {
            try
            {
                while (!_stop.IsCancellationRequested)
                {
                    UdpReceiveResult got = await _udp.ReceiveAsync(_stop.Token);
                    await _udp.SendAsync(got.Buffer, got.RemoteEndPoint, _stop.Token);
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException) { }
        }

        public async ValueTask DisposeAsync()
        {
            _stop.Cancel();
            _tcp.Stop(); _udp.Dispose();
            try { await Task.WhenAll(_tcpTask, _udpTask); } catch { }
            _stop.Dispose();
        }
    }
}
