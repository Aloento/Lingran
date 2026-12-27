using System.Net;
using System.Net.Sockets;
using TsubasaSharp.Carrier;
using TsubasaSharp.Cli;
using TsubasaSharp.Client.Relay;
using TsubasaSharp.Crypto;
using TsubasaSharp.Look;
using TsubasaSharp.Obfs;
using TsubasaSharp.Protocol;
using TsubasaSharp.Transport;

namespace TsubasaSharp.Protocol.Tests;

public sealed class CliLookRelayTransportTests
{
    private const string SamplePassword = "look-relay-extra-transport-password-0123456789";
    private const ulong PublicCapabilities = ProtocolV2.UpstreamImplementedCapabilities | ProtocolV2.CapDatagramPacket;
    // CapTwoKeys is negotiated only on a repeat contact and is masked from the comparison;
    // CapAnyCut is announced on every Look hello.
    private const ulong LookCapabilities = PublicCapabilities | ProtocolV2.CapBack | ProtocolV2.CapAnyCut;

    [Fact]
    public async Task QuicLookRelay_UdpTargetEchoesAndKeepsSessionAfterFlowClose()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        byte[] psk = PasswordKeyDerivation.DerivePsk(SamplePassword);
        var relayEndPoint = new IPEndPoint(IPAddress.Loopback, GetFreeUdpPort());
        using var lookSite = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var lookSiteEndPoint = (IPEndPoint)lookSite.Client.LocalEndPoint!;
        using var relayCts = new CancellationTokenSource();
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<int> relayTask = Task.Run(() => StreamRelayRuntime.RunRelayAsync(
            relayEndPoint, psk, relayCts.Token, lookSite: lookSiteEndPoint, onReady: () => ready.TrySetResult()));
        await using var echo = new UdpEchoServer();
        RelayStreamClient? client = null;
        try
        {
            await ready.Task.WaitAsync(TimeSpan.FromSeconds(30), timeout.Token);
            client = await ConnectWithRetryAsync(relayTask, relayEndPoint, psk, look: true, timeout.Token);
            Assert.Equal(LookCapabilities, client.NegotiatedCapabilities & ~ProtocolV2.CapTwoKeys);
            Assert.True(client.SupportsCapBack);

            await using (RelayUdpFlow flow = await client.OpenUdpAsync("127.0.0.1", echo.Port, timeout.Token))
            {
                byte[] payload = new byte[512];
                new Random(312).NextBytes(payload);
                await flow.SendAsync(payload, timeout.Token);
                RelayUdpDatagram? received = await flow.ReceiveAsync(TimeSpan.FromSeconds(10));
                Assert.True(received.HasValue, "Timed out waiting for UDP echo through the QUIC look relay.");
                Assert.Equal(payload, received.Value.Payload.ToArray());
            }

            Assert.True(client.IsAlive);
            await using (RelayUdpFlow next = await client.OpenUdpAsync("127.0.0.1", echo.Port, timeout.Token))
            {
                byte[] again = "second UDP flow after reset"u8.ToArray();
                await next.SendAsync(again, timeout.Token);
                RelayUdpDatagram? received = await next.ReceiveAsync(TimeSpan.FromSeconds(10));
                Assert.True(received.HasValue, "The relay session did not accept a second QUIC look UDP flow.");
                Assert.Equal(again, received.Value.Payload.ToArray());
            }
        }
        finally
        {
            if (client is not null) await client.DisposeAsync();
            relayCts.Cancel();
            Assert.Equal(0, await relayTask.WaitAsync(TimeSpan.FromSeconds(20)));
        }
    }

    [Fact]
    public async Task MixedWrappers_PlainObfsAndLookClientsShareOneAutoDetectingRelay()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(120));
        byte[] psk = PasswordKeyDerivation.DerivePsk(SamplePassword);
        var relayEndPoint = new IPEndPoint(IPAddress.Loopback, GetFreeUdpPort());
        using var obfs = new ObfsCodec(psk, ObfsPrefixStyle.Random);
        using var lookSite = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var lookSiteEndPoint = (IPEndPoint)lookSite.Client.LocalEndPoint!;
        using var relayCts = new CancellationTokenSource();
        var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<int> relayTask = Task.Run(() => StreamRelayRuntime.RunRelayAsync(
            relayEndPoint, psk, relayCts.Token, obfs: obfs, lookSite: lookSiteEndPoint, onReady: () => ready.TrySetResult()));
        await using var echo = new TcpEchoServer();
        try
        {
            await ready.Task.WaitAsync(TimeSpan.FromSeconds(30), timeout.Token);
            foreach ((string name, ObfsCodec? codec, bool look) in new[]
            {
                ("plain", (ObfsCodec?)null, false),
                ("obfs", obfs, false),
                ("look", null, true),
            })
            {
                RelayStreamClient client = await ConnectWithRetryAsync(relayTask, relayEndPoint, psk, look, timeout.Token, codec);
                try
                {
                    Assert.Equal(look ? LookCapabilities : PublicCapabilities, client.NegotiatedCapabilities & ~(look ? ProtocolV2.CapTwoKeys : 0UL));
                    Assert.Equal(look, client.SupportsCapBack);
                    byte[] payload = new byte[16_384];
                    new Random(name.GetHashCode(StringComparison.Ordinal)).NextBytes(payload);
                    await using Stream stream = await client.OpenStreamAsync("127.0.0.1", echo.Port, timeout.Token);
                    await stream.WriteAsync(payload, timeout.Token);
                    byte[] echoed = new byte[payload.Length];
                    await stream.ReadExactlyAsync(echoed, timeout.Token);
                    Assert.Equal(payload, echoed);
                }
                finally
                {
                    await client.DisposeAsync();
                }
            }
        }
        finally
        {
            relayCts.Cancel();
            await ObserveStoppedAsync(relayTask);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task QuicLookRelay_JoinsAdditionalPublicTransportPath(bool returning)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(75));
        byte[] psk = PasswordKeyDerivation.DerivePsk(SamplePassword);
        using var lookSite = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        await using var host = new RelayTransportHost(new IPEndPoint(IPAddress.Loopback, 0), psk, 8, null, null,
            lookSite: (IPEndPoint)lookSite.Client.LocalEndPoint!);
        await host.StartAsync(timeout.Token);
        await using var echo = new TcpEchoServer();
        RelayStreamClient? client = null;
        try
        {
            client = await RelayStreamClient.ConnectAsync(host.LocalEndPoint, psk, options: new RelayStreamClientOptions
            {
                LookName = "www.example.test",
                LookReturning = returning,
                Paths = 2,
                HandshakeTimeout = TimeSpan.FromSeconds(15),
            }, ct: timeout.Token);
            Assert.Equal(LookCapabilities, client.NegotiatedCapabilities & ~ProtocolV2.CapTwoKeys);
            Assert.Equal(new byte[] { 0, 1 }, client.ActivePaths.Order());

            DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(15);
            bool receivedOnSecondPath = false;
            while (DateTime.UtcNow < deadline)
            {
                if (host.GetPathStatistics(client.SessionId).Any(s => s.Path == 1 && s.ReceivedPackets > 0 && s.SentPackets > 0))
                {
                    receivedOnSecondPath = true;
                    break;
                }
                await Task.Delay(25, timeout.Token);
            }
            Assert.True(receivedOnSecondPath, "The relay did not adopt and answer the authenticated QUIC look path 1 carrier.");
            Assert.Contains((byte)1, host.GetActivePaths(client.SessionId));

            byte[] payload = new byte[32_768];
            new Random(312).NextBytes(payload);
            await using Stream stream = await client.OpenStreamAsync("127.0.0.1", echo.Port, timeout.Token);
            await stream.WriteAsync(payload, timeout.Token);
            byte[] echoed = new byte[payload.Length];
            await stream.ReadExactlyAsync(echoed, timeout.Token);
            Assert.Equal(payload, echoed);
        }
        finally
        {
            if (client is not null) await client.DisposeAsync();
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ThreePathSession_UsesEveryPathForEchoTrafficAndReceivesReplies(bool look)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        byte[] psk = PasswordKeyDerivation.DerivePsk(SamplePassword);
        using var lookSite = look ? new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)) : null;
        await using var host = new RelayTransportHost(new IPEndPoint(IPAddress.Loopback, 0), psk, 8, null, null,
            lookSite: look ? (IPEndPoint)lookSite!.Client.LocalEndPoint! : null);
        await host.StartAsync(timeout.Token);
        await using var echo = new TcpEchoServer();
        RelayStreamClient? client = null;
        try
        {
            client = await RelayStreamClient.ConnectAsync(host.LocalEndPoint, psk, options: new RelayStreamClientOptions
            {
                LookName = look ? "www.example.test" : null,
                Paths = 3,
                HandshakeTimeout = TimeSpan.FromSeconds(15),
            }, ct: timeout.Token);
            Assert.Equal(new byte[] { 0, 1, 2 }, client.ActivePaths.Order());
            Assert.Equal(look ? LookCapabilities : PublicCapabilities, client.NegotiatedCapabilities & ~(look ? ProtocolV2.CapTwoKeys : 0UL));

            // The relay adopts each additional path only after an authenticated packet arrives
            // from its source address, and must answer on that same path.
            DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(20);
            while (DateTime.UtcNow < deadline)
            {
                IReadOnlyList<TransportPathStatistics> adopted = host.GetPathStatistics(client.SessionId);
                if (new byte[] { 1, 2 }.All(path => adopted.Any(state =>
                        state.Path == path && state.Enabled && state.ReceivedPackets > 0 && state.SentPackets > 0)))
                    break;
                await Task.Delay(25, timeout.Token);
            }
            IReadOnlyList<TransportPathStatistics> serverBeforeEcho = host.GetPathStatistics(client.SessionId);
            Assert.All(new byte[] { 1, 2 }, path => Assert.Contains(serverBeforeEcho,
                state => state.Path == path && state.Enabled && state.ReceivedPackets > 0 && state.SentPackets > 0));

            byte[] payload = new byte[131_072];
            new Random(312).NextBytes(payload);
            await using (Stream stream = await client.OpenStreamAsync("127.0.0.1", echo.Port, timeout.Token))
            {
                await stream.WriteAsync(payload, timeout.Token);
                byte[] echoed = new byte[payload.Length];
                await stream.ReadExactlyAsync(echoed, timeout.Token);
                Assert.Equal(payload, echoed);
            }

            // Keep the session busy until its reports have confirmed, for every path, that
            // the client sent to the relay and that the relay received those packets.
            deadline = DateTime.UtcNow + TimeSpan.FromSeconds(20);
            while (DateTime.UtcNow < deadline)
            {
                IReadOnlyList<TransportPathStatistics> stats = client.Transport.PathStatistics;
                if (new byte[] { 0, 1, 2 }.All(path => stats.Any(state =>
                        state.Path == path && state.Enabled && state.SentPackets > 0 && state.ReceivedPackets > 0 &&
                        state.PeerReceivedPackets > 0 && state.HasReport)))
                    break;
                await Task.Delay(25, timeout.Token);
            }
            IReadOnlyList<TransportPathStatistics> clientAfterEcho = client.Transport.PathStatistics;
            IReadOnlyList<TransportPathStatistics> serverAfterEcho = host.GetPathStatistics(client.SessionId);
            foreach (byte path in new byte[] { 0, 1, 2 })
            {
                TransportPathStatistics sent = Assert.Single(clientAfterEcho, state => state.Path == path);
                Assert.True(sent.Enabled, $"client path {path} should stay enabled");
                Assert.False(sent.Dead, $"client path {path} should not be dead");
                Assert.True(sent.SentPackets > 0, $"client should send on path {path}");
                Assert.True(sent.ReceivedPackets > 0, $"client should receive replies on path {path}");
                Assert.True(sent.PeerReceivedPackets > 0, $"the relay report should confirm path {path} was received");
                Assert.True(sent.HasReport, $"client should have a report for path {path}");

                TransportPathStatistics adopted = Assert.Single(serverAfterEcho, state => state.Path == path);
                Assert.True(adopted.Enabled, $"relay path {path} should be enabled");
                Assert.True(adopted.ReceivedPackets > 0, $"relay should authenticate client packets on path {path}");
                Assert.True(adopted.SentPackets > 0, $"relay should answer on path {path}");
            }
        }
        finally
        {
            if (client is not null) await client.DisposeAsync();
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task PlainAndObfsRelay_AddsSecondPathAndCarriesTrafficOverIt(bool useObfs)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(75));
        byte[] psk = PasswordKeyDerivation.DerivePsk(SamplePassword);
        using var obfs = useObfs ? new ObfsCodec(psk, ObfsPrefixStyle.Random) : null;
        await using var host = new RelayTransportHost(new IPEndPoint(IPAddress.Loopback, 0), psk, 8, null, null, obfs: obfs);
        await host.StartAsync(timeout.Token);
        await using var echo = new TcpEchoServer();
        RelayStreamClient? client = null;
        try
        {
            client = await RelayStreamClient.ConnectAsync(host.LocalEndPoint, psk, obfs: obfs, options: new RelayStreamClientOptions
            {
                Paths = 2,
                HandshakeTimeout = TimeSpan.FromSeconds(15),
            }, ct: timeout.Token);
            Assert.Equal(PublicCapabilities, client.NegotiatedCapabilities);
            Assert.Equal(new byte[] { 0, 1 }, client.ActivePaths.Order());

            DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(15);
            bool usedSecondPath = false;
            while (DateTime.UtcNow < deadline)
            {
                if (host.GetPathStatistics(client.SessionId).Any(s => s.Path == 1 && s.ReceivedPackets > 0 && s.SentPackets > 0))
                {
                    usedSecondPath = true;
                    break;
                }
                await Task.Delay(25, timeout.Token);
            }
            Assert.True(usedSecondPath, "The relay did not adopt and answer the additional plain or obfuscated path.");
            Assert.Contains((byte)1, host.GetActivePaths(client.SessionId));

            byte[] payload = new byte[32_768];
            new Random(useObfs ? 312 : 313).NextBytes(payload);
            await using Stream stream = await client.OpenStreamAsync("127.0.0.1", echo.Port, timeout.Token);
            await stream.WriteAsync(payload, timeout.Token);
            byte[] echoed = new byte[payload.Length];
            await stream.ReadExactlyAsync(echoed, timeout.Token);
            Assert.Equal(payload, echoed);
        }
        finally
        {
            if (client is not null) await client.DisposeAsync();
        }
    }

    [Fact]
    public void CliPaths_AppliesToSocks5AndHttpAndRejectsOutOfRangeOrRelay()
    {
        foreach (string command in new[] { "socks5", "http" })
        {
            RunOptions options = CommandLine.Parse([command, "--listen", "127.0.0.1:0", "--server", "127.0.0.1:443", "--password", SamplePassword, "--paths", "3"], _ => null);
            Assert.Equal(3, options.Paths);
        }
        CommandLineException parsed = Assert.Throws<CommandLineException>(() => CommandLine.Parse(["socks5", "--listen", "127.0.0.1:0", "--server", "127.0.0.1:443", "--password", SamplePassword, "--paths", "17"], _ => null));
        Assert.Contains("--paths", parsed.Message);
        CommandLineException relay = Assert.Throws<CommandLineException>(() => CommandLine.Parse(["relay", "--listen", "127.0.0.1:4443", "--password", SamplePassword, "--paths", "2"], _ => null));
        Assert.Contains("--paths", relay.Message);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void QuicLookHandshake_OffersTicketOnlyForReturningLook(bool returning)
    {
        byte[] psk = PasswordKeyDerivation.DerivePsk(SamplePassword);
        using QuicLookClientHandshake handshake = QuicLookClientConnector.CreatePrimaryHandshake(
            psk, "www.example.test", PublicCapabilities, returning, TimeProvider.System);
        Assert.Equal(returning, handshake.Returns);
        Assert.Equal(returning, handshake.EarlyData);
        Assert.Equal(returning, !handshake.Ticket.IsEmpty);
        if (returning)
        {
            // The connector sends one random cover envelope behind the first hello flight.
            byte[] cover = handshake.Early(handshake.Shaper(), new byte[58]);
            Assert.True(cover.Length > 58);
        }
        using QuicLookClientHandshake path = QuicLookClientConnector.CreatePathHandshake(
            psk, "www.example.test", PublicCapabilities, 0x12345678, 3, TimeProvider.System);
        Assert.True(path.Returns);
        Assert.False(path.EarlyData);
        Assert.NotNull(path.Path);
        Assert.True(path.Ticket.Length > 0);
        using QuicLookClientHandshake back = QuicLookClientConnector.CreatePathHandshake(
            psk, "www.example.test", LookCapabilities, 0x12345678, 3, TimeProvider.System, back: true);
        Assert.True(back.Path!.Back);
        Assert.False(back.Gone);
    }

    private static async Task<RelayStreamClient> ConnectWithRetryAsync(
        Task<int> relayTask, IPEndPoint relayEndPoint, byte[] psk, bool look, CancellationToken ct, ObfsCodec? obfs = null)
    {
        DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(90);
        Exception? last = null;
        while (DateTime.UtcNow < deadline)
        {
            ct.ThrowIfCancellationRequested();
            if (relayTask.IsCompleted) throw new Xunit.Sdk.XunitException($"relay stopped before the client connected: {await relayTask}");
            try
            {
                return await RelayStreamClient.ConnectAsync(
                    relayEndPoint, psk, obfs: obfs,
                    options: new RelayStreamClientOptions
                    {
                        LookName = look ? "www.example.test" : null,
                        // Relay startup and hybrid handshakes can be delayed on a loaded CI runner.
                        HandshakeTimeout = TimeSpan.FromSeconds(30),
                    }, ct: ct);
            }
            catch (Exception ex) when (ex is TimeoutException or SocketException or IOException or InvalidOperationException)
            {
                last = ex;
                await Task.Delay(100, ct);
            }
        }
        throw new TimeoutException($"could not connect to the relay within 45 seconds: {last?.Message}");
    }

    private static async Task ObserveStoppedAsync(Task<int> task)
    {
        Assert.Equal(0, await task.WaitAsync(TimeSpan.FromSeconds(20)));
    }

    private static int GetFreeUdpPort()
    {
        using var socket = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)socket.Client.LocalEndPoint!).Port;
    }

    private sealed class TcpEchoServer : IAsyncDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;

        public TcpEchoServer()
        {
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _loop = Task.Run(LoopAsync);
        }

        public int Port { get; }

        private async Task LoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient client;
                try { client = await _listener.AcceptTcpClientAsync(_cts.Token); }
                catch (Exception) when (_cts.IsCancellationRequested) { return; }
                catch (ObjectDisposedException) { return; }
                _ = Task.Run(async () =>
                {
                    using (client)
                    {
                        NetworkStream stream = client.GetStream();
                        byte[] buffer = new byte[16 * 1024];
                        try
                        {
                            while (true)
                            {
                                int read = await stream.ReadAsync(buffer, _cts.Token);
                                if (read == 0) break;
                                await stream.WriteAsync(buffer.AsMemory(0, read), _cts.Token);
                            }
                        }
                        catch (Exception) { }
                    }
                });
            }
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            _listener.Stop();
            try { await _loop; } catch (Exception) { }
            _cts.Dispose();
        }
    }

    private sealed class UdpEchoServer : IAsyncDisposable
    {
        private readonly UdpClient _socket = new(new IPEndPoint(IPAddress.Loopback, 0));
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;

        public UdpEchoServer()
        {
            Port = ((IPEndPoint)_socket.Client.LocalEndPoint!).Port;
            _loop = Task.Run(LoopAsync);
        }

        public int Port { get; }

        private async Task LoopAsync()
        {
            try
            {
                while (true)
                {
                    UdpReceiveResult received = await _socket.ReceiveAsync(_cts.Token);
                    await _socket.SendAsync(received.Buffer, received.RemoteEndPoint, _cts.Token);
                }
            }
            catch (OperationCanceledException) when (_cts.IsCancellationRequested) { }
            catch (ObjectDisposedException) when (_cts.IsCancellationRequested) { }
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            _socket.Dispose();
            try { await _loop; } catch (OperationCanceledException) { } catch (ObjectDisposedException) { }
            _cts.Dispose();
        }
    }
}
