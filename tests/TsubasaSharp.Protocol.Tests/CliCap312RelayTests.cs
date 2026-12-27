using System.Net;
using System.Net.Sockets;
using TsubasaSharp.Carrier;
using TsubasaSharp.Cli;
using TsubasaSharp.Client.Relay;
using TsubasaSharp.Crypto;
using TsubasaSharp.FakeTcp;
using TsubasaSharp.Look;
using TsubasaSharp.Obfs;
using TsubasaSharp.Protocol;

namespace TsubasaSharp.Protocol.Tests;

public sealed class CliCap312RelayTests
{
    private const string SamplePassword = "cap312-relay-test-password-0123456789";

    [Fact]
    public void Parse_Cap312Flag_IsRejectedAsUnknown()
    {
        CommandLineException error = Assert.Throws<CommandLineException>(() => CommandLine.Parse(
            new[] { "relay", "--listen", "127.0.0.1:42000", "--password", SamplePassword, "--cap312" }, _ => null));
        Assert.Contains("unknown option '--cap312'", error.Message);
        Assert.Equal("relay", CommandLine.Parse(new[] { "relay", "--listen", "127.0.0.1:42000", "--password", SamplePassword }, _ => null).Command);
    }

    [Fact]
    public async Task DefaultRelay_NegotiatesCap312AndShortHeaders()
    {
        var result = await RoundTripAsync();
        Assert.True(result.SupportsCap312);
        Assert.Equal(ProtocolV2.Cap312, result.NegotiatedCapabilities & ProtocolV2.Cap312);
        Assert.True(result.UsesUpstreamStreams);
        Assert.NotEqual(0UL, result.NegotiatedCapabilities & ProtocolV2.CapStream);
        Assert.NotEqual(0UL, result.NegotiatedCapabilities & ProtocolV2.CapDatagram);
        Assert.NotEqual(0UL, result.NegotiatedCapabilities & ProtocolV2.Cap310);
        Assert.Equal(0UL, result.NegotiatedCapabilities & ProtocolV2.CapTsm);
        Assert.Equal(ProtocolV2.UpstreamImplementedCapabilities | ProtocolV2.CapDatagramPacket, result.NegotiatedCapabilities);
    }

    [Fact]
    public async Task UdpRelay_Cap312UpstreamStreams_RoundTripsWithShortNegotiatedHeaders()
    {
        var result = await RoundTripAsync();
        Assert.True(result.SupportsCap312);
        Assert.NotEqual(0UL, result.NegotiatedCapabilities & ProtocolV2.CapStream);
        Assert.Equal(0UL, result.NegotiatedCapabilities & ProtocolV2.CapTsm);
    }




    [Fact]
    public async Task ShapeWithoutSite_IsRejectedBeforeListening()
    {
        byte[] psk = PasswordKeyDerivation.DerivePsk(SamplePassword);
        var listen = new IPEndPoint(IPAddress.Loopback, GetFreeUdpPort());
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await Assert.ThrowsAsync<ArgumentException>(() => StreamRelayRuntime.RunRelayAsync(listen, psk, cts.Token, lookShape: QuicLookServerShapes.Default));
        Assert.False(cts.IsCancellationRequested);
    }

    [Fact]
    public async Task FakeTcpWithoutLookSite_UsesPlainCarrierOrReportsPlatformUnsupported()
    {
        byte[] psk = PasswordKeyDerivation.DerivePsk(SamplePassword);
        var listen = new IPEndPoint(IPAddress.Loopback, GetFreeUdpPort());
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        Task<int> relay = StreamRelayRuntime.RunRelayAsync(listen, psk, cts.Token, transport: CarrierSelectionMode.FakeTcp);
        if (!FakeTcpCapabilities.Probe(listen.AddressFamily).Supported)
        {
            PlatformNotSupportedException error = await Assert.ThrowsAsync<PlatformNotSupportedException>(() => relay);
            Assert.Contains("fake-TCP relay ingress is unavailable", error.Message);
            return;
        }
        await Task.Delay(100, cts.Token);
        Assert.False(relay.IsCompleted);
        cts.Cancel();
        Assert.Equal(0, await relay);
    }

    [Fact]
    public async Task QuicLookRelay_RoundTripsThroughAdoptedPublicTransportSession()
    {
        RoundTripResult result = await RoundTripAsync(useLook: true);
        Assert.True(result.SupportsCap312);
        Assert.True(result.UsesUpstreamStreams);
        Assert.Equal((ProtocolV2.LookImplementedCapabilities & ~ProtocolV2.CapTwoKeys) | ProtocolV2.CapDatagramPacket, result.NegotiatedCapabilities & ~ProtocolV2.CapTwoKeys);
        Assert.Equal(0UL, result.NegotiatedCapabilities & ProtocolV2.PrivateCapabilitiesMask);
    }

    [Theory]
    [InlineData(ObfsPrefixStyle.Random)]
    [InlineData(ObfsPrefixStyle.TlsRecord)]
    public async Task ObfsRelay_RoundTripsWithAutoDetectingServer(ObfsPrefixStyle style)
    {
        RoundTripResult result = await RoundTripAsync(style);
        Assert.True(result.SupportsCap312);
        Assert.True(result.UsesUpstreamStreams);
        Assert.Equal(ProtocolV2.CapPq | ProtocolV2.CapStream | ProtocolV2.CapDatagram | ProtocolV2.Cap310 | ProtocolV2.Cap312 | ProtocolV2.CapWaits | ProtocolV2.CapDatagramPacket, result.NegotiatedCapabilities);
        Assert.Equal(0UL, result.NegotiatedCapabilities & ProtocolV2.PrivateCapabilitiesMask);
    }

    private static async Task<RoundTripResult> RoundTripAsync(
        ObfsPrefixStyle? obfsStyle = null, bool useLook = false,
        CarrierSelectionMode transport = CarrierSelectionMode.Udp)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        CancellationToken ct = timeout.Token;
        byte[] psk = PasswordKeyDerivation.DerivePsk(SamplePassword);
        var relayEndPoint = new IPEndPoint(IPAddress.Loopback, GetFreeUdpPort());
        using ObfsCodec? obfs = obfsStyle is { } style ? new ObfsCodec(psk, style) : null;
        using UdpClient? lookSite = useLook ? new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)) : null;
        IPEndPoint? lookSiteEndPoint = lookSite is null ? null : (IPEndPoint)lookSite.Client.LocalEndPoint!;
        using var relayCts = new CancellationTokenSource();
        Task<int> relayTask = Task.Run(() => StreamRelayRuntime.RunRelayAsync(
            relayEndPoint, psk, relayCts.Token, obfs: obfs, transport: transport,
            lookSite: lookSiteEndPoint));
        await using var echo = new Cap312EchoServer();
        RelayStreamClient? client = null;
        RoundTripResult? outcome = null;
        byte[] payload = new byte[32_768];
        new Random(312).NextBytes(payload);
        try
        {
            await Task.Delay(200, ct);
            client = await ConnectWithRetryAsync(relayTask, relayEndPoint, psk, obfs, useLook, transport, ct);
            Assert.True(client.UsesUpstreamStreams);
            await using (Stream stream = await client.OpenStreamAsync("127.0.0.1", echo.Port, ct))
            {
                await stream.WriteAsync(payload, ct);
                byte[] echoed = new byte[payload.Length];
                await stream.ReadExactlyAsync(echoed, ct);
                Assert.Equal(payload, echoed);
            }
            outcome = new RoundTripResult(client.NegotiatedCapabilities, client.SupportsCap312, client.UsesUpstreamStreams, client.SelectedCarrier);
        }
        finally
        {
            if (client is not null) await client.DisposeAsync();
            relayCts.Cancel();
            await ObserveStoppedAsync(relayTask);
        }
        return outcome!;
    }

    private sealed record RoundTripResult(ulong NegotiatedCapabilities, bool SupportsCap312, bool UsesUpstreamStreams, CarrierKind SelectedCarrier);

    private static async Task<RelayStreamClient> ConnectWithRetryAsync(Task<int> relayTask, IPEndPoint relayEndPoint, byte[] psk,
        ObfsCodec? obfs, bool useLook, CarrierSelectionMode transport, CancellationToken ct)
    {
        DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(45);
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
                        Carrier = transport,
                        LookName = useLook ? "www.example.test" : null,
                        HandshakeTimeout = TimeSpan.FromSeconds(10),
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
        try
        {
            Assert.Equal(0, await task.WaitAsync(TimeSpan.FromSeconds(20)));
        }
        catch (TimeoutException)
        {
            throw new Xunit.Sdk.XunitException("relay did not stop within 20 seconds after cancellation");
        }
    }

    private static int GetFreeUdpPort()
    {
        using var socket = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)socket.Client.LocalEndPoint!).Port;
    }

    private sealed class Cap312EchoServer : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;

        public Cap312EchoServer()
        {
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _loop = Task.Run(AcceptLoopAsync);
        }

        public int Port { get; }

        private async Task AcceptLoopAsync()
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
                        catch (Exception)
                        {
                        }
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
}
