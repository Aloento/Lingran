using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using TsubasaSharp.Carrier;
using TsubasaSharp.Cli;
using TsubasaSharp.Client.Core;
using TsubasaSharp.Client.Relay;
using TsubasaSharp.Crypto;
using TsubasaSharp.L3Vpn;
using TsubasaSharp.Protocol;
using TsubasaSharp.Transport;

namespace TsubasaSharp.Protocol.Tests;

public sealed partial class CliServerProductTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Gateway_StreamAndRawIpClients_ShareUnifiedServerAndKeyring(bool namedPeer)
    {
        using var dir = new TempDir();
        int port = GetUnusedUdpPort();
        const string alicePassword = "unified-alice-stream-password-0123456789-abcdef";
        ServerPeerConfigFile alice = new()
        {
            Name = "alice",
            Password = alicePassword,
            AllowedClientPrefixes = new[] { "10.111.222.5/32", "fd74:7375:6261::5/128" },
        };
        ServerConfigFile config = namedPeer
            ? LatestTestConfig(peers: new[] { alice }, password: null, listenPort: port)
            : LatestTestConfig(listenPort: port);
        IPAddress clientV4 = IPAddress.Parse(namedPeer ? "10.111.222.5" : "10.111.222.1");
        IPAddress clientV6 = IPAddress.Parse(namedPeer ? "fd74:7375:6261::5" : "fd74:7375:6261::1");
        IPAddress gatewayV4 = IPAddress.Parse("10.111.222.2");
        IPAddress gatewayV6 = IPAddress.Parse("fd74:7375:6261::2");
        byte[] psk = PasswordKeyDerivation.DerivePsk(namedPeer ? alicePassword : config.Password!);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
        await using var gateway = new LatestLayer3Gateway(config.ListenEndpoint, config, credentials);
        await gateway.StartAsync(timeout.Token);
        await using var tcpEcho = new TcpLoopbackEchoServer(IPAddress.Loopback);
        try
        {
            await using var raw = new UdpTransportClient(gateway.LocalEndPoint,
                RawClientOptions(psk, config, new InnerPrefix(clientV4, 32), new InnerPrefix(clientV6, 128)));
            await raw.StartAsync(timeout.Token);
            await using RelayStreamClient relay = await RelayStreamClient.ConnectAsync(
                gateway.LocalEndPoint, psk,
                options: new RelayStreamClientOptions
                {
                    Carrier = CarrierSelectionMode.Udp,
                    HandshakeTimeout = TimeSpan.FromSeconds(10),
                }, ct: timeout.Token);
            Assert.True(relay.UsesUpstreamStreams);
            Assert.NotEqual(0UL, relay.NegotiatedCapabilities & ProtocolV2.CapStream);
            Assert.NotEqual(0UL, relay.NegotiatedCapabilities & ProtocolV2.CapDatagram);
            Assert.Equal(0UL, relay.NegotiatedCapabilities & ProtocolV2.CapTsm);
            Assert.Equal(gateway.LocalEndPoint, raw.ServerEndPoint);
            await WaitUntilCliAsync(() => gateway.Sessions.Count(session => session.IsEstablished) == 2,
                "stream and raw-IP sessions on the unified gateway");
            ServerSessionInfo streamSession = Assert.Single(gateway.Sessions, session => session.ClientPrefixes.Count == 0);
            ServerSessionInfo rawSession = Assert.Single(gateway.Sessions, session => session.ClientPrefixes.Count == 2);
            Assert.Equal(namedPeer ? "alice" : "", streamSession.PeerName ?? string.Empty);
            Assert.Equal(namedPeer ? "alice" : "", rawSession.PeerName ?? string.Empty);

            await AssertRelayTcpEchoAsync(relay, tcpEcho.Port, 96 * 1024, 73, timeout.Token);
            await AssertEchoRoundTripAsync(raw, clientV4, gatewayV4, "unified-raw-v4", timeout.Token);
            await AssertEchoRoundTripAsync(raw, clientV6, gatewayV6, "unified-raw-v6", timeout.Token);
            await AssertRelayTcpEchoAsync(relay, tcpEcho.Port, 4096, 91, timeout.Token);

            LatestLayer3GatewayStatistics stats = gateway.GetStatistics();
            Assert.Equal(2, stats.ActiveSessions);
            Assert.True(stats.EchoReplies >= 2);
            Assert.Equal(0, stats.UnauthorizedSources);
            Assert.Equal(0, stats.OwnershipConflicts);
            Assert.Equal(0, stats.Malformed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(psk);
        }
    }

    [Fact]
    public async Task ServeCommand_UnifiedServer_RunsStreamsAndRawIpOnSameListenerAndRestoresState()
    {
        using var dir = new TempDir();
        int port = GetUnusedUdpPort();
        ServerConfigFile config = LatestTestConfig(listenPort: port);
        Assert.True(config.Streams);
        string configPath = Path.Combine(dir.Path, "server.json");
        string statePath = Path.Combine(dir.Path, "serve.state.json");
        await File.WriteAllTextAsync(configPath, config.Serialize());
        byte[] psk = PasswordKeyDerivation.DerivePsk(config.Password!);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        Task<int> serve = ServeCommand.RunAsync(new[] { "--config", configPath, "--state-file", statePath }, timeout.Token);
        IPAddress clientV4 = IPAddress.Parse("10.111.222.1");
        IPAddress clientV6 = IPAddress.Parse("fd74:7375:6261::1");
        await using var tcpEcho = new TcpLoopbackEchoServer(IPAddress.Loopback);
        try
        {
            JsonElement running = await WaitForStateFileAsync(statePath, "running", serveTask: serve);
            Assert.Equal("running", running.GetProperty("state").GetString());
            var endpoint = new IPEndPoint(IPAddress.Loopback, port);
            await using var raw = new UdpTransportClient(endpoint,
                RawClientOptions(psk, config, new InnerPrefix(clientV4, 32), new InnerPrefix(clientV6, 128)));
            await raw.StartAsync(timeout.Token);
            await using RelayStreamClient relay = await RelayStreamClient.ConnectAsync(
                endpoint, psk,
                options: new RelayStreamClientOptions
                {
                    Carrier = CarrierSelectionMode.Udp,
                    HandshakeTimeout = TimeSpan.FromSeconds(10),
                }, ct: timeout.Token);
            Assert.NotEqual(0UL, relay.NegotiatedCapabilities & ProtocolV2.CapStream);
            await AssertRelayTcpEchoAsync(relay, tcpEcho.Port, 48 * 1024, 37, timeout.Token);
            await AssertEchoRoundTripAsync(raw, clientV4, IPAddress.Parse("10.111.222.2"), "serve-unified-v4", timeout.Token);
            await AssertEchoRoundTripAsync(raw, clientV6, IPAddress.Parse("fd74:7375:6261::2"), "serve-unified-v6", timeout.Token);
            await AssertRelayTcpEchoAsync(relay, tcpEcho.Port, 2048, 53, timeout.Token);

            await timeout.CancelAsync();
            int exitCode = await serve.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Equal(0, exitCode);
            JsonElement stopped = await WaitForStateFileAsync(statePath, "stopped");
            Assert.Equal("stopped", stopped.GetProperty("state").GetString());
        }
        finally
        {
            if (!serve.IsCompleted)
            {
                await timeout.CancelAsync();
                try { await serve.WaitAsync(TimeSpan.FromSeconds(10)); } catch (Exception) { }
            }
            CryptographicOperations.ZeroMemory(psk);
        }
    }

    [Fact]
    public async Task Gateway_StreamsDisabled_IsRawOnlyAndRejectsRelayClient()
    {
        int port = GetUnusedUdpPort();
        ServerConfigFile config = LatestTestConfig(listenPort: port, streams: false);
        byte[] psk = PasswordKeyDerivation.DerivePsk(config.Password!);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
        await using var gateway = new LatestLayer3Gateway(config.ListenEndpoint, config, credentials);
        await gateway.StartAsync(timeout.Token);
        try
        {
            IPAddress clientV4 = IPAddress.Parse("10.111.222.1");
            await using var raw = new UdpTransportClient(gateway.LocalEndPoint,
                RawClientOptions(psk, config, new InnerPrefix(clientV4, 32)));
            await raw.StartAsync(timeout.Token);
            await AssertEchoRoundTripAsync(raw, clientV4, IPAddress.Parse("10.111.222.2"), "raw-only-before-stream", timeout.Token);
            InvalidOperationException failure = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            {
                await using RelayStreamClient unexpected = await RelayStreamClient.ConnectAsync(
                    gateway.LocalEndPoint, psk,
                    options: new RelayStreamClientOptions { Carrier = CarrierSelectionMode.Udp, HandshakeTimeout = TimeSpan.FromSeconds(5) },
                    ct: timeout.Token);
            });
            Assert.Contains("CapStream", failure.Message, StringComparison.Ordinal);
            await AssertEchoRoundTripAsync(raw, clientV4, IPAddress.Parse("10.111.222.2"), "raw-only-after-stream-reject", timeout.Token);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(psk);
        }
    }

    [Fact]
    public async Task SetupServer_StreamsOff_GeneratesRawIpOnlyUnifiedConfigAndRejectsInvalidValues()
    {
        using var dir = new TempDir();
        int port = GetUnusedUdpPort();
        string configPath = Path.Combine(dir.Path, "raw-only.json");
        string uriPath = Path.Combine(dir.Path, "raw-only.uri");
        CliResult result = await RunCliAsync(new[]
        {
            "setup", "server", "--port", port.ToString(), "--host", "127.0.0.1",
            "--listen", "127.0.0.1:" + port, "--streams", "off",
            "--config", configPath, "--uri-file", uriPath, "--json",
        });
        Assert.Equal(0, result.ExitCode);
        Assert.Equal(string.Empty, result.Stderr);
        using (JsonDocument document = JsonDocument.Parse(result.Stdout))
        {
            JsonElement output = document.RootElement;
            Assert.True(output.GetProperty("ok").GetBoolean());
            Assert.False(output.GetProperty("streams").GetBoolean());
            Assert.Equal(JsonValueKind.Null, output.GetProperty("shareUri").ValueKind);
        }
        ServerConfigFile config = ServerConfigFile.Load(configPath);
        Assert.False(config.Streams);
        TransportOptions transport = config.ToTransportOptions();
        Assert.False(transport.StreamLaneEnabled);
        Assert.False(transport.StreamDatagramEnabled);
        Assert.False(transport.StreamCap310Enabled);
        Assert.True(transport.UdpListenerEnabled);
        Assert.True(File.Exists(uriPath));

        CliResult invalid = await RunCliAsync(new[] { "setup", "server", "--port", port.ToString(), "--streams", "maybe" });
        Assert.Equal(2, invalid.ExitCode);
        Assert.Contains("--streams must be on or off", invalid.Stderr, StringComparison.Ordinal);
    }

    private static async Task AssertRelayTcpEchoAsync(RelayStreamClient relay, int targetPort, int size, int seed,
        CancellationToken cancellationToken)
    {
        byte[] payload = new byte[size];
        new Random(seed).NextBytes(payload);
        await using Stream stream = await relay.OpenStreamAsync("127.0.0.1", targetPort, cancellationToken);
        Task<byte[]> reading = Task.Run(async () =>
        {
            byte[] echoed = new byte[payload.Length];
            await stream.ReadExactlyAsync(echoed, cancellationToken);
            return echoed;
        }, cancellationToken);
        await stream.WriteAsync(payload, cancellationToken);
        Assert.Equal(payload, await reading.WaitAsync(TimeSpan.FromSeconds(15), cancellationToken));
    }
}
