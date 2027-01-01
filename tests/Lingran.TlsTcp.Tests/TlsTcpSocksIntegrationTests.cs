using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json.Nodes;
using Lingran.Auth;
using Lingran.QuicStreams;
using Lingran.ClientHost;
using Lingran.Config;
using Lingran.Exit;
using Lingran.Policy;
using ClientHostType = Lingran.ClientHost.ClientHost;

namespace Lingran.TlsTcp.Tests;

public sealed class TlsTcpSocksIntegrationTests
{
    private static async Task<byte[]> ReadReplyAsync(Stream stream, int count, CancellationToken ct)
    {
        byte[] buffer = new byte[count];
        await stream.ReadExactlyAsync(buffer, ct).ConfigureAwait(false);
        return buffer;
    }

    private static async Task<Stream> SocksConnectAsync(IPEndPoint proxy, IPAddress address, int port, CancellationToken ct)
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        await socket.ConnectAsync(proxy, ct).ConfigureAwait(false);
        NetworkStream stream = new(socket, ownsSocket: true);
        await stream.WriteAsync(new byte[] { 5, 1, 0 }, ct).ConfigureAwait(false);
        Assert.Equal(new byte[] { 5, 0 }, await ReadReplyAsync(stream, 2, ct));
        byte[] ip = address.GetAddressBytes();
        byte[] request = new byte[6 + ip.Length];
        request[0] = 5; request[1] = 1; request[2] = 0; request[3] = 1;
        ip.CopyTo(request, 4); request[^2] = (byte)(port >> 8); request[^1] = (byte)port;
        await stream.WriteAsync(request, ct).ConfigureAwait(false);
        byte[] reply = await ReadReplyAsync(stream, 10, ct);
        Assert.Equal(5, reply[0]); Assert.Equal(0, reply[1]);
        return stream;
    }

    [Fact]
    public async Task Real_TLS13_SOCKS5_connect_reaches_real_TCP_echo_with_half_close()
    {
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        // ClientHost policy protects loopback/private-default-direct destinations; use this host's own
        // non-loopback IPv4 interface so the SOCKS target is routed to the policy-selected T1 exit.
        IPAddress targetAddress = T1TestData.LocalNonLoopbackIPv4();
        var echoListener = new TcpListener(IPAddress.Any, 0);
        echoListener.Start();
        int echoPort = ((IPEndPoint)echoListener.LocalEndpoint).Port;
        Task acceptLoop = Task.Run(async () =>
        {
            while (!timeout.Token.IsCancellationRequested)
            {
                try
                {
                    TcpClient accepted = await echoListener.AcceptTcpClientAsync(timeout.Token).ConfigureAwait(false);
                    _ = Task.Run(async () =>
                    {
                        using (accepted)
                        {
                            NetworkStream s = accepted.GetStream();
                            byte[] buffer = new byte[16 * 1024];
                            try
                            {
                                while (true)
                                {
                                    int n = await s.ReadAsync(buffer, timeout.Token).ConfigureAwait(false);
                                    if (n == 0) break;
                                    await s.WriteAsync(buffer.AsMemory(0, n), timeout.Token).ConfigureAwait(false);
                                }
                            }
                            catch (Exception) { }
                        }
                    });
                }
                catch (OperationCanceledException) { break; }
                catch (ObjectDisposedException) { break; }
            }
        });
        try
        {
            var store = new InMemoryBearerTokenStore();
            var tokens = new BearerTokenService(store);
            using IssuedBearerToken issued = await tokens.IssueAsync("t1-socks-device", cancellationToken: timeout.Token);
            string token = issued.RevealSecret();
            await using var server = new TlsTcpServer(new TlsTcpServerOptions
            {
                BindAddress = IPAddress.Loopback,
                Port = 0,
                CertificateProvider = _ => ValueTask.FromResult(cert.ServerCertificate()),
                StreamFactory = T1TestData.RealStreamFactory,
                FlowReceiveWindowBytes = 32 * 1024,
            }, tokens, new TestAuthorizer(), new SocketTcpExitConnector());
            await server.StartAsync(timeout.Token);
            ClientHostNode node = T1TestData.Node(server.LocalEndPoint!);
            using ClientHostSecrets secrets = T1TestData.Secrets(token);
            await using var host = TlsTcpClientHostComposer.CreateHost(
                T1TestData.Plan(node), T1TestData.CompilePolicy(), secrets,
                T1TestData.ClientOptions(cert, T1TestData.RealStreamFactory, flowWindow: 32 * 1024),
                new ClientHostOptions
                {
                    PolicyContext = new PolicyEvaluationContext
                    {
                        Health = new ExitHealthSnapshot([new ExitObservation(T1TestData.NodeId, ExitHealth.Healthy, TimeSpan.FromMilliseconds(1), 1.0)]),
                    },
                    FlowEstablishTimeout = TimeSpan.FromSeconds(10),
                    RelayPollInterval = TimeSpan.FromMilliseconds(5),
                    RelayBufferSize = 4096,
                    MaxConnections = 16,
                    MaxConnectionsPerSource = 8,
                });
            await host.StartAsync(timeout.Token);
            ClientHostStatus status = host.Status;
            Assert.Equal(ClientHostState.Running, status.State);
            Assert.Equal(ClientCarrierKind.TlsTcp, status.Exits[0].CurrentCarrier);
            Assert.Equal(ClientRuntimeState.Connected, status.Exits[0].State);
            await using Stream stream = await SocksConnectAsync(host.Status.LocalProxyEndPoint!, targetAddress, echoPort, timeout.Token);
            byte[] payload = T1TestData.Payload(96 * 1024, 9);
            await stream.WriteAsync(payload, timeout.Token);
            NetworkStream network = (NetworkStream)stream;
            network.Socket.Shutdown(SocketShutdown.Send);
            byte[] echoed = await T1TestData.ReadToEndAsync(stream, timeout.Token);
            Assert.Equal(payload, echoed);
            TlsTcpServerStats stats = server.GetStats();
            Assert.True(stats.FlowsOpened >= 1);
            Assert.True(stats.BytesToExit >= payload.Length);
            Assert.True(stats.BytesToClient >= payload.Length);
            // The server decrements ActiveFlows when its relay finishes disposing the flow, which can trail the
            // client's final EOF read by a few milliseconds; wait for that teardown instead of sampling once.
            for (int attempt = 0; attempt < 100 && server.GetStats().ActiveFlows != 0; attempt++) await Task.Delay(50);
            Assert.Equal(0, server.GetStats().ActiveFlows);
            await host.StopAsync();
        }
        finally
        {
            timeout.Cancel();
            echoListener.Stop();
            try { await acceptLoop; } catch (Exception) { }
        }
    }
}

public sealed class TlsTcpFallbackConfigTests
{
    private const string ClientJson = """
        {
          "version": 1,
          "nodes": [
            { "id": "edge-a", "endpoint": "https://localhost:8443/ts1", "serverName": "localhost" }
          ],
          "pools": [ { "id": "primary", "members": ["edge-a"], "selector": "auto" } ],
          "policy": { "defaultPool": "primary", "ruleSetIds": [] }
        }
        """;

    private static string WithQuicStream(string quicStream)
    {
        return ClientJson[..ClientJson.LastIndexOf('}')] + ", \"quicStream\": " + quicStream + " }";
    }

    [Fact]
    public void TcpFallback_defaults_off_and_roundtrips_only_when_enabled()
    {
        ConfigResult<ClientConfig> baseline = ConfigCodec.ParseClient(ClientJson);
        Assert.True(baseline.IsValid);
        Assert.Null(baseline.Document!.QuicStream);

        ConfigResult<ClientConfig> parsed = ConfigCodec.ParseClient(WithQuicStream("{ \"tcpFallback\": true }"));
        Assert.True(parsed.IsValid, string.Join(" | ", parsed.Diagnostics));
        Assert.True(parsed.Document!.QuicStream!.TcpFallback);
        Assert.Equal(QuicStreamProfile.LegacyV0, parsed.Document.QuicStream.Profile);
        string serialized = ConfigCodec.Serialize(parsed.Document);
        Assert.Contains("\"tcpFallback\": true", serialized);
        ConfigResult<ClientConfig> roundTripped = ConfigCodec.ParseClient(serialized);
        Assert.True(roundTripped.IsValid, string.Join(" | ", roundTripped.Diagnostics));
        Assert.True(roundTripped.Document!.QuicStream!.TcpFallback);
        Assert.DoesNotContain("tcpFallback", ConfigCodec.Serialize(baseline.Document));
    }

    [Theory]
    [InlineData("\"streamCoreV1\"")]
    [InlineData("\"tlsTcpV1\"")]
    [InlineData("\"http3Exit\"")]
    public void TcpFallback_is_rejected_for_non_legacy_profiles(string profile)
    {
        string json = WithQuicStream("{ \"profile\": " + profile + ", \"tcpFallback\": true }");
        ConfigResult<ClientConfig> result = ConfigCodec.ParseClient(json);
        Assert.False(result.IsValid);
        Assert.Contains(result.Diagnostics, d => d.Path == "$.quicStream.tcpFallback");
        Assert.Throws<ConfigValidationException>(() => result.GetDocumentOrThrow());
    }

    [Fact]
    public void Explicit_tlsTcp_profile_remains_usable_without_fallback_switch()
    {
        ConfigResult<ClientConfig> parsed = ConfigCodec.ParseClient(WithQuicStream("{ \"profile\": \"tlsTcpV1\" }"));
        Assert.True(parsed.IsValid, string.Join(" | ", parsed.Diagnostics));
        Assert.Equal(QuicStreamProfile.TlsTcpV1, parsed.Document!.QuicStream!.Profile);
        Assert.False(parsed.Document.QuicStream.TcpFallback);
    }

    private static string ServerJson(string quicStream)
    {
        string certificate = Path.Combine(Path.GetTempPath(), "lingran-t1-test-missing.pfx");
        var document = new JsonObject
        {
            ["version"] = 1,
            ["domains"] = new JsonArray { "localhost" },
            ["listeners"] = new JsonArray
            {
                new JsonObject { ["id"] = "primary", ["bind"] = "127.0.0.1", ["port"] = 18443 },
            },
            ["certificate"] = new JsonObject
            {
                ["kind"] = "manualPfx",
                ["file"] = new JsonObject { ["path"] = certificate },
            },
            ["cover"] = new JsonObject
            {
                ["mode"] = "welcome",
                ["welcome"] = new JsonObject { ["brandName"] = "T1 configuration test" },
            },
            ["quicStream"] = JsonNode.Parse(quicStream),
        };
        return document.ToJsonString();
    }

    private static string ServerQuicStreamJson(string extraFields)
    {
        string store = Path.Combine(Path.GetTempPath(), "lingran-t1-token-store");
        return "{ \"bind\": \"127.0.0.1\", \"port\": 18443, \"tokenStoreDirectory\": "
            + JsonValue.Create(store).ToJsonString()
            + ", \"allow\": [ { \"cidr\": \"127.0.0.1/32\", \"ports\": [443] } ]"
            + (extraFields.Length == 0 ? " }" : ", " + extraFields + " }");
    }

    [Fact]
    public void Server_tcpFallback_defaults_off_and_roundtrips_only_when_enabled()
    {
        ConfigResult<ServerConfig> baseline = ConfigCodec.ParseServer(ServerJson(ServerQuicStreamJson("")));
        Assert.True(baseline.IsValid, string.Join(" | ", baseline.Diagnostics));
        Assert.False(baseline.Document!.QuicStream!.TcpFallback);
        Assert.DoesNotContain("tcpFallback", ConfigCodec.Serialize(baseline.Document));

        ConfigResult<ServerConfig> parsed = ConfigCodec.ParseServer(ServerJson(ServerQuicStreamJson("\"tcpFallback\": true")));
        Assert.True(parsed.IsValid, string.Join(" | ", parsed.Diagnostics));
        Assert.True(parsed.Document!.QuicStream!.TcpFallback);
        Assert.Equal(QuicStreamProfile.LegacyV0, parsed.Document.QuicStream.Profile);
        string serialized = ConfigCodec.Serialize(parsed.Document);
        Assert.Contains("\"tcpFallback\": true", serialized);
        ConfigResult<ServerConfig> roundTripped = ConfigCodec.ParseServer(serialized);
        Assert.True(roundTripped.IsValid, string.Join(" | ", roundTripped.Diagnostics));
        Assert.True(roundTripped.Document!.QuicStream!.TcpFallback);
    }

    [Theory]
    [InlineData("\"streamCoreV1\"")]
    [InlineData("\"tlsTcpV1\"")]
    [InlineData("\"http3Exit\"")]
    public void Server_tcpFallback_is_rejected_for_non_legacy_profiles(string profile)
    {
        ConfigResult<ServerConfig> result = ConfigCodec.ParseServer(
            ServerJson(ServerQuicStreamJson("\"profile\": " + profile + ", \"tcpFallback\": true")));
        Assert.False(result.IsValid);
        Assert.Contains(result.Diagnostics, d => d.Path == "$.quicStream.tcpFallback");
        Assert.Throws<ConfigValidationException>(() => result.GetDocumentOrThrow());
    }

    [Fact]
    public void Server_tcpFallback_enforces_T1_receive_window_budget()
    {
        ConfigResult<ServerConfig> result = ConfigCodec.ParseServer(ServerJson(ServerQuicStreamJson(
            "\"tcpFallback\": true, \"maxConcurrentFlows\": 128, \"receiveWindowBudgetBytes\": 268435456")));
        Assert.False(result.IsValid);
        Assert.Contains(result.Diagnostics, d => d.Path == "$.quicStream.receiveWindowBudgetBytes");
    }

    [Fact]
    public void QuicStreamServerOptions_tcpFallback_requires_legacy_profile_and_T1_budget()
    {
        using SyntheticCertFixture cert = SyntheticCertFixture.Create("localhost");
        BearerTokenService authenticator = new(new InMemoryBearerTokenStore());
        var valid = new QuicStreamServerOptions
        {
            TcpFallback = true,
            Authenticator = authenticator,
            ServerCertificate = cert.Leaf,
        };
        valid.Validate();
        Assert.True(valid.TcpFallback);

        var nonLegacy = valid with { Profile = QuicStreamProfile.Http3Exit };
        Assert.Throws<ArgumentException>(() => nonLegacy.Validate());

        Assert.Equal(4 * 1024 * 1024, valid.TlsTcpFlowWindowBytes);
        var tooLarge = valid with
        {
            TlsTcpFlowWindowBytes = 8 * 1024 * 1024,
            ReceiveWindowBudgetBytes = 256L * 1024 * 1024,
        };
        Assert.Throws<ArgumentException>(() => tooLarge.Validate());
        var tooSmallWindow = valid with { TlsTcpFlowWindowBytes = 1024 };
        Assert.Throws<ArgumentOutOfRangeException>(() => tooSmallWindow.Validate());
        var defaultOff = valid with { TcpFallback = false };
        defaultOff.Validate();
        Assert.False(defaultOff.TcpFallback);
    }

    [Fact]
    public void Client_tlsTcpFlowWindowBytes_is_configurable_up_to_16MiB_and_legacy_rejects_quic_buffer_knob_for_T1()
    {
        ConfigResult<ClientConfig> parsed = ConfigCodec.ParseClient(WithQuicStream(
            "{ \"profile\": \"tlsTcpV1\", \"tlsTcpFlowWindowBytes\": 8388608 }"));
        Assert.True(parsed.IsValid, string.Join(" | ", parsed.Diagnostics));
        Assert.Equal(8 * 1024 * 1024, parsed.Document!.QuicStream!.TlsTcpFlowWindowBytes);
        string serialized = ConfigCodec.Serialize(parsed.Document);
        Assert.Contains("\"tlsTcpFlowWindowBytes\": 8388608", serialized);
        ConfigResult<ClientConfig> roundTripped = ConfigCodec.ParseClient(serialized);
        Assert.True(roundTripped.IsValid, string.Join(" | ", roundTripped.Diagnostics));
        Assert.Equal(8 * 1024 * 1024, roundTripped.Document!.QuicStream!.TlsTcpFlowWindowBytes);

        ConfigResult<ClientConfig> tooLarge = ConfigCodec.ParseClient(WithQuicStream(
            "{ \"profile\": \"tlsTcpV1\", \"tlsTcpFlowWindowBytes\": 16777217 }"));
        Assert.False(tooLarge.IsValid);
        Assert.Contains(tooLarge.Diagnostics, d => d.Path == "$.quicStream.tlsTcpFlowWindowBytes");

        ConfigResult<ClientConfig> ignoredKnob = ConfigCodec.ParseClient(WithQuicStream(
            "{ \"profile\": \"tlsTcpV1\", \"streamReceiveBufferBytes\": 131072 }"));
        Assert.False(ignoredKnob.IsValid);
        Assert.Contains(ignoredKnob.Diagnostics, d => d.Path == "$.quicStream.streamReceiveBufferBytes");

        ConfigResult<ClientConfig> fallback = ConfigCodec.ParseClient(WithQuicStream(
            "{ \"tcpFallback\": true, \"tlsTcpFlowWindowBytes\": 8388608 }"));
        Assert.True(fallback.IsValid, string.Join(" | ", fallback.Diagnostics));
        Assert.Equal(8 * 1024 * 1024, fallback.Document!.QuicStream!.TlsTcpFlowWindowBytes);
    }

    [Fact]
    public void Server_tlsTcp_profile_accepts_multi_MiB_window_and_rejects_QUIC_buffer_knob()
    {
        string profile = "\"profile\": \"tlsTcpV1\"";
        ConfigResult<ServerConfig> parsed = ConfigCodec.ParseServer(ServerJson(ServerQuicStreamJson(
            profile + ", \"tlsTcpFlowWindowBytes\": 8388608, \"receiveWindowBudgetBytes\": 536870912")));
        Assert.True(parsed.IsValid, string.Join(" | ", parsed.Diagnostics));
        Assert.Equal(8 * 1024 * 1024, parsed.Document!.QuicStream!.TlsTcpFlowWindowBytes);
        string serialized = ConfigCodec.Serialize(parsed.Document);
        Assert.Contains("\"tlsTcpFlowWindowBytes\": 8388608", serialized);

        ConfigResult<ServerConfig> ignoredKnob = ConfigCodec.ParseServer(ServerJson(ServerQuicStreamJson(
            profile + ", \"streamReceiveBufferBytes\": 131072")));
        Assert.False(ignoredKnob.IsValid);
        Assert.Contains(ignoredKnob.Diagnostics, d => d.Path == "$.quicStream.streamReceiveBufferBytes");

        ConfigResult<ServerConfig> tooLarge = ConfigCodec.ParseServer(ServerJson(ServerQuicStreamJson(
            profile + ", \"tlsTcpFlowWindowBytes\": 16777217")));
        Assert.False(tooLarge.IsValid);
        Assert.Contains(tooLarge.Diagnostics, d => d.Path == "$.quicStream.tlsTcpFlowWindowBytes");
    }
}
