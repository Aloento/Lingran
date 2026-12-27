using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Channels;
using TsubasaSharp.Carrier;
using TsubasaSharp.Cli;
using TsubasaSharp.Client.Core;
using TsubasaSharp.Client.Net;
using TsubasaSharp.Crypto;
using TsubasaSharp.L3Vpn;
using TsubasaSharp.Obfs;
using TsubasaSharp.Share;
using TsubasaSharp.Transport;
using TsubasaSharp.Tun;
using TsubasaSharp.TunnelHost;

namespace TsubasaSharp.Protocol.Tests;

public sealed partial class CliServerProductTests
{
    private const string LatestTestPassword = "latest-cli-test-password-0123456789-abcdef";

    [Fact]
    public async Task LatestCli_Help_ShowsOnlyCurrentTunSetupServeAndRemovesDirectCommands()
    {
        CliResult tun = await RunCliAsync(new[] { "tun", "--help" });
        Assert.Equal(0, tun.ExitCode);
        Assert.Equal(string.Empty, tun.Stderr);
        Assert.Contains("raw IPv4/IPv6 packets", tun.Stdout, StringComparison.Ordinal);
        Assert.Contains("--ipv6 [auto|off|require]", tun.Stdout, StringComparison.Ordinal);
        Assert.Contains("ICMPv6 echo", tun.Stdout, StringComparison.Ordinal);
        Assert.Contains("reachability", tun.Stdout, StringComparison.Ordinal);
        Assert.Contains("--address IPv4", tun.Stdout, StringComparison.Ordinal);
        Assert.Contains("--ipv6-address IPv6", tun.Stdout, StringComparison.Ordinal);
        Assert.Contains("--control", tun.Stdout, StringComparison.Ordinal);
        Assert.Contains("--run-seconds", tun.Stdout, StringComparison.Ordinal);
        Assert.Contains("--transport udp|faketcp|auto", tun.Stdout, StringComparison.Ordinal);
        Assert.Contains("--paths N", tun.Stdout, StringComparison.Ordinal);
        Assert.Contains("--keepalive-ms", tun.Stdout, StringComparison.Ordinal);
        Assert.Contains("measured carrier", tun.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("--relay-ip", tun.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("--pq", tun.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("--create-adapter", tun.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("--l3 auto", tun.Stdout, StringComparison.Ordinal);

        CliResult general = await RunCliAsync(new[] { "--help" });
        Assert.Equal(0, general.ExitCode);
        Assert.Contains("tsubasa-sharp tun --profile PATH", general.Stdout, StringComparison.Ordinal);
        Assert.Contains("strict v4 latest-only unified server config", general.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("tsubasa-sharp client ", general.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("tsubasa-sharp server ", general.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("Client/server", general.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("--pq off", general.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("--basic", general.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("fixed --fec", general.Stdout, StringComparison.Ordinal);
        Assert.Contains("streams default on", general.Stdout, StringComparison.Ordinal);
        Assert.Contains("--streams on|off", general.Stdout, StringComparison.Ordinal);
        Assert.Contains("--transport udp|faketcp|auto", general.Stdout, StringComparison.Ordinal);

        CliResult setup = await RunCliAsync(new[] { "setup", "server", "--help" });
        Assert.Contains("version 4 server config", setup.Stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("--preset", setup.Stdout, StringComparison.Ordinal);
        Assert.Contains("--transport udp|faketcp|auto", setup.Stdout, StringComparison.Ordinal);
        Assert.Contains("--streams on|off", setup.Stdout, StringComparison.Ordinal);
        Assert.Contains("--peer NAME:CIDR", setup.Stdout, StringComparison.Ordinal);

        CliResult serve = await RunCliAsync(new[] { "serve", "--help" });
        Assert.Contains("latest-only unified server", serve.Stdout, StringComparison.Ordinal);
        Assert.Contains("version 4", serve.Stdout, StringComparison.Ordinal);
        Assert.Contains("streams=true", serve.Stdout, StringComparison.Ordinal);
        Assert.Contains("--windows-service", serve.Stdout, StringComparison.Ordinal);
        Assert.Contains("faketcp", serve.Stdout, StringComparison.Ordinal);
        Assert.Contains("DatagramTcp", serve.Stdout, StringComparison.Ordinal);
        Assert.Contains("same numeric port", serve.Stdout, StringComparison.Ordinal);

        foreach (string removed in new[] { "client", "server" })
        {
            CliResult result = await RunCliAsync(new[] { removed, "--help" });
            Assert.Equal(2, result.ExitCode);
            Assert.Contains("has been removed", result.Stderr, StringComparison.Ordinal);
            Assert.DoesNotContain("Usage:", result.Stdout, StringComparison.Ordinal);
        }

        CliResult oldTun = await RunCliAsync(new[] { "tun", "--l3", "require" });
        Assert.Equal(2, oldTun.ExitCode);
        Assert.Contains("--l3 is not supported", oldTun.Stderr, StringComparison.Ordinal);
        CliResult oldTransport = await RunCliAsync(new[] { "setup", "server", "--transport", "quic" });
        Assert.Equal(2, oldTransport.ExitCode);
        Assert.Contains("--transport must be udp, faketcp, or auto", oldTransport.Stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SetupServer_GeneratesStrictV4UnifiedServerAndCompatibleShareUri()
    {
        using var dir = new TempDir();
        int port = GetUnusedUdpPort();
        string configPath = Path.Combine(dir.Path, "server.json");
        string uriPath = Path.Combine(dir.Path, "share.txt");
        CliResult result = await RunCliAsync(new[]
        {
            "setup", "server", "--port", port.ToString(), "--host", "127.0.0.1",
            "--listen", "127.0.0.1:" + port, "--config", configPath, "--uri-file", uriPath, "--json",
        });
        Assert.Equal(0, result.ExitCode);
        Assert.Equal(string.Empty, result.Stderr);
        using JsonDocument resultDoc = JsonDocument.Parse(result.Stdout);
        JsonElement output = resultDoc.RootElement.Clone();
        Assert.True(output.GetProperty("ok").GetBoolean());
        Assert.Equal("udp", output.GetProperty("transport").GetString());
        Assert.True(output.GetProperty("streams").GetBoolean());
        Assert.Equal("off", output.GetProperty("obfsPrefix").GetString());
        Assert.Equal(16, output.GetProperty("fecGeneration").GetInt32());
        Assert.Equal(2, output.GetProperty("fecRepairs").GetInt32());
        Assert.True(output.GetProperty("harq").GetBoolean());
        Assert.True(output.GetProperty("reorder").GetBoolean());
        Assert.Equal(JsonValueKind.Null, output.GetProperty("shareUri").ValueKind);
        Assert.False(output.GetProperty("containsSecret").GetBoolean());
        Assert.DoesNotContain("postQuantum", result.Stdout, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("preset", result.Stdout, StringComparison.OrdinalIgnoreCase);

        ServerConfigFile config = ServerConfigFile.Load(configPath);
        Assert.Equal(4, ServerConfigFile.Version);
        Assert.True(config.Streams);
        Assert.Equal("latest-v1", config.Name);
        Assert.Equal("127.0.0.1", config.AdvertiseHost);
        Assert.Equal(port, config.AdvertisePort);
        Assert.Equal(IPAddress.Loopback, config.ListenAddress);
        Assert.Equal(port, config.ListenPort);
        Assert.Equal(16, config.FecGeneration);
        Assert.Equal(2, config.FecRepairs);
        Assert.True(config.Harq);
        Assert.True(config.Reorder);
        Assert.Equal(new[] { "0.0.0.0/0", "::/0" }, config.Gateway.AllowedNetworks.ToArray());
        Assert.Equal(new[] { "10.111.222.0/24", "fd74:7375:6261::/64" }, config.Gateway.ClientNetworks.ToArray());
        Assert.Equal(new[] { "10.111.222.2", "fd74:7375:6261::2" }, config.Gateway.LocalAddresses.ToArray());
        Assert.True(config.Gateway.EnableIpv6);
        Assert.False(config.Gateway.ClientToClient);
        Assert.Equal(64, config.Gateway.MaxSessions);
        Assert.Equal(8, config.Gateway.MaxDeclaredPrefixesPerClient);

        JsonObject raw = JsonNode.Parse(await File.ReadAllTextAsync(configPath))!.AsObject();
        Assert.Equal(4, raw["version"]!.GetValue<int>());
        Assert.Equal("server", raw["mode"]!.GetValue<string>());
        Assert.Equal("udp", raw["transport"]!.GetValue<string>());
        Assert.True(raw["streams"]!.GetValue<bool>());
        Assert.False(raw.ContainsKey("vpn"));
        Assert.False(raw.ContainsKey("postQuantum"));
        Assert.False(raw.ContainsKey("obfsPrefix"));
        Assert.False(raw.ContainsKey("lookSite"));
        Assert.False(raw.ContainsKey("lookShapePath"));

        byte[] psk = PasswordKeyDerivation.DerivePsk(config.Password!);
        TransportOptions transport = config.ToTransportOptions();
        Assert.Equal(config.FecGeneration, transport.FecGeneration);
        Assert.Equal(config.FecRepairs, transport.FecRepairs);
        Assert.True(transport.FecEnabled);
        Assert.True(transport.HarqEnabled);
        Assert.True(transport.ReorderEnabled);
        Assert.True(transport.IPv6Enabled);
        Assert.True(transport.RequireDeclaredSource);
        Assert.Equal(64, transport.MaxSessions);
        Assert.Equal(8, transport.MaxDeclaredPrefixesPerClient);
        Assert.Equal(2, transport.AllowedClientPrefixes!.Count);
        Assert.True(transport.StreamLaneEnabled);
        Assert.True(transport.StreamDatagramEnabled);
        Assert.True(transport.StreamCap310Enabled);
        CryptographicOperations.ZeroMemory(psk);

        ShareImportResult imported = ShareImport.ImportFile(uriPath);
        Assert.True(imported.Success, imported.Message);
        ShareProfile share = imported.Profile!;
        Assert.Equal(config.Password, share.Password);
        Assert.Equal("latest-v1", share.Name);
        Assert.Equal("127.0.0.1", share.ServerHost);
        Assert.Equal(port, share.ServerPort);
        Assert.Equal(16, share.FecGeneration);
        Assert.Equal(2, share.FecRepairs);
        Assert.True(share.Harq);
        Assert.True(share.Reorder);
        Assert.Equal(CarrierSelectionMode.Udp, share.Carrier);
        Assert.Equal(ObfsPrefix.Off, share.ObfsPrefix);
        Assert.Null(share.LookName);
    }

    [Fact]
    public async Task ServerConfigFile_StrictVersion4_RejectsLegacyMissingAndUnknownFields()
    {
        using var dir = new TempDir();
        string path = Path.Combine(dir.Path, "server.json");
        ServerConfigFile config = LatestTestConfig();
        await File.WriteAllTextAsync(path, config.Serialize());
        ServerConfigFile loaded = ServerConfigFile.Load(path);
        Assert.Equal(config.Serialize(), loaded.Serialize());

        JsonObject version1 = JsonNode.Parse(config.Serialize())!.AsObject();
        version1["version"] = 1;
        await File.WriteAllTextAsync(path, version1.ToJsonString());
        CliOperationException oldVersion = Assert.Throws<CliOperationException>(() => ServerConfigFile.Load(path));
        Assert.Equal("E_SERVER_CONFIG_INVALID", oldVersion.Code);

        JsonObject oldMode = JsonNode.Parse(config.Serialize())!.AsObject();
        oldMode["mode"] = "gateway";
        await File.WriteAllTextAsync(path, oldMode.ToJsonString());
        Assert.Equal("E_SERVER_CONFIG_INVALID", Assert.Throws<CliOperationException>(() => ServerConfigFile.Load(path)).Code);

        JsonObject missingStreams = JsonNode.Parse(config.Serialize())!.AsObject();
        missingStreams.Remove("streams");
        await File.WriteAllTextAsync(path, missingStreams.ToJsonString());
        Assert.Equal("E_SERVER_CONFIG_INVALID", Assert.Throws<CliOperationException>(() => ServerConfigFile.Load(path)).Code);

        JsonObject unknown = JsonNode.Parse(config.Serialize())!.AsObject();
        unknown["postQuantum"] = "require";
        await File.WriteAllTextAsync(path, unknown.ToJsonString());
        Assert.Equal("E_SERVER_CONFIG_INVALID", Assert.Throws<CliOperationException>(() => ServerConfigFile.Load(path)).Code);

        JsonObject missing = JsonNode.Parse(config.Serialize())!.AsObject();
        missing.Remove("gateway");
        await File.WriteAllTextAsync(path, missing.ToJsonString());
        Assert.Equal("E_SERVER_CONFIG_INVALID", Assert.Throws<CliOperationException>(() => ServerConfigFile.Load(path)).Code);

        JsonObject invalidCidr = JsonNode.Parse(config.Serialize())!.AsObject();
        invalidCidr["gateway"]!["allowedNetworks"] = new JsonArray("not-a-cidr");
        await File.WriteAllTextAsync(path, invalidCidr.ToJsonString());
        Assert.Equal("E_SERVER_CONFIG_INVALID", Assert.Throws<CliOperationException>(() => ServerConfigFile.Load(path)).Code);

        JsonObject oldProfile = JsonNode.Parse(config.Serialize())!.AsObject();
        oldProfile["vpn"] = new JsonObject { ["enabled"] = true };
        await File.WriteAllTextAsync(path, oldProfile.ToJsonString());
        Assert.Equal("E_SERVER_CONFIG_INVALID", Assert.Throws<CliOperationException>(() => ServerConfigFile.Load(path)).Code);

        Assert.Throws<CliOperationException>(() => ServerConfigFile.Create(
            "invalid", LatestTestPassword, "127.0.0.1", 443, new IPEndPoint(IPAddress.Loopback, 443),
            fecRepairs: 65, harq: false));
        Assert.Throws<CliOperationException>(() => ServerConfigFile.Create(
            "invalid", "short", "127.0.0.1", 443, new IPEndPoint(IPAddress.Loopback, 443)));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Gateway_LoopbackUdpEcho_FlowsThroughLatestTransportAndNeutralForwarder(bool fecEnabled)
    {
        ServerGatewayConfigFile gatewayConfig = ServerGatewayConfigFile.CreateDefault() with
        {
            AllowedNetworks = new[] { "0.0.0.0/0", "127.0.0.0/8", "::/0", "::1/128" },
        };
        ServerConfigFile config = LatestTestConfig(gatewayConfig, fecRepairs: fecEnabled ? 2 : 0, harq: fecEnabled);
        byte[] psk = PasswordKeyDerivation.DerivePsk(config.Password!);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try
        {
            using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
            await using var gateway = new LatestLayer3Gateway(new IPEndPoint(IPAddress.Loopback, 0), config, credentials);
            await gateway.StartAsync(timeout.Token);
            IPAddress clientV4 = IPAddress.Parse("10.111.222.1");
            IPAddress clientV6 = IPAddress.Parse("fd74:7375:6261::1");
            await using var echoServer = new UdpLoopbackEchoServer(AddressFamily.InterNetwork);
            await using var echoServerV6 = new UdpLoopbackEchoServer(AddressFamily.InterNetworkV6);
            await using var client = new UdpTransportClient(gateway.LocalEndPoint,
                RawClientOptions(psk, config, new InnerPrefix(clientV4, 32), new InnerPrefix(clientV6, 128)));
            await client.StartAsync(timeout.Token);
            await WaitUntilCliAsync(() => gateway.ActiveSessionCount == 1 && gateway.Sessions.Count == 1 &&
                gateway.Sessions[0].ClientPrefixes.Count == 2, "gateway session and declared prefixes");

            var pingReply = new TaskCompletionSource<RawIpDatagram>(TaskCreationOptions.RunContinuationsAsynchronously);
            client.DatagramReceived += datagram => pingReply.TrySetResult(datagram);
            byte[] ping = RawIpTestPackets.IcmpEcho(clientV4, IPAddress.Parse("10.111.222.2"), 0x1234, 1, "ping-gateway"u8);
            await client.SendAsync(ping, timeout.Token);
            RawIpDatagram pingDatagram = await pingReply.Task.WaitAsync(TimeSpan.FromSeconds(10), timeout.Token);
            AssertIcmpEchoReply(pingDatagram.Payload, IPAddress.Parse("10.111.222.2"), clientV4);

            var udpReply = new TaskCompletionSource<RawIpDatagram>(TaskCreationOptions.RunContinuationsAsynchronously);
            client.DatagramReceived += datagram =>
            {
                if (datagram.Payload.Length >= 20 && datagram.Payload[0] >> 4 == 4 && datagram.Payload[9] == 17)
                    udpReply.TrySetResult(datagram);
            };
            byte[] payload = Encoding.UTF8.GetBytes("udp-through-gateway");
            byte[] udp = RawIpTestPackets.Udp(clientV4, 41001, IPAddress.Loopback, echoServer.Port, payload);
            await client.SendAsync(udp, timeout.Token);
            RawIpDatagram reply = await udpReply.Task.WaitAsync(TimeSpan.FromSeconds(10), timeout.Token);
            Assert.True(L3VpnPacketCodec.TryParse(reply.Payload, out L3VpnPacket parsed, out string? error), error);
            Assert.Equal(AddressFamily.InterNetwork, parsed.AddressFamily);
            Assert.Equal((byte)17, parsed.Protocol);
            Assert.Equal(IPAddress.Loopback, parsed.Source);
            Assert.Equal(clientV4, parsed.Destination);
            Assert.Equal(echoServer.Port, BinaryPrimitives.ReadUInt16BigEndian(reply.Payload.AsSpan(parsed.TransportOffset)));
            Assert.Equal(41001, BinaryPrimitives.ReadUInt16BigEndian(reply.Payload.AsSpan(parsed.TransportOffset + 2)));
            Assert.Equal(payload, reply.Payload.AsSpan(parsed.TransportOffset + 8).ToArray());

            var udpReplyV6 = new TaskCompletionSource<RawIpDatagram>(TaskCreationOptions.RunContinuationsAsynchronously);
            client.DatagramReceived += datagram =>
            {
                if (datagram.Payload.Length >= 40 && datagram.Payload[0] >> 4 == 6 && datagram.Payload[6] == 17)
                    udpReplyV6.TrySetResult(datagram);
            };
            byte[] payloadV6 = Encoding.UTF8.GetBytes("udp6-through-gateway");
            byte[] udpV6 = RawIpTestPackets.Udp(clientV6, 41002, IPAddress.IPv6Loopback, echoServerV6.Port, payloadV6);
            await client.SendAsync(udpV6, timeout.Token);
            RawIpDatagram replyV6 = await udpReplyV6.Task.WaitAsync(TimeSpan.FromSeconds(10), timeout.Token);
            Assert.True(L3VpnPacketCodec.TryParse(replyV6.Payload, out L3VpnPacket parsedV6, out string? errorV6), errorV6);
            Assert.Equal(AddressFamily.InterNetworkV6, parsedV6.AddressFamily);
            Assert.Equal((byte)17, parsedV6.Protocol);
            Assert.Equal(IPAddress.IPv6Loopback, parsedV6.Source);
            Assert.Equal(clientV6, parsedV6.Destination);
            Assert.Equal(echoServerV6.Port, BinaryPrimitives.ReadUInt16BigEndian(replyV6.Payload.AsSpan(parsedV6.TransportOffset)));
            Assert.Equal(41002, BinaryPrimitives.ReadUInt16BigEndian(replyV6.Payload.AsSpan(parsedV6.TransportOffset + 2)));
            Assert.Equal(payloadV6, replyV6.Payload.AsSpan(parsedV6.TransportOffset + 8).ToArray());

            LatestLayer3GatewayStatistics stats = gateway.GetStatistics();
            Assert.True(stats.DatagramsReceived >= 3);
            Assert.True(stats.Forwarded >= 2);
            Assert.True(stats.EchoReplies >= 1);
            Assert.Equal(0, stats.ForwarderErrors);
            Assert.Equal(0, stats.Malformed);
            Assert.Equal(0, stats.UnauthorizedSources);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(psk);
        }
    }

    [Fact]
    public async Task Gateway_TcpConnections_ForwardThroughUserspaceTerminator_ForIpv4AndIpv6()
    {
        ServerGatewayConfigFile gatewayConfig = ServerGatewayConfigFile.CreateDefault() with
        {
            AllowedNetworks = new[] { "0.0.0.0/0", "127.0.0.0/8", "::/0", "::1/128" },
        };
        ServerConfigFile config = LatestTestConfig(gatewayConfig);
        byte[] psk = PasswordKeyDerivation.DerivePsk(config.Password!);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try
        {
            using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
            await using var gateway = new LatestLayer3Gateway(new IPEndPoint(IPAddress.Loopback, 0), config, credentials);
            await gateway.StartAsync(timeout.Token);
            IPAddress clientV4 = IPAddress.Parse("10.111.222.1");
            IPAddress clientV6 = IPAddress.Parse("fd74:7375:6261::1");
            await using var echoServer4 = new TcpLoopbackEchoServer(IPAddress.Loopback);
            await using var echoServer6 = new TcpLoopbackEchoServer(IPAddress.IPv6Loopback);
            await using var client = new UdpTransportClient(gateway.LocalEndPoint,
                RawClientOptions(psk, config, new InnerPrefix(clientV4, 32), new InnerPrefix(clientV6, 128)));
            await client.StartAsync(timeout.Token);
            await WaitUntilCliAsync(() => gateway.ActiveSessionCount == 1 &&
                gateway.Sessions.Count == 1 && gateway.Sessions[0].ClientPrefixes.Count == 2,
                "gateway session for TCP forwarding");
            var tcpReplies = Channel.CreateUnbounded<RawIpDatagram>();
            client.DatagramReceived += datagram => tcpReplies.Writer.TryWrite(datagram);

            await AssertTcpEchoAsync(IpVersion.IPv4, clientV4, IPAddress.Loopback, 41010, echoServer4.Port,
                5000, "tcp4-through-gateway", timeout.Token);
            await AssertTcpEchoAsync(IpVersion.IPv6, clientV6, IPAddress.IPv6Loopback, 41011, echoServer6.Port,
                6000, "tcp6-through-gateway", timeout.Token);

            LatestLayer3GatewayStatistics stats = gateway.GetStatistics();
            Assert.True(stats.DatagramsReceived >= 6);
            Assert.True(stats.Forwarded >= 6);
            Assert.Equal(1, echoServer4.Accepted);
            Assert.Equal(1, echoServer6.Accepted);
            Assert.Equal(0, stats.ForwarderErrors);
            Assert.Equal(0, stats.Malformed);
            Assert.Equal(0, stats.UnauthorizedSources);

            async Task AssertTcpEchoAsync(IpVersion version, IPAddress clientAddress, IPAddress serverAddress,
                int clientPort, int serverPort, uint clientInitialSequence, string text, CancellationToken cancellationToken)
            {
                IpAddress source = IpAddress.Parse(clientAddress.ToString());
                IpAddress destination = IpAddress.Parse(serverAddress.ToString());
                await client.SendAsync(IpPacketWriter.BuildTcp(version, source, clientPort, destination, serverPort,
                    clientInitialSequence, 0, TcpFlags.Syn), cancellationToken);
                CapturedTcpSegment synAck = await ReadGatewayTcpAsync(tcpReplies.Reader, serverAddress, clientAddress,
                    serverPort, clientPort, segment => (segment.Flags & 0x12) == 0x12, cancellationToken);
                Assert.Equal(clientInitialSequence + 1, synAck.AcknowledgmentNumber);
                uint clientNext = clientInitialSequence + 1;
                uint serverNext = synAck.SequenceNumber + 1;
                await client.SendAsync(IpPacketWriter.BuildTcp(version, source, clientPort, destination, serverPort,
                    clientNext, serverNext, TcpFlags.Ack), cancellationToken);
                byte[] request = Encoding.UTF8.GetBytes(text);
                await client.SendAsync(IpPacketWriter.BuildTcp(version, source, clientPort, destination, serverPort,
                    clientNext, serverNext, TcpFlags.Psh | TcpFlags.Ack, payload: request), cancellationToken);
                CapturedTcpSegment echoed = await ReadGatewayTcpAsync(tcpReplies.Reader, serverAddress, clientAddress,
                    serverPort, clientPort, segment => segment.Payload.Length > 0, cancellationToken);
                Assert.Equal(request, echoed.Payload);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(psk);
        }
    }

    [Fact]
    public async Task Gateway_RoutesRepliesForMultipleDeclaredPrefixes_AndKeepsFirstOwnerOnConflict()
    {
        ServerConfigFile config = LatestTestConfig();
        byte[] psk = PasswordKeyDerivation.DerivePsk(config.Password!);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        try
        {
            using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
            await using var gateway = new LatestLayer3Gateway(new IPEndPoint(IPAddress.Loopback, 0), config, credentials);
            await gateway.StartAsync(timeout.Token);
            IPAddress gatewayV4 = IPAddress.Parse("10.111.222.2");
            IPAddress gatewayV6 = IPAddress.Parse("fd74:7375:6261::2");
            IPAddress aV4 = IPAddress.Parse("10.111.222.1");
            IPAddress bV4 = IPAddress.Parse("10.111.222.3");
            IPAddress aV6 = IPAddress.Parse("fd74:7375:6261::1");
            IPAddress bV6 = IPAddress.Parse("fd74:7375:6261::3");

            await using var a = new UdpTransportClient(gateway.LocalEndPoint,
                RawClientOptions(psk, config, new InnerPrefix(aV4, 32), new InnerPrefix(aV6, 128)));
            await using var b = new UdpTransportClient(gateway.LocalEndPoint,
                RawClientOptions(psk, config, new InnerPrefix(bV4, 32), new InnerPrefix(bV6, 128)));
            await using var duplicate = new UdpTransportClient(gateway.LocalEndPoint,
                RawClientOptions(psk, config, new InnerPrefix(aV4, 32)));
            await a.StartAsync(timeout.Token);
            await b.StartAsync(timeout.Token);
            await duplicate.StartAsync(timeout.Token);
            await WaitUntilCliAsync(() => gateway.ActiveSessionCount == 3 && gateway.Sessions.Count == 3 &&
                gateway.Sessions.Where(session => session.SessionId == a.SessionId).All(session => session.ClientPrefixes.Count == 2) &&
                gateway.Sessions.Where(session => session.SessionId == b.SessionId).All(session => session.ClientPrefixes.Count == 2) &&
                gateway.Sessions.Where(session => session.SessionId == duplicate.SessionId).All(session => session.ClientPrefixes.Count == 1),
                "three sessions with declared prefixes");

            await AssertEchoRoundTripAsync(a, aV4, gatewayV4, "first-v4", timeout.Token);
            await AssertEchoRoundTripAsync(a, aV6, gatewayV6, "first-v6", timeout.Token);
            await AssertEchoRoundTripAsync(b, bV4, gatewayV4, "second-v4", timeout.Token);
            await AssertEchoRoundTripAsync(b, bV6, gatewayV6, "second-v6", timeout.Token);

            long conflicts = gateway.GetStatistics().OwnershipConflicts;
            var duplicateReply = new TaskCompletionSource<RawIpDatagram>(TaskCreationOptions.RunContinuationsAsynchronously);
            duplicate.DatagramReceived += datagram => duplicateReply.TrySetResult(datagram);
            byte[] duplicatePing = RawIpTestPackets.IcmpEcho(aV4, gatewayV4, 77, 1, "duplicate-owner"u8);
            await duplicate.SendAsync(duplicatePing, timeout.Token);
            await WaitUntilCliAsync(() => gateway.GetStatistics().OwnershipConflicts > conflicts, "duplicate ownership rejection");
            await Task.Delay(200, timeout.Token);
            Assert.False(duplicateReply.Task.IsCompleted);
            await AssertEchoRoundTripAsync(a, aV4, gatewayV4, "first-owner-still-owns", timeout.Token);

            LatestLayer3GatewayStatistics stats = gateway.GetStatistics();
            Assert.Equal(5, stats.EchoReplies);
            Assert.True(stats.OwnershipConflicts >= 1);
            Assert.Equal(0, stats.UnauthorizedSources);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(psk);
        }
    }

    [Fact]
    public async Task Gateway_ConfiguredClientToClient_RoutesRawIpDirectlyBetweenSessions()
    {
        ServerConfigFile config = LatestTestConfig(ServerGatewayConfigFile.CreateDefault() with { ClientToClient = true });
        byte[] psk = PasswordKeyDerivation.DerivePsk(config.Password!);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try
        {
            using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
            await using var gateway = new LatestLayer3Gateway(new IPEndPoint(IPAddress.Loopback, 0), config, credentials);
            await gateway.StartAsync(timeout.Token);
            IPAddress aV4 = IPAddress.Parse("10.111.222.1");
            IPAddress bV4 = IPAddress.Parse("10.111.222.3");
            await using var a = new UdpTransportClient(gateway.LocalEndPoint,
                RawClientOptions(psk, config, new InnerPrefix(aV4, 32)));
            await using var b = new UdpTransportClient(gateway.LocalEndPoint,
                RawClientOptions(psk, config, new InnerPrefix(bV4, 32)));
            await a.StartAsync(timeout.Token);
            await b.StartAsync(timeout.Token);
            await WaitUntilCliAsync(() => gateway.ActiveSessionCount == 2, "two client sessions");
            var bReceived = new TaskCompletionSource<RawIpDatagram>(TaskCreationOptions.RunContinuationsAsynchronously);
            b.DatagramReceived += datagram => bReceived.TrySetResult(datagram);
            byte[] request = RawIpTestPackets.IcmpEcho(aV4, bV4, 88, 1, "client-to-client"u8);
            await a.SendAsync(request, timeout.Token);
            RawIpDatagram delivered = await bReceived.Task.WaitAsync(TimeSpan.FromSeconds(10), timeout.Token);
            Assert.Equal(request, delivered.Payload);
            await Task.Delay(100, timeout.Token);
            LatestLayer3GatewayStatistics stats = gateway.GetStatistics();
            Assert.Equal(0, stats.DatagramsReceived);
            Assert.Equal(0, stats.Forwarded);
            Assert.Equal(0, stats.EchoReplies);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(psk);
        }
    }

    [Fact]
    public async Task ServeCommand_RunsStrictV2Gateway_MaintainsStateAndAnswersGatewayProbe()
    {
        using var dir = new TempDir();
        int port = GetUnusedUdpPort();
        ServerConfigFile config = ServerConfigFile.Create(
            "serve-cli-test", LatestTestPassword, "127.0.0.1", port, new IPEndPoint(IPAddress.Loopback, port));
        string configPath = Path.Combine(dir.Path, "server.json");
        string statePath = Path.Combine(dir.Path, "serve.state.json");
        await File.WriteAllTextAsync(configPath, config.Serialize());
        byte[] psk = PasswordKeyDerivation.DerivePsk(config.Password!);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        Task<int> serve = ServeCommand.RunAsync(new[] { "--config", configPath, "--state-file", statePath }, cts.Token);
        try
        {
            JsonElement running = await WaitForStateFileAsync(statePath, "running", serveTask: serve);
            Assert.Equal("running", running.GetProperty("state").GetString());

            IPAddress clientV6 = IPAddress.Parse("fd74:7375:6261::1");
            IPAddress gatewayV6 = IPAddress.Parse("fd74:7375:6261::2");
            using var startCts = CancellationTokenSource.CreateLinkedTokenSource(cts.Token);
            startCts.CancelAfter(TimeSpan.FromSeconds(12));
            await using var client = new UdpTransportClient(new IPEndPoint(IPAddress.Loopback, port),
                RawClientOptions(psk, config, new InnerPrefix(clientV6, 128)));
            await client.StartAsync(startCts.Token);
            var received = new TaskCompletionSource<RawIpDatagram>(TaskCreationOptions.RunContinuationsAsynchronously);
            client.DatagramReceived += datagram => received.TrySetResult(datagram);
            byte[] ping = RawIpTestPackets.IcmpEcho(clientV6, gatewayV6, 0x5453, 1, "serve-probe"u8);
            await client.SendAsync(ping, startCts.Token);
            RawIpDatagram reply = await received.Task.WaitAsync(TimeSpan.FromSeconds(10), startCts.Token);
            AssertIcmpEchoReply(reply.Payload, gatewayV6, clientV6);

            await cts.CancelAsync();
            int exitCode = await serve.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Equal(0, exitCode);
            JsonElement stopped = await WaitForStateFileAsync(statePath, "stopped");
            Assert.Equal("stopped", stopped.GetProperty("state").GetString());
        }
        finally
        {
            if (!serve.IsCompleted)
            {
                await cts.CancelAsync();
                try { await serve.WaitAsync(TimeSpan.FromSeconds(10)); } catch (Exception) { }
            }
            CryptographicOperations.ZeroMemory(psk);
        }
    }

    [Fact]
    public async Task TunCommand_FakeTunDevice_PumpsRawIpv4AndIpv6ThroughLatestGateway()
    {
        using var dir = new TempDir();
        ServerConfigFile config = LatestTestConfig();
        byte[] psk = PasswordKeyDerivation.DerivePsk(config.Password!);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        try
        {
            using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
            await using var gateway = new LatestLayer3Gateway(new IPEndPoint(IPAddress.Loopback, 0), config, credentials);
            await gateway.StartAsync(timeout.Token);
            const string environmentName = "TSUBASA_TUN_LATEST_E2E_PASSWORD";
            string profilePath = SaveLatestTunProfile(dir, gateway.LocalEndPoint.Port, environmentName);
            string journalPath = Path.Combine(dir.Path, "tun.journal.json");
            var platform = new FakeTunnelHostPlatform();
            FakeTunDevice? createdDevice = null;
            var stdout = new CapturingTextWriter();
            var stderr = new CapturingTextWriter();
            using var runCts = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
            Task<int> run = TunCommand.RunAsync(
                new[] { "--profile", profilePath, "--transport", "udp", "--interface", "tsutest0", "--mtu", "1380", "--journal", journalPath, "--control", "--ipv6", "auto" },
                stdout, stderr, runCts.Token,
                environment: name => name == environmentName ? LatestTestPassword : null,
                resolveHost: _ => throw new InvalidOperationException("a literal profile endpoint must not be resolved"),
                standardInput: TextReader.Null,
                platform: platform,
                deviceFactory: _ => createdDevice ??= new FakeTunDevice("tsutest0"),
                ipv6ProbeTimeout: TimeSpan.FromSeconds(2));

            JsonElement ready = await WaitForControlEventAsync(stdout, "ready", timeoutMs: 10000);
            Assert.Equal("tun", ready.GetProperty("command").GetString());
            Assert.Equal("tsutest0", ready.GetProperty("interface").GetString());
            Assert.Equal("active", ready.GetProperty("ipv6Status").GetString());
            Assert.Equal("auto", ready.GetProperty("ipv6Mode").GetString());
            Assert.True(ready.GetProperty("ipv6").GetBoolean());
            Assert.True(ready.GetProperty("l3").GetBoolean());
            Assert.Equal("raw-ip-udp", ready.GetProperty("backend").GetString());
            Assert.Equal("udp", ready.GetProperty("transport").GetString());
            Assert.True(ready.GetProperty("postQuantum").GetBoolean());
            Assert.Equal(1380, ready.GetProperty("mtu").GetInt32());

            Assert.NotNull(createdDevice);
            FakeTunDevice device = createdDevice!;
            IPAddress clientV4 = IPAddress.Parse("10.111.222.1");
            IPAddress gatewayV4 = IPAddress.Parse("10.111.222.2");
            byte[] v4Ping = RawIpTestPackets.IcmpEcho(clientV4, gatewayV4, 0x2222, 1, "tun-v4-echo"u8);
            Assert.True(device.Inject(v4Ping));
            byte[] v4Reply = await device.ReadOutputAsync(packet => IsIcmpReplyFrom(packet, gatewayV4, clientV4), 8000);
            AssertIcmpEchoReply(v4Reply, gatewayV4, clientV4);
            Assert.Equal("tun-v4-echo"u8.ToArray(), v4Reply.AsSpan(v4Reply.Length - 11).ToArray());

            IPAddress clientV6 = IPAddress.Parse("fd74:7375:6261::1");
            IPAddress gatewayV6 = IPAddress.Parse("fd74:7375:6261::2");
            byte[] v6Ping = RawIpTestPackets.IcmpEcho(clientV6, gatewayV6, 0x3333, 1, "tun-v6-echo"u8);
            Assert.True(device.Inject(v6Ping));
            byte[] v6Reply = await device.ReadOutputAsync(packet => IsIcmpReplyFrom(packet, gatewayV6, clientV6), 8000);
            AssertIcmpEchoReply(v6Reply, gatewayV6, clientV6);
            Assert.Equal("tun-v6-echo"u8.ToArray(), v6Reply.AsSpan(v6Reply.Length - 11).ToArray());

            await WaitUntilCliAsync(() => File.Exists(journalPath), "journal while running");
            TunnelJournal journal = new TunnelJournalStore(journalPath).Read()!;
            Assert.False(journal.Request.BlockIpv6);
            Assert.Single(platform.Applies);
            Assert.False(platform.Applies[0].BlockIpv6);
            Assert.True(platform.Applies[0].EnableIpv6);
            Assert.Contains(platform.Applies[0].DnsServers, address => address.AddressFamily == AddressFamily.InterNetworkV6);
            Assert.DoesNotContain(IPAddress.Loopback, platform.Applies[0].BypassAddresses);

            await runCts.CancelAsync();
            int exitCode = await run.WaitAsync(TimeSpan.FromSeconds(15));
            Assert.Equal(0, exitCode);
            Assert.Equal(string.Empty, stderr.Text.Trim());
            JsonElement stopped = await WaitForControlEventAsync(stdout, "stopped", timeoutMs: 2000);
            Assert.Equal("stopped", stopped.GetProperty("event").GetString());
            Assert.False(File.Exists(journalPath));
            Assert.True(device.IsDisposed);
            Assert.True(platform.Restores.Length >= 1);
            Assert.False(platform.Restores[^1].BlockIpv6);
            Assert.True(platform.Restores[^1].EnableIpv6);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(psk);
        }
    }

    [Fact]
    public async Task TunCommand_Ipv6AutoUnanswered_RollsBackToBlockRoutesAndDropsIpv6Locally()
    {
        using var dir = new TempDir();
        ServerConfigFile config = LatestTestConfig(SilentIpv6Gateway());
        byte[] psk = PasswordKeyDerivation.DerivePsk(config.Password!);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        try
        {
            using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
            await using var gateway = new LatestLayer3Gateway(new IPEndPoint(IPAddress.Loopback, 0), config, credentials);
            await gateway.StartAsync(timeout.Token);
            const string environmentName = "TSUBASA_TUN_LATEST_AUTO_PASSWORD";
            string profilePath = SaveLatestTunProfile(dir, gateway.LocalEndPoint.Port, environmentName);
            string journalPath = Path.Combine(dir.Path, "tun-auto.journal.json");
            var platform = new FakeTunnelHostPlatform();
            FakeTunDevice? createdDevice = null;
            var stdout = new CapturingTextWriter();
            var stderr = new CapturingTextWriter();
            using var runCts = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
            Task<int> run = TunCommand.RunAsync(
                new[] { "--profile", profilePath, "--transport", "udp", "--interface", "tsutest0", "--journal", journalPath, "--control", "--ipv6", "auto" },
                stdout, stderr, runCts.Token,
                environment: name => name == environmentName ? LatestTestPassword : null,
                standardInput: TextReader.Null,
                platform: platform,
                deviceFactory: _ => createdDevice ??= new FakeTunDevice("tsutest0"),
                ipv6ProbeTimeout: TimeSpan.FromMilliseconds(200));
            try
            {
                JsonElement ready = await WaitForControlEventAsync(stdout, "ready", timeoutMs: 10000);
                Assert.Equal("blocked", ready.GetProperty("ipv6Status").GetString());
                Assert.Equal("auto", ready.GetProperty("ipv6Mode").GetString());
                Assert.False(ready.GetProperty("ipv6").GetBoolean());
                Assert.True(ready.GetProperty("l3").GetBoolean());
                Assert.Equal("raw-ip-udp", ready.GetProperty("backend").GetString());

                Assert.Equal(2, platform.Applies.Length);
                Assert.False(platform.Applies[0].BlockIpv6);
                Assert.True(platform.Applies[0].EnableIpv6);
                Assert.Contains(platform.Applies[0].DnsServers, address => address.AddressFamily == AddressFamily.InterNetworkV6);
                Assert.True(platform.Applies[1].BlockIpv6);
                Assert.True(platform.Applies[1].EnableIpv6);
                Assert.DoesNotContain(platform.Applies[1].DnsServers, address => address.AddressFamily == AddressFamily.InterNetworkV6);
                Assert.Empty(platform.Applies[1].BypassAddresses);
                Assert.True(platform.Restores.Length >= 1);
                Assert.False(platform.Restores[0].BlockIpv6);
                TunnelJournal journal = new TunnelJournalStore(journalPath).Read()!;
                Assert.True(journal.Request.BlockIpv6);
                Assert.Equal("blocked", TunCommand.FormatIpv6Status(TunnelIpv6Status.Blocked));

                FakeTunDevice device = createdDevice ?? throw new InvalidOperationException("fake device was not created");
                long receivedBefore = gateway.GetStatistics().DatagramsReceived;
                byte[] v6Ping = RawIpTestPackets.IcmpEcho(
                    IPAddress.Parse("fd74:7375:6261::1"), IPAddress.Parse("fd74:7375:6261::2"), 0x4444, 1, "must-not-leak"u8);
                Assert.True(device.Inject(v6Ping));
                JsonElement stats = await WaitForControlEventAsync(stdout, "stats", timeoutMs: 5000,
                    predicate: element => element.GetProperty("ipv6BlockedPackets").GetInt64() >= 1);
                Assert.Equal(1, stats.GetProperty("activeConnections").GetInt64());
                await Task.Delay(200, timeout.Token);
                Assert.Equal(receivedBefore, gateway.GetStatistics().DatagramsReceived);
                Assert.Equal(0, gateway.GetStatistics().EchoReplies);

                await runCts.CancelAsync();
                int exitCode = await run.WaitAsync(TimeSpan.FromSeconds(15));
                Assert.Equal(0, exitCode);
                Assert.Equal(string.Empty, stderr.Text.Trim());
                Assert.False(File.Exists(journalPath));
                Assert.True(platform.Restores.Length >= 2);
                Assert.True(platform.Restores[^1].BlockIpv6);
                Assert.True(platform.Restores[^1].EnableIpv6);
                Assert.True(device.IsDisposed);
            }
            finally
            {
                if (!run.IsCompleted)
                {
                    await runCts.CancelAsync();
                    try { await run.WaitAsync(TimeSpan.FromSeconds(10)); } catch (Exception) { }
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(psk);
        }
    }

    [Fact]
    public async Task TunCommand_Ipv6RequireUnanswered_FailsAndRestoresOriginalState()
    {
        using var dir = new TempDir();
        ServerConfigFile config = LatestTestConfig(SilentIpv6Gateway());
        byte[] psk = PasswordKeyDerivation.DerivePsk(config.Password!);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try
        {
            using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
            await using var gateway = new LatestLayer3Gateway(new IPEndPoint(IPAddress.Loopback, 0), config, credentials);
            await gateway.StartAsync(timeout.Token);
            const string environmentName = "TSUBASA_TUN_LATEST_REQUIRE_PASSWORD";
            string profilePath = SaveLatestTunProfile(dir, gateway.LocalEndPoint.Port, environmentName);
            string journalPath = Path.Combine(dir.Path, "tun-require.journal.json");
            var platform = new FakeTunnelHostPlatform();
            FakeTunDevice? createdDevice = null;
            var stdout = new CapturingTextWriter();
            var stderr = new CapturingTextWriter();
            int exitCode = await TunCommand.RunAsync(
                new[] { "--profile", profilePath, "--transport", "udp", "--interface", "tsutest0", "--journal", journalPath, "--control", "--ipv6", "require" },
                stdout, stderr, timeout.Token,
                environment: name => name == environmentName ? LatestTestPassword : null,
                standardInput: TextReader.Null,
                platform: platform,
                deviceFactory: _ => createdDevice ??= new FakeTunDevice("tsutest0"),
                ipv6ProbeTimeout: TimeSpan.FromMilliseconds(250)).WaitAsync(TimeSpan.FromSeconds(20), timeout.Token);

            Assert.Equal(1, exitCode);
            Assert.Contains("E_TUN_RUN_FAILED: Ipv6Unavailable", stderr.Text, StringComparison.Ordinal);
            Assert.DoesNotContain("\"event\":\"ready\"", stdout.Text, StringComparison.Ordinal);
            Assert.Single(platform.Applies);
            Assert.False(platform.Applies[0].BlockIpv6);
            Assert.Single(platform.Restores);
            Assert.False(platform.Restores[0].BlockIpv6);
            Assert.False(File.Exists(journalPath));
            Assert.NotNull(createdDevice);
            Assert.True(createdDevice!.IsDisposed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(psk);
        }
    }

    [Fact]
    public async Task TunCommand_Ipv6Off_NeverProbesOrSendsIpv6AndDropsLocally()
    {
        using var dir = new TempDir();
        ServerConfigFile config = LatestTestConfig();
        byte[] psk = PasswordKeyDerivation.DerivePsk(config.Password!);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try
        {
            using ServerCredentialSet credentials = ServerCredentialSet.Derive(config);
            await using var gateway = new LatestLayer3Gateway(new IPEndPoint(IPAddress.Loopback, 0), config, credentials);
            await gateway.StartAsync(timeout.Token);
            const string environmentName = "TSUBASA_TUN_LATEST_OFF_PASSWORD";
            string profilePath = SaveLatestTunProfile(dir, gateway.LocalEndPoint.Port, environmentName);
            string journalPath = Path.Combine(dir.Path, "tun-off.journal.json");
            var platform = new FakeTunnelHostPlatform();
            FakeTunDevice? createdDevice = null;
            var stdout = new CapturingTextWriter();
            var stderr = new CapturingTextWriter();
            using var runCts = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
            Task<int> run = TunCommand.RunAsync(
                new[] { "--profile", profilePath, "--transport", "udp", "--interface", "tsutest0", "--mtu", "1280", "--journal", journalPath, "--control", "--ipv6", "off" },
                stdout, stderr, runCts.Token,
                environment: name => name == environmentName ? LatestTestPassword : null,
                standardInput: TextReader.Null,
                platform: platform,
                deviceFactory: _ => createdDevice ??= new FakeTunDevice("tsutest0"),
                ipv6ProbeTimeout: TimeSpan.FromSeconds(2));
            try
            {
                JsonElement ready = await WaitForControlEventAsync(stdout, "ready", timeoutMs: 10000);
                Assert.Equal("disabled", ready.GetProperty("ipv6Status").GetString());
                Assert.Equal("off", ready.GetProperty("ipv6Mode").GetString());
                Assert.False(ready.GetProperty("ipv6").GetBoolean());
                Assert.Single(platform.Applies);
                Assert.True(platform.Applies[0].BlockIpv6);
                Assert.True(platform.Applies[0].EnableIpv6);
                Assert.DoesNotContain(platform.Applies[0].DnsServers, address => address.AddressFamily == AddressFamily.InterNetworkV6);
                Assert.DoesNotContain(platform.Applies[0].BypassAddresses, address => address.AddressFamily == AddressFamily.InterNetworkV6);
                Assert.Empty(platform.Restores);

                FakeTunDevice device = createdDevice ?? throw new InvalidOperationException("fake device was not created");
                long receivedBefore = gateway.GetStatistics().DatagramsReceived;
                Assert.Equal(0, receivedBefore);
                byte[] v6Ping = RawIpTestPackets.IcmpEcho(
                    IPAddress.Parse("fd74:7375:6261::1"), IPAddress.Parse("fd74:7375:6261::2"), 0x5555, 1, "off-no-leak"u8);
                Assert.True(device.Inject(v6Ping));
                JsonElement stats = await WaitForControlEventAsync(stdout, "stats", timeoutMs: 5000,
                    predicate: element => element.GetProperty("ipv6BlockedPackets").GetInt64() >= 1);
                Assert.Equal(1, stats.GetProperty("activeConnections").GetInt64());
                await Task.Delay(200, timeout.Token);
                Assert.Equal(0, gateway.GetStatistics().DatagramsReceived);
                Assert.Equal(0, gateway.GetStatistics().EchoReplies);

                await runCts.CancelAsync();
                int exitCode = await run.WaitAsync(TimeSpan.FromSeconds(15));
                Assert.Equal(0, exitCode);
                Assert.Equal(string.Empty, stderr.Text.Trim());
                Assert.False(File.Exists(journalPath));
                Assert.Single(platform.Restores);
                Assert.True(platform.Restores[0].BlockIpv6);
            }
            finally
            {
                if (!run.IsCompleted)
                {
                    await runCts.CancelAsync();
                    try { await run.WaitAsync(TimeSpan.FromSeconds(10)); } catch (Exception) { }
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(psk);
        }
    }

    private static ServerGatewayConfigFile SilentIpv6Gateway()
    {
        return ServerGatewayConfigFile.CreateDefault() with
        {
            AllowedNetworks = new[] { "0.0.0.0/0" },
            LocalAddresses = new[] { "10.111.222.2" },
        };
    }

    private static ServerConfigFile LatestTestConfig(
        ServerGatewayConfigFile? gateway = null, int fecRepairs = 2, bool harq = true,
        IReadOnlyList<ServerPeerConfigFile>? peers = null, string? password = LatestTestPassword,
        string transport = "udp", int listenPort = 443, bool streams = true)
    {
        return ServerConfigFile.Create(
            "latest-cli-test", password, "127.0.0.1", 443,
            new IPEndPoint(IPAddress.Loopback, listenPort), gateway, fecGeneration: 16, fecRepairs: fecRepairs,
            harq: harq, reorder: true, peers: peers, transport: transport, streams: streams);
    }

    private static TransportOptions RawClientOptions(byte[] psk, ServerConfigFile server, params InnerPrefix[] prefixes)
    {
        return new TransportOptions
        {
            Psk = psk,
            InnerPrefixes = prefixes,
            FecEnabled = server.FecRepairs > 0,
            FecGeneration = server.FecGeneration,
            FecRepairs = server.FecRepairs,
            HarqEnabled = server.Harq,
            ReorderEnabled = server.Reorder,
            ReorderHold = TimeSpan.FromMilliseconds(10),
        };
    }

    private static string SaveLatestTunProfile(TempDir dir, int serverPort, string environmentName, string serverHost = "127.0.0.1")
    {
        ClientProfile profile = ClientProfile.Basic with
        {
            Name = "latest-cli-e2e-profile",
            ServerHost = serverHost,
            ServerPort = serverPort,
            PasswordEnvironmentVariable = environmentName,
            FecGeneration = 16,
            FecRepairs = 2,
            Harq = true,
            Reorder = true,
        };
        profile.Validate();
        string path = Path.Combine(dir.Path, "profile-" + Guid.NewGuid().ToString("N")[..8] + ".json");
        new ProfileStore(path).Save(profile);
        return path;
    }

    private static int GetUnusedUdpPort()
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)socket.LocalEndPoint!).Port;
    }

    private static async Task WaitUntilCliAsync(Func<bool> condition, string what, int timeoutMs = 8000)
    {
        Stopwatch watch = Stopwatch.StartNew();
        while (!condition())
        {
            if (watch.ElapsedMilliseconds > timeoutMs) throw new TimeoutException("Timed out waiting for " + what + ".");
            await Task.Delay(20);
        }
    }

    private static async Task AssertEchoRoundTripAsync(
        UdpTransportClient client, IPAddress source, IPAddress destination, string text, CancellationToken cancellationToken)
    {
        var received = new TaskCompletionSource<RawIpDatagram>(TaskCreationOptions.RunContinuationsAsynchronously);
        Action<RawIpDatagram> handler = datagram =>
        {
            if (datagram.Source.Equals(destination) && datagram.Destination.Equals(source))
                received.TrySetResult(datagram);
        };
        client.DatagramReceived += handler;
        try
        {
            ushort identifier = (ushort)(0x6000 + text.Length);
            byte[] ping = RawIpTestPackets.IcmpEcho(source, destination, identifier, 1, Encoding.UTF8.GetBytes(text));
            await client.SendAsync(ping, cancellationToken);
            RawIpDatagram reply = await received.Task.WaitAsync(TimeSpan.FromSeconds(8), cancellationToken);
            AssertIcmpEchoReply(reply.Payload, destination, source);
        }
        finally
        {
            client.DatagramReceived -= handler;
        }
    }

    private static bool IsIcmpReplyFrom(byte[] packet, IPAddress source, IPAddress destination)
    {
        if (!L3VpnPacketCodec.TryParse(packet, out L3VpnPacket parsed, out _)) return false;
        if (!parsed.Source.Equals(source) || !parsed.Destination.Equals(destination)) return false;
        if (parsed.AddressFamily == AddressFamily.InterNetwork && parsed.Protocol == 1) return packet[parsed.TransportOffset] == 0;
        if (parsed.AddressFamily == AddressFamily.InterNetworkV6 && parsed.Protocol == 58) return packet[parsed.TransportOffset] == 129;
        return false;
    }

    private static void AssertIcmpEchoReply(byte[] packet, IPAddress expectedSource, IPAddress expectedDestination)
    {
        Assert.True(L3VpnPacketCodec.TryParse(packet, out L3VpnPacket parsed, out string? error), error);
        Assert.Equal(expectedSource, parsed.Source);
        Assert.Equal(expectedDestination, parsed.Destination);
        Assert.False(parsed.IsIcmpEchoRequest);
        if (expectedSource.AddressFamily == AddressFamily.InterNetwork)
        {
            Assert.Equal(AddressFamily.InterNetwork, parsed.AddressFamily);
            Assert.Equal((byte)1, parsed.Protocol);
            Assert.Equal((byte)0, packet[parsed.TransportOffset]);
        }
        else
        {
            Assert.Equal(AddressFamily.InterNetworkV6, parsed.AddressFamily);
            Assert.Equal((byte)58, parsed.Protocol);
            Assert.Equal((byte)129, packet[parsed.TransportOffset]);
        }
    }

    private static async Task<JsonElement> WaitForControlEventAsync(
        CapturingTextWriter writer, string eventName, int timeoutMs = 5000, Func<JsonElement, bool>? predicate = null)
    {
        Stopwatch watch = Stopwatch.StartNew();
        while (watch.ElapsedMilliseconds < timeoutMs)
        {
            foreach (string line in writer.Snapshot().Split('\n'))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                try
                {
                    using JsonDocument document = JsonDocument.Parse(line);
                    JsonElement root = document.RootElement.Clone();
                    if (root.TryGetProperty("event", out JsonElement value) && value.GetString() == eventName &&
                        (predicate is null || predicate(root)))
                        return root;
                }
                catch (JsonException)
                {
                }
            }
            await Task.Delay(20);
        }
        throw new TimeoutException("Timed out waiting for control event '" + eventName + "'; output:\n" + writer.Snapshot());
    }

    private sealed class CapturingTextWriter : TextWriter
    {
        private readonly object _gate = new();
        private readonly StringBuilder _text = new();

        public override Encoding Encoding => Encoding.UTF8;

        public override void Write(char value)
        {
            lock (_gate) _text.Append(value);
        }

        public override void Write(string? value)
        {
            lock (_gate) _text.Append(value);
        }

        public override void WriteLine(string? value)
        {
            lock (_gate)
            {
                _text.Append(value);
                _text.Append('\n');
            }
        }

        public string Text => Snapshot();

        public string Snapshot()
        {
            lock (_gate) return _text.ToString();
        }
    }

    private sealed class FakeTunnelHostPlatform : ITunnelPlatform
    {
        private readonly object _gate = new();
        private readonly List<TunnelPlatformRequest> _applies = new();
        private readonly List<TunnelPlatformRequest> _restores = new();

        public string Id => "fake-latest-cli-platform";

        public TunnelPlatformRequest[] Applies
        {
            get { lock (_gate) return _applies.ToArray(); }
        }

        public TunnelPlatformRequest[] Restores
        {
            get { lock (_gate) return _restores.ToArray(); }
        }

        public ValueTask<TunnelPlatformSnapshot> CaptureAsync(TunnelPlatformRequest request, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            using JsonDocument document = JsonDocument.Parse("{}");
            return ValueTask.FromResult(new TunnelPlatformSnapshot
            {
                PlatformId = Id,
                InterfaceName = request.InterfaceName,
                OriginalState = document.RootElement.Clone(),
            });
        }

        public ValueTask ApplyAsync(TunnelPlatformSnapshot original, TunnelPlatformRequest request, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            lock (_gate) _applies.Add(request);
            return ValueTask.CompletedTask;
        }

        public ValueTask RestoreAsync(TunnelPlatformSnapshot original, TunnelPlatformRequest request, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            lock (_gate) _restores.Add(request);
            return ValueTask.CompletedTask;
        }
    }

    private sealed class FakeTunDevice : ITunDevice
    {
        private readonly Channel<byte[]> _incoming = Channel.CreateUnbounded<byte[]>();
        private readonly Channel<byte[]> _outgoing = Channel.CreateUnbounded<byte[]>();
        private int _disposed;

        public FakeTunDevice(string interfaceName)
        {
            InterfaceName = interfaceName;
        }

        public string? InterfaceName { get; }
        public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

        public async ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            try
            {
                byte[] packet = await _incoming.Reader.ReadAsync(cancellationToken);
                if (packet.Length > buffer.Length) return -1;
                packet.CopyTo(buffer);
                return packet.Length;
            }
            catch (ChannelClosedException)
            {
                return 0;
            }
        }

        public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (IsDisposed || !_outgoing.Writer.TryWrite(packet.ToArray()))
                throw new ObjectDisposedException(nameof(FakeTunDevice));
            return ValueTask.CompletedTask;
        }

        public bool Inject(byte[] packet) => !IsDisposed && _incoming.Writer.TryWrite(packet);

        public async Task<byte[]> ReadOutputAsync(Func<byte[], bool> predicate, int timeoutMs = 5000)
        {
            using var timeout = new CancellationTokenSource(timeoutMs);
            while (true)
            {
                byte[] packet;
                try
                {
                    packet = await _outgoing.Reader.ReadAsync(timeout.Token);
                }
                catch (OperationCanceledException)
                {
                    throw new TimeoutException("Timed out waiting for a matching packet from the fake TUN device.");
                }
                if (predicate(packet)) return packet;
            }
        }

        public ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                _incoming.Writer.TryComplete();
                _outgoing.Writer.TryComplete();
            }
            return ValueTask.CompletedTask;
        }
    }

    private readonly record struct CapturedTcpSegment(uint SequenceNumber, uint AcknowledgmentNumber, byte Flags, byte[] Payload);

    private static async Task<CapturedTcpSegment> ReadGatewayTcpAsync(ChannelReader<RawIpDatagram> replies,
        IPAddress source, IPAddress destination, int sourcePort, int destinationPort,
        Func<CapturedTcpSegment, bool> accept, CancellationToken cancellationToken)
    {
        using var wait = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        wait.CancelAfter(TimeSpan.FromSeconds(10));
        while (true)
        {
            RawIpDatagram datagram = await replies.ReadAsync(wait.Token);
            if (!L3VpnPacketCodec.TryParse(datagram.Payload, out L3VpnPacket parsed, out _) ||
                parsed.Protocol != 6 || !parsed.Source.Equals(source) || !parsed.Destination.Equals(destination)) continue;
            ReadOnlySpan<byte> tcp = datagram.Payload.AsSpan(parsed.TransportOffset);
            if (tcp.Length < 20 || BinaryPrimitives.ReadUInt16BigEndian(tcp) != sourcePort ||
                BinaryPrimitives.ReadUInt16BigEndian(tcp[2..]) != destinationPort) continue;
            int headerLength = (tcp[12] >> 4) * 4;
            if (headerLength < 20 || headerLength > tcp.Length) continue;
            var segment = new CapturedTcpSegment(BinaryPrimitives.ReadUInt32BigEndian(tcp[4..]),
                BinaryPrimitives.ReadUInt32BigEndian(tcp[8..]), tcp[13], tcp[headerLength..].ToArray());
            if (accept(segment)) return segment;
        }
    }

    private sealed class TcpLoopbackEchoServer : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _acceptLoop;
        private int _accepted;

        public TcpLoopbackEchoServer(IPAddress address)
        {
            _listener = new TcpListener(address, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _acceptLoop = AcceptLoopAsync();
        }

        public int Port { get; }
        public int Accepted => Volatile.Read(ref _accepted);

        private async Task AcceptLoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient client;
                try { client = await _listener.AcceptTcpClientAsync(_cts.Token); }
                catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException) { break; }
                Interlocked.Increment(ref _accepted);
                using (client)
                {
                    NetworkStream stream = client.GetStream();
                    byte[] buffer = new byte[4096];
                    try
                    {
                        while (true)
                        {
                            int read = await stream.ReadAsync(buffer, _cts.Token);
                            if (read == 0) break;
                            await stream.WriteAsync(buffer.AsMemory(0, read), _cts.Token);
                        }
                    }
                    catch (Exception ex) when (ex is OperationCanceledException or IOException or SocketException or ObjectDisposedException) { }
                }
            }
        }

        public async ValueTask DisposeAsync()
        {
            await _cts.CancelAsync();
            _listener.Stop();
            try { await _acceptLoop; } catch (Exception) { }
            _cts.Dispose();
        }
    }

    private sealed class UdpLoopbackEchoServer : IAsyncDisposable
    {
        private readonly Socket _socket;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;

        public UdpLoopbackEchoServer(AddressFamily family)
        {
            _socket = new Socket(family, SocketType.Dgram, ProtocolType.Udp);
            _socket.Bind(new IPEndPoint(family == AddressFamily.InterNetwork ? IPAddress.Loopback : IPAddress.IPv6Loopback, 0));
            Port = ((IPEndPoint)_socket.LocalEndPoint!).Port;
            _loop = Task.Run(LoopAsync);
        }

        public int Port { get; }

        private async Task LoopAsync()
        {
            byte[] buffer = new byte[4096];
            EndPoint remote = new IPEndPoint(_socket.AddressFamily == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any, 0);
            while (!_cts.IsCancellationRequested)
            {
                SocketReceiveFromResult received;
                try
                {
                    received = await _socket.ReceiveFromAsync(buffer, SocketFlags.None, remote, _cts.Token);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch (SocketException) when (_cts.IsCancellationRequested)
                {
                    break;
                }
                try
                {
                    byte[] request = buffer.AsSpan(0, received.ReceivedBytes).ToArray();
                    await _socket.SendToAsync(request, SocketFlags.None, received.RemoteEndPoint, _cts.Token);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
            }
        }

        public async ValueTask DisposeAsync()
        {
            await _cts.CancelAsync();
            _socket.Dispose();
            try { await _loop; } catch (Exception) { }
            _cts.Dispose();
        }
    }
}

internal static class RawIpTestPackets
{
    public static byte[] Udp(IPAddress source, int sourcePort, IPAddress destination, int destinationPort,
        ReadOnlySpan<byte> payload, byte hopLimit = 64)
    {
        if (source.AddressFamily != destination.AddressFamily) throw new ArgumentException("Address families must match.");
        byte[] udp = new byte[8 + payload.Length];
        BinaryPrimitives.WriteUInt16BigEndian(udp, checked((ushort)sourcePort));
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(2), checked((ushort)destinationPort));
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(4), checked((ushort)udp.Length));
        payload.CopyTo(udp.AsSpan(8));
        ushort checksum = TransportChecksum(source, destination, 17, udp);
        if (checksum == 0) checksum = 0xFFFF;
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(6), checksum);
        return source.AddressFamily == AddressFamily.InterNetwork
            ? RawIpv4(source, destination, 17, udp, ttl: hopLimit)
            : RawIpv6(source, destination, 17, udp, hopLimit);
    }

    public static byte[] RawIpv4(IPAddress source, IPAddress destination, byte protocol, ReadOnlySpan<byte> payload, byte ttl = 64)
    {
        byte[] packet = new byte[20 + payload.Length];
        packet[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2), checked((ushort)packet.Length));
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4), 1);
        packet[8] = ttl;
        packet[9] = protocol;
        source.GetAddressBytes().CopyTo(packet, 12);
        destination.GetAddressBytes().CopyTo(packet, 16);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10), L3VpnPacketCodec.ComputeChecksum(packet.AsSpan(0, 20)));
        payload.CopyTo(packet.AsSpan(20));
        return packet;
    }

    public static byte[] RawIpv6(IPAddress source, IPAddress destination, byte nextHeader, ReadOnlySpan<byte> payload, byte hopLimit = 64)
    {
        byte[] packet = new byte[40 + payload.Length];
        packet[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4), checked((ushort)payload.Length));
        packet[6] = nextHeader;
        packet[7] = hopLimit;
        source.GetAddressBytes().CopyTo(packet, 8);
        destination.GetAddressBytes().CopyTo(packet, 24);
        payload.CopyTo(packet.AsSpan(40));
        return packet;
    }

    public static byte[] IcmpEcho(IPAddress source, IPAddress destination, ushort identifier, ushort sequence,
        ReadOnlySpan<byte> payload, byte hopLimit = 64)
    {
        bool ipv4 = source.AddressFamily == AddressFamily.InterNetwork;
        if (destination.AddressFamily != source.AddressFamily) throw new ArgumentException("Address families must match.");
        byte[] icmp = new byte[8 + payload.Length];
        icmp[0] = ipv4 ? (byte)8 : (byte)128;
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(4), identifier);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(6), sequence);
        payload.CopyTo(icmp.AsSpan(8));
        ushort checksum = ipv4
            ? L3VpnPacketCodec.ComputeChecksum(icmp)
            : TransportChecksum(source, destination, 58, icmp);
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(2), checksum);
        return ipv4
            ? RawIpv4(source, destination, 1, icmp, ttl: hopLimit)
            : RawIpv6(source, destination, 58, icmp, hopLimit);
    }

    internal static ushort TransportChecksum(IPAddress source, IPAddress destination, byte protocol, ReadOnlySpan<byte> payload)
    {
        bool ipv4 = source.AddressFamily == AddressFamily.InterNetwork;
        int pseudoLength = ipv4 ? 12 : 40;
        byte[] buffer = new byte[pseudoLength + payload.Length];
        source.GetAddressBytes().CopyTo(buffer, 0);
        destination.GetAddressBytes().CopyTo(buffer, ipv4 ? 4 : 16);
        if (ipv4)
        {
            buffer[9] = protocol;
            BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(10), checked((ushort)payload.Length));
        }
        else
        {
            BinaryPrimitives.WriteUInt32BigEndian(buffer.AsSpan(32), checked((uint)payload.Length));
            buffer[39] = protocol;
        }
        payload.CopyTo(buffer.AsSpan(pseudoLength));
        return L3VpnPacketCodec.ComputeChecksum(buffer);
    }
}
