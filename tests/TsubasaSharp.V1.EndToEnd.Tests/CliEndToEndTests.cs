using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using TsubasaSharp.V1.Dns;
using TsubasaSharp.V1.Exit;

namespace TsubasaSharp.V1.EndToEnd.Tests;

/// <summary>
/// Drives the actual compiled CLI process over its loopback listener. The server is a real
/// TLS 1.3 ServerHost with the HTTP/2 TS1 lane and TCP exit service; no test-only carrier is
/// involved. Only the exit connector maps the documentation destination to a loopback echo.
/// </summary>
public sealed partial class CliEndToEndTests
{
    private const string EnvironmentTokenName = "TSUBASA_V1_CLI_E2E_TOKEN";
    private const string UnwiredEnvironmentName = "TSUBASA_V1_CLI_E2E_UNWIRED";
    private static readonly TimeSpan NetworkTimeout = TimeSpan.FromSeconds(60);

    [Tls13PlatformFact]
    public async Task Compiled_cli_runs_socks5_env_token_flow_over_real_tls_http2_exit()
    {
        await using CliEndToEndServer server = await CliEndToEndServer.StartAsync();
        using var workspace = new CliEndToEndWorkspace();
        using var timeout = new CancellationTokenSource(NetworkTimeout);
        CancellationToken cancellationToken = timeout.Token;

        int proxyPort = ReserveLoopbackPort();
        string configPath = workspace.WriteText("client.json",
            CreateClientConfiguration(proxyPort, server.ServerPort, "environment", EnvironmentTokenName).ToJsonString());
        string trustRootPath = workspace.WriteText("trust.pem", server.TrustRoot.ExportCertificatePem() + Environment.NewLine);
        var childEnvironment = new Dictionary<string, string> { [EnvironmentTokenName] = server.Token };
        await using CliChildProcess child = CliChildProcess.Start(configPath, trustRootPath, environment: childEnvironment);

        int announcedPort = await child.WaitForListeningAsync(NetworkTimeout, cancellationToken);
        Assert.Equal(proxyPort, announcedPort);
        Assert.False(child.HasExited, "The compiled CLI exited after announcing the loopback listener.");

        byte[] payload = EndToEndWireClient.CreatePayload(8193);
        (TcpClient client, byte reply) = await EndToEndWireClient.Socks5Async(
            proxyPort, TcpExitEndToEndHost.RoutedDestination, server.UpstreamPort, cancellationToken);
        using (client)
        {
            Assert.Equal(0, reply);
            NetworkStream stream = client.GetStream();
            byte[] banner = new byte[LoopbackEchoServer.Banner.Length];
            await EndToEndWireClient.ReadExactlyAsync(stream, banner, cancellationToken);
            Assert.Equal(LoopbackEchoServer.Banner, Encoding.ASCII.GetString(banner));

            await TestWait.AssertEventuallyAsync(
                () => server.Connector.Calls == 1,
                "The HTTP/2 exit connector was not reached by the compiled CLI flow.",
                cancellationToken: cancellationToken);
            TcpExitRequest request = Assert.Single(server.Connector.Requests);
            Assert.Equal(TcpExitEndToEndHost.RoutedDestination, request.DestinationAddress);
            Assert.Equal(server.UpstreamPort, request.DestinationPort);
            Assert.Equal(1, server.Authorizer.Calls);

            Task write = stream.WriteAsync(payload, cancellationToken).AsTask();
            byte[] echoed = new byte[payload.Length];
            await EndToEndWireClient.ReadExactlyAsync(stream, echoed, cancellationToken);
            await write;
            Assert.Equal(payload, echoed);

            EndToEndWireClient.ShutdownSend(client);
            byte[] tail = await EndToEndWireClient.ReadToEndAsync(stream, cancellationToken);
            Assert.Equal(LoopbackEchoServer.Tail, Encoding.ASCII.GetString(tail));
        }

        await TestWait.AssertEventuallyAsync(
            () => server.Upstream.ReceivedBytes == payload.Length,
            "The loopback upstream did not receive exactly the bytes sent through the compiled CLI.",
            cancellationToken: cancellationToken);
        Assert.Equal(1, server.Upstream.AcceptedConnections);
        Assert.Null(server.Upstream.UnexpectedError);
        ObservedTcpExitConnection connection = Assert.Single(server.Connector.Connections);
        await TestWait.AssertEventuallyAsync(
            () => connection.IsDisposed,
            "The exit connection was not disposed after the compiled CLI flow finished.",
            cancellationToken: cancellationToken);

        AssertTokenNotLeaked(child, server.Token);
        int exitCode = await child.StopAsync(TimeSpan.FromSeconds(20));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(0, exitCode);
            Assert.Contains("run: stopping", child.StandardOutput);
            Assert.Contains("run: stopped", child.StandardOutput);
        }
        Assert.Contains("exit: edge-a state=Connected carrier=T1TlsHttp2", child.StandardOutput);
        AssertTokenNotLeaked(child, server.Token);
    }

    [Tls13PlatformFact]
    public async Task Compiled_cli_accepts_http_connect_with_file_token_and_trust_root()
    {
        await using CliEndToEndServer server = await CliEndToEndServer.StartAsync();
        using var workspace = new CliEndToEndWorkspace();
        using var timeout = new CancellationTokenSource(NetworkTimeout);
        CancellationToken cancellationToken = timeout.Token;

        int proxyPort = ReserveLoopbackPort();
        string configPath = workspace.WriteText("client.json",
            CreateClientConfiguration(proxyPort, server.ServerPort, "file", "edge-a.token").ToJsonString());
        string trustRootPath = workspace.WriteText("trust.pem", server.TrustRoot.ExportCertificatePem() + Environment.NewLine);
        workspace.WriteText("edge-a.token", server.Token + "\n", ownerOnly: true);
        Assert.False(File.ReadAllText(configPath).Contains(server.Token, StringComparison.Ordinal),
            "The client configuration must reference the file credential instead of containing the token.");

        await using CliChildProcess child = CliChildProcess.Start(configPath, trustRootPath, secretFileRoot: workspace.Root);
        int announcedPort = await child.WaitForListeningAsync(NetworkTimeout, cancellationToken);
        Assert.Equal(proxyPort, announcedPort);

        string authority = TcpExitEndToEndHost.RoutedDestination + ":" + server.UpstreamPort;
        (TcpClient client, string header) = await EndToEndWireClient.HttpConnectAsync(
            proxyPort, authority, cancellationToken);
        byte[] payload = EndToEndWireClient.CreatePayload(4099);
        using (client)
        {
            Assert.StartsWith("HTTP/1.1 200 Connection Established", header);
            NetworkStream stream = client.GetStream();
            byte[] banner = new byte[LoopbackEchoServer.Banner.Length];
            await EndToEndWireClient.ReadExactlyAsync(stream, banner, cancellationToken);
            Assert.Equal(LoopbackEchoServer.Banner, Encoding.ASCII.GetString(banner));

            Task write = stream.WriteAsync(payload, cancellationToken).AsTask();
            byte[] echoed = new byte[payload.Length];
            await EndToEndWireClient.ReadExactlyAsync(stream, echoed, cancellationToken);
            await write;
            Assert.Equal(payload, echoed);

            EndToEndWireClient.ShutdownSend(client);
            byte[] tail = await EndToEndWireClient.ReadToEndAsync(stream, cancellationToken);
            Assert.Equal(LoopbackEchoServer.Tail, Encoding.ASCII.GetString(tail));
        }

        await TestWait.AssertEventuallyAsync(
            () => server.Connector.Calls == 1,
            "The HTTP CONNECT flow did not reach the exit connector.",
            cancellationToken: cancellationToken);
        TcpExitRequest request = Assert.Single(server.Connector.Requests);
        Assert.Equal(TcpExitEndToEndHost.RoutedDestination, request.DestinationAddress);
        Assert.Equal(server.UpstreamPort, request.DestinationPort);
        Assert.Equal(1, server.Authorizer.Calls);
        await TestWait.AssertEventuallyAsync(
            () => server.Upstream.ReceivedBytes == payload.Length,
            "The HTTP CONNECT echo payload did not reach the loopback upstream unchanged.",
            cancellationToken: cancellationToken);
        Assert.Equal(1, server.Upstream.AcceptedConnections);
        Assert.Null(server.Upstream.UnexpectedError);

        AssertTokenNotLeaked(child, server.Token);
        int exitCode = await child.StopAsync(TimeSpan.FromSeconds(20));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(0, exitCode);
            Assert.Contains("run: stopping", child.StandardOutput);
            Assert.Contains("run: stopped", child.StandardOutput);
        }
        Assert.Contains("exit: edge-a state=Connected carrier=T1TlsHttp2", child.StandardOutput);
        AssertTokenNotLeaked(child, server.Token);
    }

    [Fact]
    public async Task Compiled_cli_rejects_fake_ip_and_untrusted_encrypted_dns_before_listening()
    {
        using var workspace = new CliEndToEndWorkspace();
        using var timeout = new CancellationTokenSource(NetworkTimeout);
        CancellationToken cancellationToken = timeout.Token;
        int proxyPort = ReserveLoopbackPort();

        JsonObject fakeIpConfig = CreateClientConfiguration(
            proxyPort, 18443, "environment", UnwiredEnvironmentName);
        AddCustomUdpDns(fakeIpConfig, 5353);
        fakeIpConfig["dns"]!["fakeIp"] = new JsonObject
        {
            ["enabled"] = true,
            ["prefixes"] = new JsonArray("198.18.0.0/15"),
        };
        string fakeIpPath = workspace.WriteText("fake-ip.json", fakeIpConfig.ToJsonString());
        await using CliChildProcess fakeIpChild = CliChildProcess.Start(fakeIpPath);
        int fakeIpExit = await fakeIpChild.WaitForExitAsync(NetworkTimeout, cancellationToken);
        Assert.Equal(1, fakeIpExit);
        Assert.Equal("", fakeIpChild.StandardOutput);
        Assert.Contains("error: cli.dns_fakeip_unsupported [$.dns.fakeIp]", fakeIpChild.StandardError);
        Assert.Contains("run: rejected", fakeIpChild.StandardError);
        Assert.DoesNotContain("run: starting", fakeIpChild.StandardOutput + fakeIpChild.StandardError);
        Assert.DoesNotContain("run: listening on", fakeIpChild.StandardOutput + fakeIpChild.StandardError);

        JsonObject encryptedConfig = CreateClientConfiguration(
            proxyPort, 18443, "environment", UnwiredEnvironmentName);
        encryptedConfig["dns"] = JsonNode.Parse("""
            {
              "mode": "custom",
              "pools": [
                {
                  "id": "encrypted-dns",
                  "upstreams": [{ "type": "doh", "url": "https://192.0.2.53/dns-query" }]
                }
              ],
              "defaultPool": "encrypted-dns"
            }
            """);
        string encryptedPath = workspace.WriteText("encrypted-dns.json", encryptedConfig.ToJsonString());
        await using CliChildProcess encryptedChild = CliChildProcess.Start(encryptedPath);
        int encryptedExit = await encryptedChild.WaitForExitAsync(NetworkTimeout, cancellationToken);
        Assert.Equal(1, encryptedExit);
        Assert.Equal("", encryptedChild.StandardOutput);
        Assert.Contains(
            "error: cli.dns_trust_root_required [$.dns.pools[0].upstreams[0]]", encryptedChild.StandardError);
        Assert.Contains("run: rejected", encryptedChild.StandardError);
        Assert.DoesNotContain("run: starting", encryptedChild.StandardOutput + encryptedChild.StandardError);
        Assert.DoesNotContain("run: listening on", encryptedChild.StandardOutput + encryptedChild.StandardError);
    }

    [Tls13PlatformFact]
    public async Task Compiled_cli_resolves_socks5_and_http_connect_domains_with_custom_udp_dns()
    {
        await using CliEndToEndServer server = await CliEndToEndServer.StartAsync();
        await using var dns = new CliEndToEndDnsServer(TcpExitEndToEndHost.RoutedDestination);
        using var workspace = new CliEndToEndWorkspace();
        using var timeout = new CancellationTokenSource(NetworkTimeout);
        CancellationToken cancellationToken = timeout.Token;

        const string tokenEnvironmentName = "TSUBASA_V1_CLI_E2E_DNS_TOKEN";
        int proxyPort = ReserveLoopbackPort();
        JsonObject document = CreateClientConfiguration(
            proxyPort, server.ServerPort, "environment", tokenEnvironmentName);
        AddCustomUdpDns(document, dns.Port);
        string configPath = workspace.WriteText("client.json", document.ToJsonString());
        string trustRootPath = workspace.WriteText("trust.pem", server.TrustRoot.ExportCertificatePem() + Environment.NewLine);
        var childEnvironment = new Dictionary<string, string> { [tokenEnvironmentName] = server.Token };
        await using CliChildProcess child = CliChildProcess.Start(
            configPath, trustRootPath, environment: childEnvironment);

        int announcedPort = await child.WaitForListeningAsync(NetworkTimeout, cancellationToken);
        Assert.Equal(proxyPort, announcedPort);
        Assert.Equal(0, dns.QueryCount);

        byte[] socksPayload = EndToEndWireClient.CreatePayload(2049);
        (TcpClient socksClient, byte reply) = await EndToEndWireClient.Socks5Async(
            proxyPort, CliEndToEndDnsServer.SocksDomain, server.UpstreamPort, cancellationToken);
        using (socksClient)
        {
            Assert.Equal(0, reply);
            NetworkStream stream = socksClient.GetStream();
            byte[] banner = new byte[LoopbackEchoServer.Banner.Length];
            await EndToEndWireClient.ReadExactlyAsync(stream, banner, cancellationToken);
            Assert.Equal(LoopbackEchoServer.Banner, Encoding.ASCII.GetString(banner));

            await TestWait.AssertEventuallyAsync(
                () => server.Connector.Calls == 1,
                "The domain SOCKS5 flow did not reach the exit connector.",
                cancellationToken: cancellationToken);
            TcpExitRequest request = Assert.Single(server.Connector.Requests);
            Assert.Equal(TcpExitEndToEndHost.RoutedDestination, request.DestinationAddress);
            Assert.Equal(server.UpstreamPort, request.DestinationPort);
            Assert.Equal(1, server.Authorizer.Calls);

            Task write = stream.WriteAsync(socksPayload, cancellationToken).AsTask();
            byte[] echoed = new byte[socksPayload.Length];
            await EndToEndWireClient.ReadExactlyAsync(stream, echoed, cancellationToken);
            await write;
            Assert.Equal(socksPayload, echoed);
            EndToEndWireClient.ShutdownSend(socksClient);
            byte[] tail = await EndToEndWireClient.ReadToEndAsync(stream, cancellationToken);
            Assert.Equal(LoopbackEchoServer.Tail, Encoding.ASCII.GetString(tail));
        }

        await TestWait.AssertEventuallyAsync(
            () => server.Upstream.ReceivedBytes == socksPayload.Length,
            "The domain SOCKS5 echo payload did not reach the loopback upstream unchanged.",
            cancellationToken: cancellationToken);
        Assert.Equal(1, server.Upstream.AcceptedConnections);
        Assert.Null(server.Upstream.UnexpectedError);
        Assert.True(dns.QueryCount >= 2);
        Assert.Contains(DnsRecordType.A, dns.QueryTypes);
        Assert.Contains(DnsRecordType.AAAA, dns.QueryTypes);
        Assert.Empty(dns.ServerErrors);
        int queriesAfterSocks = dns.QueryCount;

        byte[] httpPayload = EndToEndWireClient.CreatePayload(4099);
        string authority = CliEndToEndDnsServer.HttpDomain + ":" + server.UpstreamPort;
        (TcpClient httpClient, string header) = await EndToEndWireClient.HttpConnectAsync(
            proxyPort, authority, cancellationToken);
        using (httpClient)
        {
            Assert.StartsWith("HTTP/1.1 200 Connection Established", header);
            NetworkStream stream = httpClient.GetStream();
            byte[] banner = new byte[LoopbackEchoServer.Banner.Length];
            await EndToEndWireClient.ReadExactlyAsync(stream, banner, cancellationToken);
            Assert.Equal(LoopbackEchoServer.Banner, Encoding.ASCII.GetString(banner));

            await TestWait.AssertEventuallyAsync(
                () => server.Connector.Calls == 2,
                "The domain HTTP CONNECT flow did not reach the exit connector.",
                cancellationToken: cancellationToken);
            Assert.Equal(2, server.Connector.Requests.Count);
            TcpExitRequest httpRequest = server.Connector.Requests[1];
            Assert.Equal(TcpExitEndToEndHost.RoutedDestination, httpRequest.DestinationAddress);
            Assert.Equal(server.UpstreamPort, httpRequest.DestinationPort);
            Assert.Equal(2, server.Authorizer.Calls);

            Task write = stream.WriteAsync(httpPayload, cancellationToken).AsTask();
            byte[] echoed = new byte[httpPayload.Length];
            await EndToEndWireClient.ReadExactlyAsync(stream, echoed, cancellationToken);
            await write;
            Assert.Equal(httpPayload, echoed);
            EndToEndWireClient.ShutdownSend(httpClient);
            byte[] tail = await EndToEndWireClient.ReadToEndAsync(stream, cancellationToken);
            Assert.Equal(LoopbackEchoServer.Tail, Encoding.ASCII.GetString(tail));
        }

        await TestWait.AssertEventuallyAsync(
            () => server.Upstream.ReceivedBytes == socksPayload.Length + httpPayload.Length,
            "The domain HTTP CONNECT echo payload did not reach the loopback upstream unchanged.",
            cancellationToken: cancellationToken);
        Assert.Equal(2, server.Upstream.AcceptedConnections);
        Assert.Null(server.Upstream.UnexpectedError);
        Assert.True(dns.QueryCount > queriesAfterSocks);
        Assert.Empty(dns.ServerErrors);

        AssertTokenNotLeaked(child, server.Token);
        Assert.False(child.StandardOutput.Contains(CliEndToEndDnsServer.SocksDomain, StringComparison.Ordinal));
        Assert.False(child.StandardOutput.Contains(CliEndToEndDnsServer.HttpDomain, StringComparison.Ordinal));
        int exitCode = await child.StopAsync(TimeSpan.FromSeconds(20));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(0, exitCode);
            Assert.Contains("run: stopping", child.StandardOutput);
            Assert.Contains("run: stopped", child.StandardOutput);
        }
        Assert.Contains("exit: edge-a state=Connected carrier=T1TlsHttp2", child.StandardOutput);
        AssertTokenNotLeaked(child, server.Token);
    }

    [Fact]
    public async Task Compiled_cli_rejects_unwired_tun_and_lan_share_before_listening_and_never_echoes_the_secret()
    {
        using var workspace = new CliEndToEndWorkspace();
        using var timeout = new CancellationTokenSource(NetworkTimeout);
        CancellationToken cancellationToken = timeout.Token;

        int proxyPort = ReserveLoopbackPort();
        JsonObject document = CreateClientConfiguration(
            proxyPort, 18443, "environment", UnwiredEnvironmentName);
        AddUnwiredFeatures(document);
        string configPath = workspace.WriteText("client.json", document.ToJsonString());
        string sentinel = "cli-e2e-unwired-secret-sentinel-" + Guid.NewGuid().ToString("N");
        var childEnvironment = new Dictionary<string, string> { [UnwiredEnvironmentName] = sentinel };
        await using CliChildProcess child = CliChildProcess.Start(configPath, environment: childEnvironment);

        int exitCode = await child.WaitForExitAsync(NetworkTimeout, cancellationToken);

        Assert.Equal(1, exitCode);
        Assert.Equal("", child.StandardOutput);
        Assert.Contains("error: client_host.unsupported_capability [$.tun]", child.StandardError);
        Assert.Contains("error: client_host.unsupported_capability [$.lanShare.enabled]", child.StandardError);
        Assert.DoesNotContain("systemProxy", child.StandardError);
        Assert.Contains("run: rejected", child.StandardError);
        Assert.DoesNotContain("run: starting", child.StandardOutput + child.StandardError);
        Assert.DoesNotContain("run: listening on", child.StandardOutput + child.StandardError);
        AssertTokenNotLeaked(child, sentinel);
        AssertTokenNotLeaked(child, UnwiredEnvironmentName);
    }

    [Fact]
    public async Task Compiled_cli_rejects_enabled_system_proxy_without_per_run_consent_before_listening()
    {
        using var workspace = new CliEndToEndWorkspace();
        using var timeout = new CancellationTokenSource(NetworkTimeout);
        CancellationToken cancellationToken = timeout.Token;

        int proxyPort = ReserveLoopbackPort();
        JsonObject document = CreateClientConfiguration(
            proxyPort, 18443, "environment", UnwiredEnvironmentName);
        document["systemProxy"] = JsonNode.Parse("""
            { "enabled": true }
            """);
        string configPath = workspace.WriteText("client.json", document.ToJsonString());
        string sentinel = "cli-e2e-system-proxy-consent-secret-" + Guid.NewGuid().ToString("N");
        var childEnvironment = new Dictionary<string, string> { [UnwiredEnvironmentName] = sentinel };
        await using CliChildProcess child = CliChildProcess.Start(configPath, environment: childEnvironment);

        int exitCode = await child.WaitForExitAsync(NetworkTimeout, cancellationToken);

        Assert.Equal(1, exitCode);
        Assert.Equal("", child.StandardOutput);
        Assert.Contains("error: cli.system_proxy_consent_required [$.systemProxy.enabled]", child.StandardError);
        Assert.Contains("run: rejected", child.StandardError);
        Assert.DoesNotContain("run: starting", child.StandardOutput + child.StandardError);
        Assert.DoesNotContain("run: listening on", child.StandardOutput + child.StandardError);
        Assert.DoesNotContain("system-proxy: apply", child.StandardOutput + child.StandardError);
        AssertTokenNotLeaked(child, sentinel);
        AssertTokenNotLeaked(child, UnwiredEnvironmentName);
    }

    private static JsonObject CreateClientConfiguration(
        int proxyPort, int serverPort, string credentialKind, string credentialName)
    {
        return new JsonObject
        {
            ["version"] = 1,
            ["localProxy"] = new JsonObject { ["bind"] = "127.0.0.1", ["port"] = proxyPort },
            ["nodes"] = new JsonArray(new JsonObject
            {
                ["id"] = "edge-a",
                ["name"] = "Synthetic CLI exit",
                ["endpoint"] = "https://localhost:" + serverPort + "/",
                ["serverName"] = "localhost",
                ["credential"] = new JsonObject { ["kind"] = credentialKind, ["name"] = credentialName },
            }),
            ["pools"] = new JsonArray(new JsonObject
            {
                ["id"] = "primary",
                ["members"] = new JsonArray("edge-a"),
                ["selector"] = "failover",
            }),
            ["policy"] = new JsonObject { ["defaultPool"] = "primary" },
        };
    }

    private static void AddUnwiredFeatures(JsonObject document)
    {
        document["tun"] = JsonNode.Parse("""
            { "mode": "split", "includeIpv6": true, "routes": ["10.0.0.0/8", "fd00::/8"] }
            """);
        document["lanShare"] = JsonNode.Parse("""
            {
              "enabled": true,
              "bind": "0.0.0.0",
              "port": 17890,
              "authentication": "required",
              "acknowledgeUnauthenticatedRisk": false,
              "allowedSources": ["192.168.0.0/16", "fd00::/8"],
              "maxConnections": 128,
              "maxBytesPerSecond": 5000000
            }
            """);
    }

    private static void AddCustomUdpDns(JsonObject document, int dnsPort)
    {
        document["dns"] = new JsonObject
        {
            ["mode"] = "custom",
            ["pools"] = new JsonArray(new JsonObject
            {
                ["id"] = "loopback-dns",
                ["upstreams"] = new JsonArray(new JsonObject
                {
                    ["type"] = "udp",
                    ["address"] = "127.0.0.1",
                    ["port"] = dnsPort,
                }),
            }),
            ["defaultPool"] = "loopback-dns",
        };
    }

    private static int ReserveLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private static void AssertTokenNotLeaked(CliChildProcess child, string value)
    {
        Assert.False(child.StandardOutput.Contains(value, StringComparison.Ordinal),
            "The compiled CLI wrote the synthetic token or credential reference name to stdout.");
        Assert.False(child.StandardError.Contains(value, StringComparison.Ordinal),
            "The compiled CLI wrote the synthetic token or credential reference name to stderr.");
    }
}
