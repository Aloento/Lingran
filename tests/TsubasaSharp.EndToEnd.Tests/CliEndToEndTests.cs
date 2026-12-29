using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;

namespace TsubasaSharp.EndToEnd.Tests;

/// <summary>
/// Fail-closed startup checks against the actual compiled CLI process. Carrier flows are covered
/// by the thin QUIC-STREAM/1 end-to-end suites; these tests prove unsupported capture, DNS, and
/// system-proxy choices are rejected before any listener starts and without echoing secrets.
/// </summary>
public sealed partial class CliEndToEndTests
{
    private const string UnwiredEnvironmentName = "TSUBASA_V1_CLI_E2E_UNWIRED";
    private static readonly TimeSpan NetworkTimeout = TimeSpan.FromSeconds(60);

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
