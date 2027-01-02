using System.Security.Cryptography;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using Lingran.Auth;
using Lingran.Config;
using Lingran.FastTcp.Raw;

namespace Lingran.ServerHost.Tests;

public sealed class ServerHostFastTcpRawDefaultsTests
{
    private static async Task<JsonObject> StreamCoreDocumentAsync(TestDirectory workspace)
    {
        string store = workspace.PathOf("tokens");
        var service = new BearerTokenService(new JsonFileBearerTokenStore(store));
        using IssuedBearerToken issued = await service.IssueAsync("raw-defaults", TimeSpan.FromMinutes(5));
        JsonObject document = ServerHostCarrierTestSupport.WithQuicStream(
            HostConfigJson.SelfSigned(port: 18443), store, "127.0.0.1", 4443, 443);
        document["quicStream"]!["profile"] = "streamCore";
        document["quicStream"]!["tcpFallback"] = true;
        return document;
    }

    private static ServerHostOptions Options(Dictionary<string, string?> environment, string winDivertRoot) => new()
    {
        RawEnvironmentReader = name => environment.TryGetValue(name, out string? value) ? value : null,
        RawPlatformOverride = FastTcpRawPlatform.Windows,
        RawWinDivertSearchRoots = [winDivertRoot],
    };

    private static async Task<(int ExitCode, string StandardOutput, string StandardError)> CheckAsync(
        TestDirectory workspace, JsonObject document, ServerHostOptions options)
    {
        string path = HostConfigJson.Write(workspace, document);
        using var output = new StringWriter();
        using var error = new StringWriter();
        int exit = await ServerHostCommandLine.RunAsync(["check-config", "--config", path], output, error, CancellationToken.None, options);
        return (exit, output.ToString(), error.ToString());
    }

    private static string WinDivertRoot(string root)
    {
        File.WriteAllBytes(Path.Combine(root, "WinDivert.dll"), []);
        File.WriteAllBytes(Path.Combine(root, "WinDivert64.sys"), []);
        return root;
    }

    [Fact]
    public async Task Check_config_auto_enables_raw_with_derived_port_lossyWan_and_default_key_environment()
    {
        using var workspace = new TestDirectory();
        string root = workspace.PathOf("windivert");
        Directory.CreateDirectory(root);
        _ = WinDivertRoot(root);
        byte[] key = RandomNumberGenerator.GetBytes(32);
        var environment = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            [ConfigDefaults.FastTcpRawAdmissionKeyEnvironment] = Convert.ToBase64String(key),
        };
        JsonObject document = await StreamCoreDocumentAsync(workspace);

        (int exit, string stdout, string stderr) = await CheckAsync(workspace, document, Options(environment, root));

        Assert.Equal(0, exit);
        Assert.Equal(string.Empty, stderr);
        Assert.Contains("check-config: accepted", stdout, StringComparison.Ordinal);
        Assert.Contains("fasttcp-bootstrap: targetPort=4444", stdout, StringComparison.Ordinal);
        Assert.Contains("auto=true", stdout, StringComparison.Ordinal);
        Assert.Contains("fasttcp-raw: device=windivert supply=bundled-or-configured filter=" + Lingran.FastTcp.Raw.FastTcpRawWinDivertFilter.BuildServer(System.Net.IPAddress.Loopback, 4444), stdout, StringComparison.Ordinal);
        Assert.Contains("port=4444", stdout, StringComparison.Ordinal);
        Assert.Contains("protocolProfile=lossy-wan", stdout, StringComparison.Ordinal);
        Assert.DoesNotContain(Convert.ToBase64String(key), stdout + stderr, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Check_config_missing_key_skips_only_raw_and_keeps_streamcore_with_warning()
    {
        using var workspace = new TestDirectory();
        string root = workspace.PathOf("windivert");
        Directory.CreateDirectory(root);
        _ = WinDivertRoot(root);
        JsonObject document = await StreamCoreDocumentAsync(workspace);

        (int exit, string stdout, string stderr) = await CheckAsync(workspace, document,
            Options(new Dictionary<string, string?>(StringComparer.Ordinal), root));

        Assert.Equal(0, exit);
        Assert.Equal(string.Empty, stderr);
        Assert.Contains("check-config: accepted", stdout, StringComparison.Ordinal);
        Assert.Contains("warning: The FastTCP raw admission key environment variable LINGRAN_FASTTCP_ADMISSION_KEY is missing", stdout, StringComparison.Ordinal);
        Assert.Contains("StreamCore and TLS-TCP remain available.", stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("fasttcp-raw:", stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("fasttcp-bootstrap:", stdout, StringComparison.Ordinal);
        Assert.Contains("carrier: StreamCore", stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Check_config_explicit_false_disables_raw_and_explicit_true_with_missing_key_is_rejected()
    {
        using var workspace = new TestDirectory();
        string root = workspace.PathOf("windivert");
        Directory.CreateDirectory(root);
        _ = WinDivertRoot(root);
        var validEnvironment = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            [ConfigDefaults.FastTcpRawAdmissionKeyEnvironment] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
        };
        JsonObject disabled = await StreamCoreDocumentAsync(workspace);
        disabled["quicStream"]!["fastTcpRaw"] = new JsonObject { ["enabled"] = false };

        (int exit, string stdout, string stderr) = await CheckAsync(workspace, disabled, Options(validEnvironment, root));
        Assert.Equal(0, exit);
        Assert.Equal(string.Empty, stderr);
        Assert.Contains("check-config: accepted", stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("fasttcp-raw:", stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("fasttcp-bootstrap:", stdout, StringComparison.Ordinal);

        JsonObject required = await StreamCoreDocumentAsync(workspace);
        required["quicStream"]!["fastTcpRaw"] = new JsonObject { ["enabled"] = true };
        (exit, stdout, stderr) = await CheckAsync(workspace, required, Options(new Dictionary<string, string?>(StringComparer.Ordinal), root));
        Assert.Equal(1, exit);
        Assert.Contains("LINGRAN_FASTTCP_ADMISSION_KEY", stderr, StringComparison.Ordinal);
        Assert.Contains("check-config: rejected", stdout, StringComparison.Ordinal);
        Assert.DoesNotContain("check-config: accepted", stdout, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Resolver_derives_defaults_auto_detects_devices_honors_overrides_and_reports_skips()
    {
        using var workspace = new TestDirectory();
        string root = workspace.PathOf("windivert");
        Directory.CreateDirectory(root);
        _ = WinDivertRoot(root);
        ServerConfig defaults = HostConfigJson.Parse(await StreamCoreDocumentAsync(workspace));
        byte[] key = RandomNumberGenerator.GetBytes(32);
        var environment = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            [ConfigDefaults.FastTcpRawAdmissionKeyEnvironment] = Convert.ToBase64String(key),
        };
        Func<string, string?> read = name => environment.TryGetValue(name, out string? value) ? value : null;

        ServerHostFastTcpRawResolution resolved = ServerHostFastTcpRawDefaults.Resolve(defaults, environment: read,
            platform: FastTcpRawPlatform.Windows, winDivertSearchRoots: [root]);
        Assert.True(resolved.IsAvailable);
        ServerHostFastTcpRawOptions options = Assert.IsType<ServerHostFastTcpRawOptions>(resolved.Options);
        Assert.Equal(4444, options.Port);
        Assert.True(options.Optional);
        Assert.Equal(FastTcpRawProtocolProfile.LossyWan, options.ProtocolProfile);
        Assert.Equal(key, options.AdmissionKey);
        Assert.NotNull(options.Authority);
        Assert.Equal(root, options.Device.WinDivertDllPath);
        Assert.Equal(Lingran.FastTcp.Raw.FastTcpRawWinDivertFilter.BuildServer(System.Net.IPAddress.Loopback, 4444), options.Device.WinDivertFilter);

        ServerHostFastTcpRawResolution missingKey = ServerHostFastTcpRawDefaults.Resolve(defaults,
            environment: static _ => null, platform: FastTcpRawPlatform.Windows, winDivertSearchRoots: [root]);
        Assert.False(missingKey.IsAvailable);
        Assert.Equal("fasttcp.raw.server.admission_key_invalid", missingKey.SkipCode);
        Assert.Contains(ConfigDefaults.FastTcpRawAdmissionKeyEnvironment, missingKey.SkipReason, StringComparison.Ordinal);
        Assert.Contains("StreamCore and TLS-TCP remain available", missingKey.SkipReason, StringComparison.Ordinal);

        ServerHostFastTcpRawResolution missingWinDivert = ServerHostFastTcpRawDefaults.Resolve(defaults, environment: read,
            platform: FastTcpRawPlatform.Windows, winDivertSearchRoots: [workspace.PathOf("empty")]);
        Assert.Equal("fasttcp.raw.server.device_invalid", missingWinDivert.SkipCode);
        Assert.Contains("WinDivert", missingWinDivert.SkipReason, StringComparison.Ordinal);

        string sysClassNet = workspace.PathOf("sysclassnet");
        Directory.CreateDirectory(Path.Combine(sysClassNet, "tun0"));
        File.WriteAllText(Path.Combine(sysClassNet, "tun0", "tun_flags"), "0x1001");
        ServerHostFastTcpRawResolution detected = ServerHostFastTcpRawDefaults.Resolve(defaults, environment: read,
            platform: FastTcpRawPlatform.Linux, sysClassNetRoot: sysClassNet);
        Assert.True(detected.IsAvailable);
        Assert.Equal("tun0", detected.Options!.Device.LinuxTunInterface);

        ServerHostFastTcpRawResolution missingTun = ServerHostFastTcpRawDefaults.Resolve(defaults, environment: read,
            platform: FastTcpRawPlatform.Linux, sysClassNetRoot: workspace.PathOf("empty"));
        Assert.Equal("fasttcp.raw.server.device_invalid", missingTun.SkipCode);
        Assert.Contains("No Linux TUN interface", missingTun.SkipReason, StringComparison.Ordinal);

        JsonObject explicitDocument = await StreamCoreDocumentAsync(workspace);
        explicitDocument["quicStream"]!["fastTcpRaw"] = JsonNode.Parse("""
            { "port": 9443, "protocolProfile": "default", "admissionKeyEnv": "CUSTOM_EDGE_KEY",
              "linuxTunInterface": "tun9", "mtuBytes": 1400, "enableTcpTimestamps": true }
            """);
        var explicitEnvironment = new Dictionary<string, string?>(StringComparer.Ordinal) { ["CUSTOM_EDGE_KEY"] = Convert.ToHexString(key) };
        ServerConfig explicitConfig = HostConfigJson.Parse(explicitDocument);
        ServerHostFastTcpRawResolution explicitResolution = ServerHostFastTcpRawDefaults.Resolve(explicitConfig,
            environment: name => explicitEnvironment.TryGetValue(name, out string? value) ? value : null,
            platform: FastTcpRawPlatform.Linux, sysClassNetRoot: workspace.PathOf("empty"));
        Assert.True(explicitResolution.IsAvailable);
        ServerHostFastTcpRawOptions explicitOptions = explicitResolution.Options!;
        Assert.Equal(9443, explicitOptions.Port);
        Assert.Equal(FastTcpRawProtocolProfile.Default, explicitOptions.ProtocolProfile);
        Assert.Equal("tun9", explicitOptions.Device.LinuxTunInterface);
        Assert.Equal(1400, explicitOptions.MtuBytes);
        Assert.True(explicitOptions.EnableTcpTimestamps);
        Assert.Equal(key, explicitOptions.AdmissionKey);
    }

    [Fact]
    public async Task Runtime_raw_device_failure_is_a_warning_and_keeps_streamcore_and_tls_tcp_running()
    {
        using var workspace = new TestDirectory();
        string root = workspace.PathOf("windivert");
        Directory.CreateDirectory(root);
        _ = WinDivertRoot(root);
        var environment = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            [ConfigDefaults.FastTcpRawAdmissionKeyEnvironment] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
        };
        JsonObject document = await StreamCoreDocumentAsync(workspace);
        int coverPort;
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        try { coverPort = ((IPEndPoint)probe.LocalEndpoint).Port; }
        finally { probe.Stop(); }
        int servicePort;
        var serviceProbe = new TcpListener(IPAddress.Loopback, 0);
        serviceProbe.Start();
        try { servicePort = ((IPEndPoint)serviceProbe.LocalEndpoint).Port; }
        finally { serviceProbe.Stop(); }
        if (servicePort >= 65535) servicePort--;
        document["listeners"]![0]!["port"] = coverPort;
        document["quicStream"]!["port"] = servicePort;
        ServerConfig config = HostConfigJson.Parse(document);
        var options = new ServerHostOptions
        {
            RawEnvironmentReader = name => environment.TryGetValue(name, out string? value) ? value : null,
            RawPlatformOverride = FastTcpRawPlatform.Windows,
            RawWinDivertSearchRoots = [root],
        };

        await using StreamCoreServerHost host = await StreamCoreServerHost.StartAsync(config, options);

        Assert.False(host.IsFastTcpRawEnabled);
        Assert.Null(host.FastTcpRaw);
        Assert.Contains(host.Warnings, warning => warning.Contains("The raw FastTCP listener was skipped", StringComparison.Ordinal)
            && warning.Contains("StreamCore and TLS-TCP remain available", StringComparison.Ordinal));
        Assert.NotEqual(0, host.TunnelEndpoint.Port);
        Assert.NotNull(host.TlsTcpFallbackEndpoint);
        Assert.NotNull(host.Host.Options.FastTcpRaw);
        Assert.True(host.Host.Options.FastTcpRaw!.Optional);
    }
}
