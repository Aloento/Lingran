using System.Net;
using Lingran.ClientHost;
using Lingran.Config;
using Lingran.FastTcp.Raw;
using Lingran.StreamCore.Client;

namespace Lingran.ClientHost.Tests;

public sealed class FastTcpRawClientDefaultsTests
{
    private static ClientHostPlan Plan(params string[] endpoints) => new(
        new IPEndPoint(IPAddress.Loopback, 1080),
        endpoints.Select((endpoint, index) => new ClientHostNode("node-" + index, null, new Uri(endpoint), null, null)).ToArray(),
        [new ClientHostPool("default", ["node-0"], ExitSelectorKind.Auto, null)],
        "default",
        []);

    private static Func<string, string?> Env(params (string Name, string Value)[] entries)
    {
        var values = entries.ToDictionary(static entry => entry.Name, static entry => entry.Value, StringComparer.Ordinal);
        return name => values.TryGetValue(name, out string? value) ? value : null;
    }

    private static string TempDirectory()
    {
        string path = Path.Combine(Path.GetTempPath(), "lingran-raw-defaults-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        return path;
    }

    private static readonly byte[] AdmissionKey = Enumerable.Repeat((byte)0x5A, 32).ToArray();

    [Fact]
    public async Task Default_settings_derive_port_cover_addresses_filter_and_admission_key()
    {
        string root = TempDirectory();
        try
        {
            Directory.CreateDirectory(Path.Combine(root, "WinDivert"));
            File.WriteAllBytes(Path.Combine(root, "WinDivert", "WinDivert.dll"), []);
            File.WriteAllBytes(Path.Combine(root, "WinDivert", "WinDivert64.sys"), []);
            var resolution = await FastTcpRawClientDefaults.ResolveAsync(
                Plan("https://127.0.0.1:8443/stream"),
                new ClientFastTcpRawConfig(),
                environment: Env((ConfigDefaults.FastTcpRawAdmissionKeyEnvironment, Convert.ToBase64String(AdmissionKey))),
                platform: FastTcpRawPlatform.Windows,
                winDivertSearchRoots: [root]);

            Assert.True(resolution.IsAvailable);
            Assert.Null(resolution.SkipCode);
            Assert.Null(resolution.SkipReason);
            Assert.Equal(AdmissionKey, resolution.AdmissionKey);
            ClientFastTcpRawConfig config = Assert.IsType<ClientFastTcpRawConfig>(resolution.Config);
            Assert.Equal(8444, config.ServerPort);
            Assert.Equal(new Uri("https://127.0.0.1:8443/"), config.CoverBaseUri);
            Assert.Equal("127.0.0.1", config.ServerAddress);
            Assert.Equal("127.0.0.1", config.LocalAddress);
            Assert.Equal(Path.Combine(root, "windivert"), config.WinDivertDllPath);
            Assert.Equal(FastTcpRawWinDivertFilter.BuildClient(IPAddress.Loopback, IPAddress.Loopback, 8444), config.WinDivertFilter);
            Assert.Equal(FastTcpRawProtocolProfile.LossyWan, config.ProtocolProfile);
            Assert.Equal(ConfigDefaults.FastTcpRawAdmissionKeyEnvironment, config.AdmissionKeyEnv);
        }
        finally { Directory.Delete(root, recursive: true); }
    }

    [Fact]
    public async Task Explicit_values_take_precedence_and_custom_key_environment_and_default_profile_are_preserved()
    {
        string root = TempDirectory();
        try
        {
            var configured = new ClientFastTcpRawConfig
            {
                CoverBaseUri = new Uri("https://cover.example:9443/base/"),
                ServerAddress = "127.0.0.1",
                LocalAddress = "127.0.0.1",
                ServerPort = 9443,
                LinuxTunInterface = "tun9",
                AdmissionKeyEnv = "EDGE_RAW_KEY",
                ProtocolProfile = FastTcpRawProtocolProfile.Default,
                MtuBytes = 1400,
                EnableTcpTimestamps = true,
                ValidateOfficialWinDivertSupply = false,
            };
            var resolution = await FastTcpRawClientDefaults.ResolveAsync(
                Plan("https://127.0.0.1:8443/stream"), configured,
                environment: Env(("EDGE_RAW_KEY", Convert.ToHexString(AdmissionKey))),
                platform: FastTcpRawPlatform.Linux,
                sysClassNetRoot: root);

            Assert.True(resolution.IsAvailable);
            Assert.Equal(AdmissionKey, resolution.AdmissionKey);
            ClientFastTcpRawConfig config = Assert.IsType<ClientFastTcpRawConfig>(resolution.Config);
            Assert.Equal(new Uri("https://cover.example:9443/base/"), config.CoverBaseUri);
            Assert.Equal("127.0.0.1", config.ServerAddress);
            Assert.Equal("127.0.0.1", config.LocalAddress);
            Assert.Equal(9443, config.ServerPort);
            Assert.Equal("tun9", config.LinuxTunInterface);
            Assert.Null(config.WinDivertFilter);
            Assert.Equal("EDGE_RAW_KEY", config.AdmissionKeyEnv);
            Assert.Equal(FastTcpRawProtocolProfile.Default, config.ProtocolProfile);
            Assert.Equal(1400, config.MtuBytes);
            Assert.True(config.EnableTcpTimestamps);
            Assert.False(config.ValidateOfficialWinDivertSupply);
        }
        finally { Directory.Delete(root, recursive: true); }
    }

    [Fact]
    public async Task Raw_only_uses_the_node_port_when_server_port_is_omitted_and_derived_port_rolls_to_65535()
    {
        var env = Env((ConfigDefaults.FastTcpRawAdmissionKeyEnvironment, Convert.ToBase64String(AdmissionKey)));
        var rawOnly = await FastTcpRawClientDefaults.ResolveAsync(
            Plan("https://127.0.0.1:8443/stream"), new ClientFastTcpRawConfig { LinuxTunInterface = "tun9" },
            rawOnlyMode: true, environment: env, platform: FastTcpRawPlatform.Linux);
        Assert.True(rawOnly.IsAvailable);
        Assert.Equal(8443, rawOnly.Config!.ServerPort);

        var derived = await FastTcpRawClientDefaults.ResolveAsync(
            Plan("https://127.0.0.1:65534/stream"), new ClientFastTcpRawConfig { LinuxTunInterface = "tun9" },
            environment: env, platform: FastTcpRawPlatform.Linux);
        Assert.True(derived.IsAvailable);
        Assert.Equal(65535, derived.Config!.ServerPort);

        var overflow = await FastTcpRawClientDefaults.ResolveAsync(
            Plan("https://127.0.0.1:65535/stream"), new ClientFastTcpRawConfig { LinuxTunInterface = "tun9" },
            environment: env, platform: FastTcpRawPlatform.Linux);
        Assert.False(overflow.IsAvailable);
        Assert.Null(overflow.Config);
        Assert.Null(overflow.AdmissionKey);
        Assert.Equal("fasttcp.raw.client.bootstrap_invalid", overflow.SkipCode);
        Assert.Contains("StreamCore/TLS-TCP", overflow.SkipReason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Invalid_or_missing_admission_key_and_missing_device_return_explicit_skips()
    {
        string root = TempDirectory();
        try
        {
            var missingKey = await FastTcpRawClientDefaults.ResolveAsync(
                Plan("https://127.0.0.1:8443/stream"), new ClientFastTcpRawConfig(),
                environment: Env(), platform: FastTcpRawPlatform.Windows, winDivertSearchRoots: [root]);
            Assert.False(missingKey.IsAvailable);
            Assert.Null(missingKey.Config);
            Assert.Null(missingKey.AdmissionKey);
            Assert.Equal("fasttcp.raw.client.admission_key_invalid", missingKey.SkipCode);
            Assert.Contains(ConfigDefaults.FastTcpRawAdmissionKeyEnvironment, missingKey.SkipReason, StringComparison.Ordinal);
            Assert.Contains("StreamCore/TLS-TCP", missingKey.SkipReason, StringComparison.Ordinal);

            var shortKey = await FastTcpRawClientDefaults.ResolveAsync(
                Plan("https://127.0.0.1:8443/stream"), new ClientFastTcpRawConfig(),
                environment: Env((ConfigDefaults.FastTcpRawAdmissionKeyEnvironment, "short")),
                platform: FastTcpRawPlatform.Windows, winDivertSearchRoots: [root]);
            Assert.Equal("fasttcp.raw.client.admission_key_invalid", shortKey.SkipCode);

            var env = Env((ConfigDefaults.FastTcpRawAdmissionKeyEnvironment, Convert.ToBase64String(AdmissionKey)));
            var noTun = await FastTcpRawClientDefaults.ResolveAsync(
                Plan("https://127.0.0.1:8443/stream"), new ClientFastTcpRawConfig(),
                environment: env, platform: FastTcpRawPlatform.Linux, sysClassNetRoot: root);
            Assert.Equal("fasttcp.raw.client.device_invalid", noTun.SkipCode);
            Assert.Contains("linuxTunInterface", noTun.SkipReason, StringComparison.Ordinal);
            Assert.Contains("StreamCore/TLS-TCP", noTun.SkipReason, StringComparison.Ordinal);

            var noWinDivert = await FastTcpRawClientDefaults.ResolveAsync(
                Plan("https://127.0.0.1:8443/stream"), new ClientFastTcpRawConfig(),
                environment: env, platform: FastTcpRawPlatform.Windows, winDivertSearchRoots: [root]);
            Assert.Equal("fasttcp.raw.client.device_invalid", noWinDivert.SkipCode);
            Assert.Contains("WinDivert", noWinDivert.SkipReason, StringComparison.Ordinal);

            var unsupported = await FastTcpRawClientDefaults.ResolveAsync(
                Plan("https://127.0.0.1:8443/stream"), new ClientFastTcpRawConfig(),
                environment: env, platform: FastTcpRawPlatform.Unsupported);
            Assert.Equal("fasttcp.raw.client.device_invalid", unsupported.SkipCode);
            Assert.Contains("Linux TUN and Windows WinDivert", unsupported.SkipReason, StringComparison.Ordinal);
        }
        finally { Directory.Delete(root, recursive: true); }
    }

    [Fact]
    public async Task Auto_detects_linux_tun_and_rejects_multiple_nodes_or_non_https_endpoints()
    {
        string root = TempDirectory();
        try
        {
            Directory.CreateDirectory(Path.Combine(root, "eth0"));
            Directory.CreateDirectory(Path.Combine(root, "tap0"));
            File.WriteAllText(Path.Combine(root, "tap0", "tun_flags"), "0x1002");
            Directory.CreateDirectory(Path.Combine(root, "tun0"));
            File.WriteAllText(Path.Combine(root, "tun0", "tun_flags"), "0x1001");
            var env = Env((ConfigDefaults.FastTcpRawAdmissionKeyEnvironment, Convert.ToBase64String(AdmissionKey)));

            var resolved = await FastTcpRawClientDefaults.ResolveAsync(
                Plan("https://127.0.0.1:8443/stream"), new ClientFastTcpRawConfig(),
                environment: env, platform: FastTcpRawPlatform.Linux, sysClassNetRoot: root);
            Assert.True(resolved.IsAvailable);
            Assert.Equal("tun0", resolved.Config!.LinuxTunInterface);
            Assert.Null(resolved.Config.WinDivertFilter);

            var multiple = await FastTcpRawClientDefaults.ResolveAsync(
                Plan("https://127.0.0.1:8443/stream", "https://127.0.0.1:9443/stream"), new ClientFastTcpRawConfig(),
                environment: env, platform: FastTcpRawPlatform.Linux, sysClassNetRoot: root);
            Assert.False(multiple.IsAvailable);
            Assert.Equal("fasttcp.raw.client.single_node_required", multiple.SkipCode);
            Assert.Contains("exactly one node", multiple.SkipReason, StringComparison.Ordinal);

            var insecure = await FastTcpRawClientDefaults.ResolveAsync(
                Plan("http://127.0.0.1:8443/"), new ClientFastTcpRawConfig(),
                environment: env, platform: FastTcpRawPlatform.Linux, sysClassNetRoot: root);
            Assert.False(insecure.IsAvailable);
            Assert.Equal("fasttcp.raw.client.bootstrap_invalid", insecure.SkipCode);
            Assert.Contains("HTTPS", insecure.SkipReason, StringComparison.Ordinal);
        }
        finally { Directory.Delete(root, recursive: true); }
    }
}
