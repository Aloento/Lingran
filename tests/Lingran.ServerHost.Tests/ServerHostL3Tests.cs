using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Lingran.Auth;
using Lingran.Client.Net;
using Lingran.Config;
using Lingran.Cover.Certificates;
using Lingran.L3;
using Lingran.L3.Hosts;
using Lingran.L3.Quic;
using Lingran.SplitTun.Addressing;
using Lingran.SplitTun.Platform;
using Lingran.SplitTun.Protection;
using Lingran.SplitTun.Routing;

namespace Lingran.ServerHost.Tests;

[Collection(NativeServerHostCollection.Name)]
public sealed class ServerHostL3Tests
{
    private static JsonObject WithL3(JsonObject document, string tokenStore, string stateDirectory, int port = 4433)
    {
        document["l3"] = new JsonObject
        {
            ["bind"] = "127.0.0.1",
            ["port"] = port,
            ["tokenStoreDirectory"] = tokenStore,
            ["allow"] = new JsonArray
            {
                new JsonObject { ["cidr"] = "0.0.0.0/0", ["protocols"] = new JsonArray("tcp", "udp"), ["anyPorts"] = true },
                new JsonObject { ["cidr"] = "::/0", ["protocols"] = new JsonArray("icmpv6") },
                new JsonObject { ["cidr"] = "0.0.0.0/0", ["protocols"] = new JsonArray("icmp") },
            },
            ["egressInterface"] = "eth0",
            ["stateDirectory"] = stateDirectory,
            ["includeIpv6"] = true,
            ["ipv4Pool"] = "100.64.10.0/24",
            ["ipv4Gateway"] = "100.64.10.1",
            ["ipv6Pool"] = "fd00:10::/64",
            ["ipv6Gateway"] = "fd00:10::1",
            ["maxSessions"] = 8,
            ["mtu"] = 1500,
            ["ttlSeconds"] = 60,
        };
        return document;
    }

    private static JsonObject WithIpv4OnlyL3(JsonObject document)
    {
        JsonObject l3 = (JsonObject)document["l3"]!;
        l3["includeIpv6"] = false;
        l3.Remove("ipv6Pool");
        l3.Remove("ipv6Gateway");
        var allow = (JsonArray)l3["allow"]!;
        for (int i = allow.Count - 1; i >= 0; i--)
        {
            if (string.Equals(allow[i]!["cidr"]!.GetValue<string>(), "::/0", StringComparison.Ordinal)) allow.RemoveAt(i);
        }
        return document;
    }

    internal static (JsonObject Document, string Store, string State) CreateDocument(TestDirectory workspace)
    {
        string store = workspace.PathOf("tokens");
        _ = new JsonFileBearerTokenStore(store);
        string state = workspace.PathOf("l3-state");
        return (WithL3(HostConfigJson.SelfSigned(port: 18443), store, state), store, state);
    }

    internal sealed class FakeGatewayBackend : IL3GatewayBackend
    {
        private readonly L3MemoryTun _tun = new("tsl3s0", 1500);
        private L3LeaseOptions? _leaseOptions;
        private L3PolicyTable? _policy;
        public L3LeaseOptions LeaseOptions => _leaseOptions!;
        public L3PolicyTable Policy => _policy!;
        public FakeGatewayBackend Configure(L3LeaseOptions leaseOptions, L3PolicyTable policy)
        {
            _leaseOptions = leaseOptions;
            _policy = policy;
            return this;
        }
        public L3GatewayBackendState State { get; private set; } = L3GatewayBackendState.Stopped;
        public string? LastError => null;
        public IL3TunDevice TunDevice => _tun;
        public IL3LeaseCleaner LeaseCleaner => this;
        public event Action<string>? Faulted;
        public void RaiseFault(string reason) => Faulted?.Invoke(reason);
        public int StartCount { get; private set; }
        public int RollbackCount { get; private set; }
        public int DisposeCount { get; private set; }
        public int ClearLeaseCount { get; private set; }
        public ValueTask StartAsync(CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (StartCount != 0) throw new InvalidOperationException("Fake gateway backend started twice.");
            StartCount++;
            State = L3GatewayBackendState.Running;
            return ValueTask.CompletedTask;
        }
        public ValueTask<bool> RollbackAsync(CancellationToken cancellationToken = default)
        {
            RollbackCount++;
            State = L3GatewayBackendState.RolledBack;
            return ValueTask.FromResult(true);
        }
        public ValueTask<bool> ClearLeaseAsync(L3LeaseSnapshot lease, CancellationToken cancellationToken = default)
        {
            ClearLeaseCount++;
            return ValueTask.FromResult(true);
        }
        public ValueTask DisposeAsync()
        {
            DisposeCount++;
            return _tun.DisposeAsync();
        }
    }

    private sealed class FakeClientTun : ITunDevice
    {
        public string? InterfaceName => "tsl3c0";
        public bool Disposed { get; private set; }
        public async ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
            return 0;
        }
        public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default) => ValueTask.CompletedTask;
        public ValueTask DisposeAsync() { Disposed = true; return ValueTask.CompletedTask; }
    }

    private sealed class FakeClientPlatform : IL3ClientTunPlatform
    {
        public L3LeaseSnapshot? AppliedLease { get; private set; }
        public PlatformTunPlan? AppliedPlan { get; private set; }
        public int ApplyCount { get; private set; }
        public int RollbackCount { get; private set; }
        public int DisposeCount { get; private set; }
        public Exception? RollbackFailure { get; set; }
        public Exception? ApplyFailure { get; set; }
        public int RollbackFailuresRemaining { get; set; }
        public TaskCompletionSource<bool>? RollbackGate { get; set; }
        public ValueTask ApplyAsync(L3LeaseSnapshot lease, PlatformTunPlan plan, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ApplyCount++;
            AppliedLease = lease;
            AppliedPlan = plan;
            return ApplyFailure is null ? ValueTask.CompletedTask : ValueTask.FromException(ApplyFailure);
        }
        public async ValueTask RollbackAsync(CancellationToken cancellationToken = default)
        {
            RollbackCount++;
            if (RollbackGate is not null) await RollbackGate.Task.ConfigureAwait(false);
            if (RollbackFailuresRemaining > 0)
            {
                RollbackFailuresRemaining--;
                throw new IOException("injected rollback failure");
            }
            if (RollbackFailure is not null)
            {
                Exception failure = RollbackFailure;
                RollbackFailure = null;
                throw failure;
            }
        }
        public ValueTask DisposeAsync() { DisposeCount++; return ValueTask.CompletedTask; }
    }

    [Fact]
    public async Task Check_config_accepts_l3_with_injected_gateway_factory_and_reports_carrier_without_store_path()
    {
        using var workspace = new TestDirectory();
        var created = CreateDocument(workspace);
        string path = HostConfigJson.Write(workspace, created.Document);
        int factoryCalls = 0;
        var options = new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            L3GatewayBackendFactory = o => { factoryCalls++; return new FakeGatewayBackend().Configure(o.LeaseOptions, o.Policy); },
        };
        using var output = new StringWriter();
        using var error = new StringWriter();

        int exit = await ServerHostCommandLine.RunAsync(["check-config", "--config", path], output, error, CancellationToken.None, options);

        Assert.Equal(0, exit);
        Assert.Equal(string.Empty, error.ToString());
        Assert.Contains("check-config: accepted", output.ToString(), StringComparison.Ordinal);
        Assert.Contains("carrier: QUIC-L3/1", output.ToString(), StringComparison.Ordinal);
        Assert.Contains("quic-l3: bind=127.0.0.1 port=4433 alpn=h3 tls=TLS 1.3 allowRules=3 families=ipv4,ipv6 mtu=1500 ttlSeconds=60", output.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(created.Store, output.ToString() + error.ToString(), StringComparison.Ordinal);
        Assert.Equal(0, factoryCalls);
    }

    [Fact]
    public async Task Check_config_rejects_l3_with_tls12_compatibility()
    {
        using var workspace = new TestDirectory();
        var created = CreateDocument(workspace);
        string path = HostConfigJson.Write(workspace, created.Document);
        var options = new ServerHostOptions
        {
            AllowTls12Compatibility = true,
            UseEphemeralPortsForTesting = true,
            L3GatewayBackendFactory = o => new FakeGatewayBackend().Configure(o.LeaseOptions, o.Policy),
        };
        using var output = new StringWriter();
        using var error = new StringWriter();

        int exit = await ServerHostCommandLine.RunAsync(["check-config", "--config", path], output, error, CancellationToken.None, options);

        Assert.Equal(1, exit);
        Assert.Equal("check-config: rejected" + Environment.NewLine, output.ToString());
        Assert.Contains("error: host.l3_tls12_conflict [$.l3]", error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Check_config_rejects_missing_l3_token_store_without_starting_a_listener()
    {
        using var workspace = new TestDirectory();
        string missingStore = workspace.PathOf("missing-tokens");
        JsonObject document = WithL3(HostConfigJson.SelfSigned(port: 18443), missingStore, workspace.PathOf("l3-state"));
        string path = HostConfigJson.Write(workspace, document);
        var options = new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            L3GatewayBackendFactory = o => new FakeGatewayBackend().Configure(o.LeaseOptions, o.Policy),
        };
        using var output = new StringWriter();
        using var error = new StringWriter();

        int exit = await ServerHostCommandLine.RunAsync(["check-config", "--config", path], output, error, CancellationToken.None, options);

        Assert.Equal(1, exit);
        Assert.Equal("check-config: rejected" + Environment.NewLine, output.ToString());
        Assert.Contains("error: host.l3_credential_store_unavailable [$.l3.tokenStoreDirectory]", error.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(missingStore, error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task L3_server_configuration_fails_closed_on_unsupported_platform_without_factory()
    {
        if (OperatingSystem.IsLinux() || OperatingSystem.IsWindows()
            || (OperatingSystem.IsMacOS() && OperatingSystem.IsMacOSVersionAtLeast(14))) return;
        using var workspace = new TestDirectory();
        var created = CreateDocument(workspace);
        ServerConfig config = HostConfigJson.Parse(created.Document);

        L3ServerConfiguredOptions mapped = await L3ServerConfiguration.CreateAsync(config, new ServerHostOptions());

        Assert.False(mapped.Succeeded);
        HostDiagnostic diagnostic = Assert.Single(mapped.Diagnostics);
        Assert.Equal(HostErrorCodes.L3PlatformUnsupported, diagnostic.Code);
        Assert.Equal("$.l3", diagnostic.Path);
        Assert.Contains("Linux", diagnostic.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task L3_server_mapping_rejects_anyPorts_on_icmp_only_rule()
    {
        using var workspace = new TestDirectory();
        var created = CreateDocument(workspace);
        ServerConfig config = HostConfigJson.Parse(created.Document);
        ServerL3Config l3 = config.L3! with
        {
            EgressInterface = "en0",
            Allow = [config.L3!.Allow[2] with { AnyPorts = true }],
        };
        var options = new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            L3MacOsGatewayBackendFactory = o => new FakeGatewayBackend().Configure(o.LeaseOptions, o.Policy),
        };

        L3ServerConfiguredOptions mapped = await L3ServerConfiguration.CreateAsync(config with { L3 = l3 }, options);

        Assert.False(mapped.Succeeded);
        HostDiagnostic diagnostic = Assert.Single(mapped.Diagnostics);
        Assert.Equal(HostErrorCodes.L3OptionsInvalid, diagnostic.Code);
        Assert.Equal("$.l3.allow", diagnostic.Path);
        Assert.Contains("anyPorts", diagnostic.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task L3_macos_gateway_factory_maps_platform_options_and_check_config_does_not_construct_backend()
    {
        using var workspace = new TestDirectory();
        var created = CreateDocument(workspace);
        WithIpv4OnlyL3(created.Document);
        JsonObject l3 = (JsonObject)created.Document["l3"]!;
        l3["egressInterface"] = "en0";
        l3["tunName"] = "auto";
        l3["pfAnchorName"] = "tsl3edge";
        string path = HostConfigJson.Write(workspace, created.Document);
        ServerConfig config = HostConfigJson.Parse(created.Document);
        Assert.Equal("tsl3edge", config.L3!.PfAnchorName);
        Assert.Equal("auto", config.L3.TunName);
        int factoryCalls = 0;
        var options = new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            L3MacOsGatewayBackendFactory = o => { factoryCalls++; return new FakeGatewayBackend().Configure(o.LeaseOptions, o.Policy); },
        };
        L3ServerConfiguredOptions mapped = await L3ServerConfiguration.CreateAsync(config, options);
        Assert.True(mapped.Succeeded, string.Join(" | ", mapped.Diagnostics.Select(d => d.Code + " " + d.Path + " " + d.Message)));
        Assert.Null(mapped.GatewayOptions);
        L3MacOsGatewayOptions mac = Assert.IsType<L3MacOsGatewayOptions>(mapped.MacOsGatewayOptions);
        Assert.Equal("auto", mac.TunName);
        Assert.Equal("tsl3edge", mac.PfAnchorName);
        Assert.Equal("en0", mac.EgressInterface);
        Assert.Equal(created.State, mac.StateDirectory);
        Assert.Same(mapped.Policy, mac.Policy);
        Assert.Same(mapped.LeaseOptions, mac.LeaseOptions);
        Assert.Equal(2, mac.Policy.Rules.Count);
        Assert.Equal(1500, mac.LeaseOptions.Mtu);
        Assert.Equal(L3AddressFamilies.IPv4, mac.LeaseOptions.EnabledFamilies);
        Assert.Null(mac.LeaseOptions.Ipv6Pool);
        Assert.Null(mac.LeaseOptions.Ipv6Gateway);

        using var output = new StringWriter();
        using var error = new StringWriter();
        int exit = await ServerHostCommandLine.RunAsync(["check-config", "--config", path], output, error, CancellationToken.None, options);
        Assert.True(exit == 0, "stdout: " + output + " stderr: " + error);
        Assert.Equal(string.Empty, error.ToString());
        Assert.Contains("carrier: QUIC-L3/1", output.ToString(), StringComparison.Ordinal);
        Assert.Contains("quic-l3: bind=127.0.0.1 port=4433 alpn=h3 tls=TLS 1.3 allowRules=2 families=ipv4 mtu=1500 ttlSeconds=60", output.ToString(), StringComparison.Ordinal);
        Assert.Equal(0, factoryCalls);
    }

    [Fact]
    public async Task L3_windows_gateway_factory_maps_options_and_check_config_does_not_construct_backend()
    {
        using var workspace = new TestDirectory();
        var created = CreateDocument(workspace);
        JsonObject l3 = (JsonObject)created.Document["l3"]!;
        string dllDirectory = workspace.PathOf("windivert");
        l3["egressInterface"] = "Ethernet 3";
        l3["winDivertDllDirectory"] = dllDirectory;
        l3["winDivertExternalIpv4"] = "100.64.10.2";
        l3["winDivertExternalIpv6"] = "fd00:10::2";
        string path = HostConfigJson.Write(workspace, created.Document);
        ServerConfig config = HostConfigJson.Parse(created.Document);
        Assert.Equal("Ethernet 3", config.L3!.EgressInterface);
        Assert.Equal(dllDirectory, config.L3.WinDivertDllDirectory);
        int factoryCalls = 0;
        var options = new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            L3WindowsGatewayBackendFactory = o => { factoryCalls++; return new FakeGatewayBackend().Configure(o.LeaseOptions, o.Policy); },
        };
        L3ServerConfiguredOptions mapped = await L3ServerConfiguration.CreateAsync(config, options);
        Assert.True(mapped.Succeeded, string.Join(" | ", mapped.Diagnostics.Select(d => d.Code + " " + d.Path + " " + d.Message)));
        Assert.Null(mapped.GatewayOptions);
        Assert.Null(mapped.MacOsGatewayOptions);
        L3WindowsGatewayOptions win = Assert.IsType<L3WindowsGatewayOptions>(mapped.WindowsGatewayOptions);
        Assert.Equal("tsl3s0", win.TunName);
        Assert.Equal("Ethernet 3", win.EgressInterface);
        Assert.Equal(dllDirectory, win.WinDivertDllDirectory);
        Assert.Equal(IPAddress.Parse("100.64.10.2"), win.WinDivertExternalIpv4);
        Assert.Equal(IPAddress.Parse("fd00:10::2"), win.WinDivertExternalIpv6);
        Assert.Equal((ushort)32768, win.WinDivertWfpSublayerWeight);
        Assert.Equal(60, win.WinDivertUdpIdleSeconds);
        Assert.Equal(300, win.WinDivertTcpIdleSeconds);
        Assert.Equal(60, win.WinDivertIcmpIdleSeconds);
        Assert.Equal((ushort)49152, win.WinDivertPortRangeStart);
        Assert.Equal((ushort)65535, win.WinDivertPortRangeEnd);
        Assert.Equal(created.State, win.StateDirectory);
        Assert.Same(mapped.Policy, win.Policy);
        Assert.Same(mapped.LeaseOptions, win.LeaseOptions);
        Assert.Equal(L3AddressFamilies.All, win.LeaseOptions.EnabledFamilies);
        Assert.Equal(3, win.Policy.Rules.Count);
        Assert.Equal(1500, win.LeaseOptions.Mtu);

        using var output = new StringWriter();
        using var error = new StringWriter();
        int exit = await ServerHostCommandLine.RunAsync(["check-config", "--config", path], output, error, CancellationToken.None, options);
        Assert.True(exit == 0, "stdout: " + output + " stderr: " + error);
        Assert.Equal(string.Empty, error.ToString());
        Assert.Contains("carrier: QUIC-L3/1", output.ToString(), StringComparison.Ordinal);
        Assert.Contains("quic-l3: bind=127.0.0.1 port=4433 alpn=h3 tls=TLS 1.3 allowRules=3 families=ipv4,ipv6 mtu=1500 ttlSeconds=60", output.ToString(), StringComparison.Ordinal);
        Assert.Equal(0, factoryCalls);
    }

    [Fact]
    public async Task L3_macos_gateway_options_default_to_auto_tun_and_default_pf_anchor()
    {
        using var workspace = new TestDirectory();
        var created = CreateDocument(workspace);
        WithIpv4OnlyL3(created.Document);
        ServerConfig config = HostConfigJson.Parse(created.Document);
        var options = new ServerHostOptions { L3MacOsGatewayBackendFactory = o => new FakeGatewayBackend().Configure(o.LeaseOptions, o.Policy) };

        L3ServerConfiguredOptions mapped = await L3ServerConfiguration.CreateAsync(config, options);

        Assert.True(mapped.Succeeded, string.Join(" | ", mapped.Diagnostics.Select(d => d.Code + " " + d.Path + " " + d.Message)));
        L3MacOsGatewayOptions mac = Assert.IsType<L3MacOsGatewayOptions>(mapped.MacOsGatewayOptions);
        Assert.Equal("auto", mac.TunName);
        Assert.Equal("tsl3gw", mac.PfAnchorName);
        Assert.Equal("100.64.10.0/24", mac.LeaseOptions.Ipv4Pool!.ToString());
        Assert.Equal(L3AddressFamilies.IPv4, mac.LeaseOptions.EnabledFamilies);
        Assert.Null(mac.LeaseOptions.Ipv6Pool);
        Assert.Null(mac.LeaseOptions.Ipv6Gateway);
    }

    [Fact]
    public async Task L3_gateway_rejects_both_factories_and_platform_specific_overrides()
    {
        using var workspace = new TestDirectory();
        var created = CreateDocument(workspace);
        ServerConfig config = HostConfigJson.Parse(created.Document);
        static void Check(L3ServerConfiguredOptions mapped, string code, string path)
        {
            Assert.False(mapped.Succeeded);
            Assert.Contains(mapped.Diagnostics, d => d.Code == code && d.Path == path);
        }
        var both = new ServerHostOptions
        {
            L3GatewayBackendFactory = o => new FakeGatewayBackend().Configure(o.LeaseOptions, o.Policy),
            L3MacOsGatewayBackendFactory = o => new FakeGatewayBackend().Configure(o.LeaseOptions, o.Policy),
        };
        Check(await L3ServerConfiguration.CreateAsync(config, both), HostErrorCodes.L3OptionsInvalid, "$.l3");

        var macOnly = new ServerHostOptions { L3MacOsGatewayBackendFactory = o => new FakeGatewayBackend().Configure(o.LeaseOptions, o.Policy) };
        // A dual-stack document maps to dual-stack macOS gateway options before any backend is constructed.
        L3ServerConfiguredOptions macDualStack = await L3ServerConfiguration.CreateAsync(config with { L3 = config.L3! with { EgressInterface = "en0" } }, macOnly);
        Assert.True(macDualStack.Succeeded, string.Join(" | ", macDualStack.Diagnostics.Select(d => d.Code + " " + d.Path + " " + d.Message)));
        L3MacOsGatewayOptions mappedMac = Assert.IsType<L3MacOsGatewayOptions>(macDualStack.MacOsGatewayOptions);
        Assert.Equal(L3AddressFamilies.All, mappedMac.LeaseOptions.EnabledFamilies);
        Assert.Equal("fd00:10::/64", mappedMac.LeaseOptions.Ipv6Pool!.ToString());
        Assert.Equal("fd00:10::1", mappedMac.LeaseOptions.Ipv6Gateway!.ToString());
        Assert.Equal("100.64.10.0/24", mappedMac.LeaseOptions.Ipv4Pool!.ToString());
        JsonObject ipv4OnlyDocument = WithIpv4OnlyL3(CreateDocument(workspace).Document);
        ServerConfig ipv4Only = HostConfigJson.Parse(ipv4OnlyDocument);
        ServerL3Config l3 = ipv4Only.L3!;
        Check(await L3ServerConfiguration.CreateAsync(ipv4Only with { L3 = l3 with { NftTableName = "custom" } }, macOnly), HostErrorCodes.L3OptionsInvalid, "$.l3");
        Check(await L3ServerConfiguration.CreateAsync(ipv4Only with { L3 = l3 with { RouteTable = 4243 } }, macOnly), HostErrorCodes.L3OptionsInvalid, "$.l3");
        Check(await L3ServerConfiguration.CreateAsync(ipv4Only with { L3 = l3 with { RulePriority = 4241 } }, macOnly), HostErrorCodes.L3OptionsInvalid, "$.l3");
        Check(await L3ServerConfiguration.CreateAsync(ipv4Only with { L3 = l3 with { IpCommandPath = "/usr/sbin/ip" } }, macOnly), HostErrorCodes.L3OptionsInvalid, "$.l3");
        Check(await L3ServerConfiguration.CreateAsync(ipv4Only with { L3 = l3 with { NftCommandPath = "/usr/sbin/nft" } }, macOnly), HostErrorCodes.L3OptionsInvalid, "$.l3");
        Check(await L3ServerConfiguration.CreateAsync(ipv4Only with { L3 = l3 with { TunName = "tsl3s0" } }, macOnly), HostErrorCodes.L3OptionsInvalid, "$.l3");

        var linuxOnly = new ServerHostOptions { L3GatewayBackendFactory = o => new FakeGatewayBackend().Configure(o.LeaseOptions, o.Policy) };
        Check(await L3ServerConfiguration.CreateAsync(config with { L3 = l3 with { PfAnchorName = "tsl3gw" } }, linuxOnly), HostErrorCodes.L3OptionsInvalid, "$.l3.pfAnchorName");

        var windowsOnly = new ServerHostOptions { L3WindowsGatewayBackendFactory = o => new FakeGatewayBackend().Configure(o.LeaseOptions, o.Policy) };
        Check(await L3ServerConfiguration.CreateAsync(config, windowsOnly), HostErrorCodes.L3OptionsInvalid, "$.l3.winDivertDllDirectory");
        var bothWindowsLinux = new ServerHostOptions
        {
            L3GatewayBackendFactory = o => new FakeGatewayBackend().Configure(o.LeaseOptions, o.Policy),
            L3WindowsGatewayBackendFactory = o => new FakeGatewayBackend().Configure(o.LeaseOptions, o.Policy),
        };
        Check(await L3ServerConfiguration.CreateAsync(config, bothWindowsLinux), HostErrorCodes.L3OptionsInvalid, "$.l3");
        string dllDirectory = workspace.PathOf("windivert");
        ServerConfig windows = ipv4Only with { L3 = l3 with { EgressInterface = "Ethernet 3", WinDivertDllDirectory = dllDirectory } };
        Check(await L3ServerConfiguration.CreateAsync(windows with { L3 = windows.L3! with { PfAnchorName = "tsl3gw" } }, windowsOnly), HostErrorCodes.L3OptionsInvalid, "$.l3");
        Check(await L3ServerConfiguration.CreateAsync(windows with { L3 = windows.L3! with { NftTableName = "custom" } }, windowsOnly), HostErrorCodes.L3OptionsInvalid, "$.l3");
        Check(await L3ServerConfiguration.CreateAsync(windows with { L3 = windows.L3! with { RouteTable = 4243 } }, windowsOnly), HostErrorCodes.L3OptionsInvalid, "$.l3");
        Check(await L3ServerConfiguration.CreateAsync(windows with { L3 = windows.L3! with { RulePriority = 4241 } }, windowsOnly), HostErrorCodes.L3OptionsInvalid, "$.l3");
        Check(await L3ServerConfiguration.CreateAsync(windows with { L3 = windows.L3! with { IpCommandPath = "/usr/sbin/ip" } }, windowsOnly), HostErrorCodes.L3OptionsInvalid, "$.l3");
        Check(await L3ServerConfiguration.CreateAsync(windows with { L3 = windows.L3! with { WinDivertExternalIpv6 = "fd00:10::2" } }, windowsOnly), HostErrorCodes.L3OptionsInvalid, "$.l3.winDivertExternalIpv6");
        Check(await L3ServerConfiguration.CreateAsync(windows with { L3 = windows.L3! with { WinDivertExternalIpv4 = "fd00:10::2" } }, windowsOnly), HostErrorCodes.L3OptionsInvalid, "$.l3.winDivertExternalIpv4");
        Check(await L3ServerConfiguration.CreateAsync(windows, linuxOnly), HostErrorCodes.L3OptionsInvalid, "$.l3");
        Check(await L3ServerConfiguration.CreateAsync(windows, macOnly), HostErrorCodes.L3OptionsInvalid, "$.l3");
    }

    [NativeRuntimeFact]
    public async Task L3_server_host_composes_injected_macos_gateway_factory_over_real_msquic()
    {
        using var workspace = new TestDirectory();
        var created = CreateDocument(workspace);
        WithIpv4OnlyL3(created.Document);
        ServerConfig config = HostConfigJson.Parse(created.Document);
        using var authority = TestCertificateAuthority.CreateRoot();
        using var leaf = authority.IssueLeaf([HostConfigJson.Domain]);
        CertificateLoadResult initial = CertificateLoadResult.Success(
            leaf.Certificate, new X509Certificate2Collection { authority.Certificate });
        var source = new ScriptedCertificateSource(CertificateSourceKind.SelfSigned, initial);
        var provider = new StubCertificateMaterialProvider(_ => CertificateMaterialResult.Success(source));
        var backend = new FakeGatewayBackend();
        L3MacOsGatewayOptions? capturedGateway = null;
        var serverOptions = new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            CertificateMaterialProvider = provider,
            L3MacOsGatewayBackendFactory = options => { capturedGateway = options; return backend.Configure(options.LeaseOptions, options.Policy); },
        };
        using var lifetime = new CancellationTokenSource(TimeSpan.FromSeconds(60));

        L3ServerHost server = await L3ServerHost.StartAsync(config, serverOptions, lifetime.Token);
        await using (server)
        {
            Assert.True(backend.StartCount == 1);
            Assert.True(server.Host.GetStatus().Running);
            Assert.Equal(IPAddress.Loopback, server.TunnelEndpoint.Address);
            Assert.True(server.TunnelEndpoint.Port > 0);
            Assert.Equal("h3", L3Protocol.Alpn);
            Assert.NotNull(capturedGateway);
            Assert.Equal("auto", capturedGateway!.TunName);
            Assert.Equal("tsl3gw", capturedGateway.PfAnchorName);
            Assert.Equal(1500, capturedGateway.LeaseOptions.Mtu);
            Assert.Equal(L3AddressFamilies.IPv4, capturedGateway.LeaseOptions.EnabledFamilies);
            Assert.Null(capturedGateway.LeaseOptions.Ipv6Gateway);
        }
        Assert.Equal(1, backend.RollbackCount);
        Assert.Equal(1, backend.DisposeCount);
        Assert.True(source.Disposed);
    }

    [NativeRuntimeFact]
    public async Task L3_windows_gateway_fault_stops_quic_l3_server_until_host_dispose()
    {
        using var workspace = new TestDirectory();
        var created = CreateDocument(workspace);
        JsonObject l3 = (JsonObject)created.Document["l3"]!;
        l3["egressInterface"] = "Ethernet 3";
        l3["winDivertDllDirectory"] = workspace.PathOf("windivert");
        ServerConfig config = HostConfigJson.Parse(created.Document);
        using var authority = TestCertificateAuthority.CreateRoot();
        using var leaf = authority.IssueLeaf([HostConfigJson.Domain]);
        CertificateLoadResult initial = CertificateLoadResult.Success(
            leaf.Certificate, new X509Certificate2Collection { authority.Certificate });
        var source = new ScriptedCertificateSource(CertificateSourceKind.SelfSigned, initial);
        var provider = new StubCertificateMaterialProvider(_ => CertificateMaterialResult.Success(source));
        var backend = new FakeGatewayBackend();
        var serverOptions = new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            CertificateMaterialProvider = provider,
            L3WindowsGatewayBackendFactory = options => backend.Configure(options.LeaseOptions, options.Policy),
        };
        using var lifetime = new CancellationTokenSource(TimeSpan.FromSeconds(60));

        L3ServerHost server = await L3ServerHost.StartAsync(config, serverOptions, lifetime.Token);
        await using (server)
        {
            Assert.True(server.Host.GetStatus().Running);
            Assert.False(server.Gateway.BackendFaulted);
            Assert.False(server.Server.ShutdownRequested);

            backend.RaiseFault("injected post-start engine fault");

            for (int i = 0; i < 200 && !(server.Gateway.BackendFaulted && server.Server.ShutdownRequested); i++)
                await Task.Delay(25);
            Assert.True(server.Gateway.BackendFaulted);
            Assert.Equal("injected post-start engine fault", server.Gateway.BackendFaultReason);
            Assert.True(server.Server.ShutdownRequested);
        }
        Assert.Equal(1, backend.RollbackCount);
        Assert.Equal(1, backend.DisposeCount);
        Assert.True(source.Disposed);
    }

    [NativeRuntimeFact]
    public async Task L3_server_host_and_client_host_compose_over_real_msquic_loopback_from_real_offers()
    {
        using var workspace = new TestDirectory();
        var created = CreateDocument(workspace);
        ServerConfig config = HostConfigJson.Parse(created.Document);
        using var authority = TestCertificateAuthority.CreateRoot();
        using var leaf = authority.IssueLeaf([HostConfigJson.Domain]);
        CertificateLoadResult initial = CertificateLoadResult.Success(
            leaf.Certificate, new X509Certificate2Collection { authority.Certificate });
        var source = new ScriptedCertificateSource(CertificateSourceKind.SelfSigned, initial);
        var provider = new StubCertificateMaterialProvider(_ => CertificateMaterialResult.Success(source));
        var backend = new FakeGatewayBackend();
        L3LinuxGatewayOptions? capturedGateway = null;
        var serverOptions = new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            CertificateMaterialProvider = provider,
            L3GatewayBackendFactory = options => { capturedGateway = options; return backend.Configure(options.LeaseOptions, options.Policy); },
        };
        var tokens = new BearerTokenService(new JsonFileBearerTokenStore(created.Store));
        using var issued = await tokens.IssueAsync("l3-host-loopback-test", TimeSpan.FromMinutes(5));
        using var lifetime = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        string token = issued.RevealSecret();

        L3ServerHost server = await L3ServerHost.StartAsync(config, serverOptions, lifetime.Token);
        await using (server)
        {
            Assert.True(backend.StartCount == 1);
            Assert.True(server.Host.GetStatus().Running);
            Assert.Equal(IPAddress.Loopback, server.TunnelEndpoint.Address);
            Assert.True(server.TunnelEndpoint.Port > 0);
            Assert.Equal("h3", L3Protocol.Alpn);
            Assert.NotNull(capturedGateway);
            Assert.Equal(8, capturedGateway!.LeaseOptions.MaxSessions);
            Assert.Equal(1500, capturedGateway.LeaseOptions.Mtu);
            Assert.Equal("100.64.10.0/24", capturedGateway.LeaseOptions.Ipv4Pool!.ToString());
            Assert.Equal("fd00:10::/64", capturedGateway.LeaseOptions.Ipv6Pool!.ToString());
            Assert.Equal(3, capturedGateway.Policy.Rules.Count);

            var clientTun = new FakeClientTun();
            var clientPlatform = new FakeClientPlatform();
            var clientOptions = new L3TunHostOptions
            {
                RemoteEndPoint = server.TunnelEndpoint,
                ServerName = HostConfigJson.Domain,
                TrustRoots = [authority.Certificate],
                BearerToken = token,
                Capture = CaptureConfiguration.FullTunnel,
                StateDirectory = workspace.PathOf("client-state"),
                RequestedMtu = 1500,
                LocalInterfaces = [new LocalInterface(IPAddress.Parse("198.51.100.10"), 24)],
                OpenTunDevice = _ => clientTun,
                CreatePlatform = _ => clientPlatform,
            };
            L3TunHost client = await L3TunHost.StartAsync(clientOptions, lifetime.Token);
            await using (client)
            {
                Assert.Equal(L3TunHostState.Running, client.State);
                Assert.True(client.PlatformApplied);
                L3LeaseSnapshot lease = Assert.IsType<L3LeaseSnapshot>(client.Lease);
                Assert.Equal(L3AddressFamilies.All, lease.FamilyMask);
                Assert.True(lease.LeaseId > 0);
                Assert.Equal(1500, lease.Mtu);
                Assert.Equal(1, clientPlatform.ApplyCount);
                L3LeaseSnapshot applied = Assert.IsType<L3LeaseSnapshot>(clientPlatform.AppliedLease);
                Assert.Equal(L3LeaseState.Reserved, applied.State);
                Assert.Equal(lease.LeaseId, applied.LeaseId);
                Assert.Equal(lease.Mtu, applied.Mtu);
                Assert.Equal(lease.Ipv4Address, applied.Ipv4Address);
                Assert.Equal(lease.Ipv6Address, applied.Ipv6Address);
                Assert.Equal("tsl3c0", clientPlatform.AppliedPlan!.Interface.Name);
                Assert.Equal(lease.Mtu, clientPlatform.AppliedPlan.Interface.Mtu);
                Assert.Equal(lease.Ipv4Address, clientPlatform.AppliedPlan.Interface.IPv4Address);
                Assert.Equal(lease.Ipv6Address, clientPlatform.AppliedPlan.Interface.IPv6Address);
                Assert.Equal("h3", L3Protocol.Alpn);
                Assert.False(client.Completion.IsCompleted);

                // Two concurrent StopAsync callers must both wait for the full close/rollback/dispose, not return
                // when the session Closed task completes while rollback is still running.
                var rollbackGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                clientPlatform.RollbackGate = rollbackGate;
                Task firstStop = client.StopAsync(CancellationToken.None).AsTask();
                var waitRollback = System.Diagnostics.Stopwatch.StartNew();
                while (clientPlatform.RollbackCount == 0)
                {
                    Assert.True(waitRollback.Elapsed < TimeSpan.FromSeconds(10), "The first StopAsync did not reach platform rollback.");
                    await Task.Delay(10);
                }
                Task secondStop = client.StopAsync(CancellationToken.None).AsTask();
                await Task.Delay(100);
                Assert.False(secondStop.IsCompleted, "A concurrent StopAsync returned before rollback completed.");
                rollbackGate.SetResult(true);
                await Task.WhenAll(firstStop, secondStop);
                Assert.Equal(L3TunHostState.Stopped, client.State);
                Assert.Equal(1, clientPlatform.RollbackCount);
                Assert.Equal(1, clientPlatform.DisposeCount);
                Assert.True(clientTun.Disposed);
                Assert.False(client.PlatformApplied);
            }
        Assert.Equal(1, backend.ClearLeaseCount);
    }
    Assert.Equal(1, backend.RollbackCount);
    Assert.Equal(1, backend.DisposeCount);
    Assert.True(source.Disposed);
}

    [NativeRuntimeFact]
    public async Task L3_client_host_production_start_exposes_retained_host_after_double_rollback_failure()
    {
        using var workspace = new TestDirectory();
        var created = CreateDocument(workspace);
        ServerConfig config = HostConfigJson.Parse(created.Document);
        using var authority = TestCertificateAuthority.CreateRoot();
        using var leaf = authority.IssueLeaf([HostConfigJson.Domain]);
        CertificateLoadResult initial = CertificateLoadResult.Success(
            leaf.Certificate, new X509Certificate2Collection { authority.Certificate });
        var source = new ScriptedCertificateSource(CertificateSourceKind.SelfSigned, initial);
        var provider = new StubCertificateMaterialProvider(_ => CertificateMaterialResult.Success(source));
        var backend = new FakeGatewayBackend();
        var serverOptions = new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            CertificateMaterialProvider = provider,
            L3GatewayBackendFactory = options => backend.Configure(options.LeaseOptions, options.Policy),
        };
        var tokens = new BearerTokenService(new JsonFileBearerTokenStore(created.Store));
        using var issued = await tokens.IssueAsync("l3-host-retained-test", TimeSpan.FromMinutes(5));
        using var lifetime = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        string token = issued.RevealSecret();

        L3ServerHost server = await L3ServerHost.StartAsync(config, serverOptions, lifetime.Token);
        await using (server)
        {
            var clientTun = new FakeClientTun();
            var clientPlatform = new FakeClientPlatform
            {
                ApplyFailure = new IOException("injected partial apply failure"),
                RollbackFailuresRemaining = 2,
            };
            var clientOptions = new L3TunHostOptions
            {
                RemoteEndPoint = server.TunnelEndpoint,
                ServerName = HostConfigJson.Domain,
                TrustRoots = [authority.Certificate],
                BearerToken = token,
                Capture = CaptureConfiguration.FullTunnel,
                StateDirectory = workspace.PathOf("client-state"),
                RequestedMtu = 1500,
                LocalInterfaces = [new LocalInterface(IPAddress.Parse("198.51.100.10"), 24)],
                OpenTunDevice = _ => clientTun,
                CreatePlatform = _ => clientPlatform,
            };

            L3TunHostStartException startFailure = await Assert.ThrowsAsync<L3TunHostStartException>(() =>
                L3TunHost.StartAsync(clientOptions, lifetime.Token));
            Assert.Equal("l3.rollback_failed", startFailure.Code);
            L3TunHost retained = startFailure.RetainedHost;
            Assert.Equal(L3TunHostState.Faulted, retained.State);
            Assert.Equal("l3.rollback_failed", retained.LastErrorCode);
            Assert.True(retained.PlatformApplied);
            Assert.Equal(1, clientPlatform.ApplyCount);
            Assert.Equal(2, clientPlatform.RollbackCount);
            Assert.Equal(0, clientPlatform.DisposeCount);
            Assert.False(clientTun.Disposed);
            Assert.IsType<AggregateException>(startFailure.InnerException);

            clientPlatform.RollbackFailuresRemaining = 1;
            L3TunHostException retryFailure = await Assert.ThrowsAsync<L3TunHostException>(
                () => retained.StopAsync(lifetime.Token).AsTask());
            Assert.Equal("l3.rollback_failed", retryFailure.Code);
            Assert.Equal(3, clientPlatform.RollbackCount);
            Assert.Equal(L3TunHostState.Faulted, retained.State);
            Assert.True(retained.PlatformApplied);
            Assert.Equal(0, clientPlatform.DisposeCount);
            Assert.False(clientTun.Disposed);

            await retained.StopAsync(lifetime.Token);
            Assert.Equal(4, clientPlatform.RollbackCount);
            Assert.Equal(1, clientPlatform.DisposeCount);
            Assert.True(clientTun.Disposed);
            Assert.Equal(L3TunHostState.Stopped, retained.State);
            Assert.False(retained.PlatformApplied);
            await retained.DisposeAsync();
            Assert.Equal(1, clientPlatform.DisposeCount);
        }
        Assert.Equal(1, backend.RollbackCount);
        Assert.Equal(1, backend.DisposeCount);
        Assert.True(source.Disposed);
    }

    [Fact]
    public async Task L3_gateway_host_rejects_backend_lease_or_policy_mismatch_before_starting_backend()
    {
        using var workspace = new TestDirectory();
        var created = CreateDocument(workspace);
        ServerConfig config = HostConfigJson.Parse(created.Document);
        L3ServerConfiguredOptions mapped = await L3ServerConfiguration.CreateAsync(config,
            new ServerHostOptions { L3GatewayBackendFactory = o => new FakeGatewayBackend().Configure(o.LeaseOptions, o.Policy) });
        Assert.True(mapped.Succeeded, string.Join(" | ", mapped.Diagnostics.Select(d => d.Code + " " + d.Path)));
        var quicOptions = new L3QuicServerOptions
        {
            ListenEndPoint = mapped.ListenEndPoint!,
            ServerCertificate = null!,
            Authenticator = mapped.Authenticator!,
            Policy = mapped.Policy!,
            LeaseOptions = mapped.LeaseOptions!,
        };

        var wrongLease = new FakeGatewayBackend().Configure(mapped.LeaseOptions! with { Mtu = 1400 }, mapped.Policy!);
        await Assert.ThrowsAsync<ArgumentException>(() => L3GatewayHost.StartAsync(wrongLease, quicOptions));
        Assert.Equal(0, wrongLease.StartCount);
        Assert.Equal(0, wrongLease.RollbackCount);
        Assert.Equal(1, wrongLease.DisposeCount);

        var wrongPolicy = new FakeGatewayBackend().Configure(mapped.LeaseOptions!, L3PolicyTable.Create([]));
        await Assert.ThrowsAsync<ArgumentException>(() => L3GatewayHost.StartAsync(wrongPolicy, quicOptions));
        Assert.Equal(0, wrongPolicy.StartCount);
        Assert.Equal(0, wrongPolicy.RollbackCount);
        Assert.Equal(1, wrongPolicy.DisposeCount);
    }

    [NativeRuntimeFact]
    public async Task L3_server_host_rejects_factory_backend_with_mismatched_lease_before_gateway_start()
    {
        using var workspace = new TestDirectory();
        var created = CreateDocument(workspace);
        ServerConfig config = HostConfigJson.Parse(created.Document);
        using var authority = TestCertificateAuthority.CreateRoot();
        using var leaf = authority.IssueLeaf([HostConfigJson.Domain]);
        CertificateLoadResult initial = CertificateLoadResult.Success(
            leaf.Certificate, new X509Certificate2Collection { authority.Certificate });
        var source = new ScriptedCertificateSource(CertificateSourceKind.SelfSigned, initial);
        var provider = new StubCertificateMaterialProvider(_ => CertificateMaterialResult.Success(source));
        var backend = new FakeGatewayBackend();
        var serverOptions = new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            CertificateMaterialProvider = provider,
            L3GatewayBackendFactory = options => backend.Configure(options.LeaseOptions with { Mtu = 1400 }, options.Policy),
        };
        using var lifetime = new CancellationTokenSource(TimeSpan.FromSeconds(60));

        await Assert.ThrowsAsync<ArgumentException>(() => L3ServerHost.StartAsync(config, serverOptions, lifetime.Token));

        Assert.Equal(0, backend.StartCount);
        Assert.Equal(0, backend.RollbackCount);
        Assert.Equal(1, backend.DisposeCount);
        Assert.True(source.Disposed);
    }
}
