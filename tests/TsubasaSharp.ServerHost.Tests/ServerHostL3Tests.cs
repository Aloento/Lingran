using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using TsubasaSharp.Auth;
using TsubasaSharp.Client.Net;
using TsubasaSharp.Config;
using TsubasaSharp.Cover.Certificates;
using TsubasaSharp.L3;
using TsubasaSharp.L3.Hosts;
using TsubasaSharp.SplitTun.Addressing;
using TsubasaSharp.SplitTun.Platform;
using TsubasaSharp.SplitTun.Protection;
using TsubasaSharp.SplitTun.Routing;

namespace TsubasaSharp.ServerHost.Tests;

[Collection(ThinQuicServerHostNativeCollection.Name)]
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
        public L3GatewayBackendState State { get; private set; } = L3GatewayBackendState.Stopped;
        public string? LastError => null;
        public IL3TunDevice TunDevice => _tun;
        public IL3LeaseCleaner LeaseCleaner => this;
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
        public ValueTask ApplyAsync(L3LeaseSnapshot lease, PlatformTunPlan plan, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ApplyCount++;
            AppliedLease = lease;
            AppliedPlan = plan;
            return ValueTask.CompletedTask;
        }
        public ValueTask RollbackAsync(CancellationToken cancellationToken = default)
        {
            RollbackCount++;
            if (RollbackFailure is not null)
            {
                Exception failure = RollbackFailure;
                RollbackFailure = null;
                throw failure;
            }
            return ValueTask.CompletedTask;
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
            L3GatewayBackendFactory = _ => { factoryCalls++; return new FakeGatewayBackend(); },
        };
        using var output = new StringWriter();
        using var error = new StringWriter();

        int exit = await ServerHostCommandLine.RunAsync(["check-config", "--config", path], output, error, CancellationToken.None, options);

        Assert.Equal(0, exit);
        Assert.Equal(string.Empty, error.ToString());
        Assert.Contains("check-config: accepted", output.ToString(), StringComparison.Ordinal);
        Assert.Contains("carrier: QUIC-L3/1", output.ToString(), StringComparison.Ordinal);
        Assert.Contains("quic-l3: bind=127.0.0.1 port=4433 alpn=ts1-quic-l3/1 tls=TLS 1.3 allowRules=3 families=ipv4,ipv6 mtu=1500 ttlSeconds=60", output.ToString(), StringComparison.Ordinal);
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
            L3GatewayBackendFactory = _ => new FakeGatewayBackend(),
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
            L3GatewayBackendFactory = _ => new FakeGatewayBackend(),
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
        if (OperatingSystem.IsLinux() || (OperatingSystem.IsMacOS() && OperatingSystem.IsMacOSVersionAtLeast(14))) return;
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
    public async Task L3_macos_gateway_factory_maps_platform_options_and_check_config_does_not_construct_backend()
    {
        using var workspace = new TestDirectory();
        var created = CreateDocument(workspace);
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
            L3MacOsGatewayBackendFactory = _ => { factoryCalls++; return new FakeGatewayBackend(); },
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
        Assert.Equal(3, mac.Policy.Rules.Count);
        Assert.Equal(1500, mac.LeaseOptions.Mtu);

        using var output = new StringWriter();
        using var error = new StringWriter();
        int exit = await ServerHostCommandLine.RunAsync(["check-config", "--config", path], output, error, CancellationToken.None, options);
        Assert.True(exit == 0, "stdout: " + output + " stderr: " + error);
        Assert.Equal(string.Empty, error.ToString());
        Assert.Contains("carrier: QUIC-L3/1", output.ToString(), StringComparison.Ordinal);
        Assert.Contains("quic-l3: bind=127.0.0.1 port=4433 alpn=ts1-quic-l3/1 tls=TLS 1.3 allowRules=3 families=ipv4,ipv6 mtu=1500 ttlSeconds=60", output.ToString(), StringComparison.Ordinal);
        Assert.Equal(0, factoryCalls);
    }

    [Fact]
    public async Task L3_macos_gateway_options_default_to_auto_tun_and_default_pf_anchor()
    {
        using var workspace = new TestDirectory();
        var created = CreateDocument(workspace);
        ServerConfig config = HostConfigJson.Parse(created.Document);
        var options = new ServerHostOptions { L3MacOsGatewayBackendFactory = _ => new FakeGatewayBackend() };

        L3ServerConfiguredOptions mapped = await L3ServerConfiguration.CreateAsync(config, options);

        Assert.True(mapped.Succeeded, string.Join(" | ", mapped.Diagnostics.Select(d => d.Code + " " + d.Path + " " + d.Message)));
        L3MacOsGatewayOptions mac = Assert.IsType<L3MacOsGatewayOptions>(mapped.MacOsGatewayOptions);
        Assert.Equal("auto", mac.TunName);
        Assert.Equal("tsl3gw", mac.PfAnchorName);
        Assert.Equal("100.64.10.0/24", mac.LeaseOptions.Ipv4Pool!.ToString());
        Assert.Equal("fd00:10::/64", mac.LeaseOptions.Ipv6Pool!.ToString());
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
            L3GatewayBackendFactory = _ => new FakeGatewayBackend(),
            L3MacOsGatewayBackendFactory = _ => new FakeGatewayBackend(),
        };
        Check(await L3ServerConfiguration.CreateAsync(config, both), HostErrorCodes.L3OptionsInvalid, "$.l3");

        var macOnly = new ServerHostOptions { L3MacOsGatewayBackendFactory = _ => new FakeGatewayBackend() };
        ServerL3Config l3 = config.L3!;
        Check(await L3ServerConfiguration.CreateAsync(config with { L3 = l3 with { NftTableName = "custom" } }, macOnly), HostErrorCodes.L3OptionsInvalid, "$.l3");
        Check(await L3ServerConfiguration.CreateAsync(config with { L3 = l3 with { RouteTable = 4243 } }, macOnly), HostErrorCodes.L3OptionsInvalid, "$.l3");
        Check(await L3ServerConfiguration.CreateAsync(config with { L3 = l3 with { RulePriority = 4241 } }, macOnly), HostErrorCodes.L3OptionsInvalid, "$.l3");
        Check(await L3ServerConfiguration.CreateAsync(config with { L3 = l3 with { IpCommandPath = "/usr/sbin/ip" } }, macOnly), HostErrorCodes.L3OptionsInvalid, "$.l3");
        Check(await L3ServerConfiguration.CreateAsync(config with { L3 = l3 with { NftCommandPath = "/usr/sbin/nft" } }, macOnly), HostErrorCodes.L3OptionsInvalid, "$.l3");
        Check(await L3ServerConfiguration.CreateAsync(config with { L3 = l3 with { TunName = "tsl3s0" } }, macOnly), HostErrorCodes.L3OptionsInvalid, "$.l3");

        var linuxOnly = new ServerHostOptions { L3GatewayBackendFactory = _ => new FakeGatewayBackend() };
        Check(await L3ServerConfiguration.CreateAsync(config with { L3 = l3 with { PfAnchorName = "tsl3gw" } }, linuxOnly), HostErrorCodes.L3OptionsInvalid, "$.l3.pfAnchorName");
    }

    [ThinQuicFact]
    public async Task L3_server_host_composes_injected_macos_gateway_factory_over_real_msquic()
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
        L3MacOsGatewayOptions? capturedGateway = null;
        var serverOptions = new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            CertificateMaterialProvider = provider,
            L3MacOsGatewayBackendFactory = options => { capturedGateway = options; return backend; },
        };
        using var lifetime = new CancellationTokenSource(TimeSpan.FromSeconds(60));

        L3ServerHost server = await L3ServerHost.StartAsync(config, serverOptions, lifetime.Token);
        await using (server)
        {
            Assert.True(backend.StartCount == 1);
            Assert.True(server.Host.GetStatus().Running);
            Assert.Equal(IPAddress.Loopback, server.TunnelEndpoint.Address);
            Assert.True(server.TunnelEndpoint.Port > 0);
            Assert.Equal("ts1-quic-l3/1", L3Protocol.Alpn);
            Assert.NotNull(capturedGateway);
            Assert.Equal("auto", capturedGateway!.TunName);
            Assert.Equal("tsl3gw", capturedGateway.PfAnchorName);
            Assert.Equal(1500, capturedGateway.LeaseOptions.Mtu);
        }
        Assert.Equal(1, backend.RollbackCount);
        Assert.Equal(1, backend.DisposeCount);
        Assert.True(source.Disposed);
    }

    [ThinQuicFact]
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
            L3GatewayBackendFactory = options => { capturedGateway = options; return backend; },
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
            Assert.Equal("ts1-quic-l3/1", L3Protocol.Alpn);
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
                Assert.Equal("ts1-quic-l3/1", L3Protocol.Alpn);
                Assert.False(client.Completion.IsCompleted);

                await client.StopAsync(CancellationToken.None);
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
}
