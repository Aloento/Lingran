using System.Globalization;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using TsubasaSharp.Auth;
using TsubasaSharp.Client.Net;
using TsubasaSharp.Config;
using TsubasaSharp.Cover.Certificates;
using TsubasaSharp.L3;
using TsubasaSharp.L3.Hosts;
using TsubasaSharp.L3.Quic;
using TsubasaSharp.ServerHost;
using TsubasaSharp.SplitTun.Addressing;
using TsubasaSharp.SplitTun.Platform;
using TsubasaSharp.SplitTun.Protection;
using TsubasaSharp.SplitTun.Routing;

namespace TsubasaSharp.Cli.Tests;

/// <summary>
/// Real CLI composition test: the actual ServerHost CLI serves a config-driven QUIC-L3/1 listener and the actual
/// client CLI runs the QUIC-L3/1 TUN host over real MsQuic loopback. Only the OS TUN device, route platform,
/// gateway kernel backend and certificate material are injected test doubles; config parsing, admission, lease
/// negotiation, TUN pump, host lifecycle and CLI orchestration are the production code.
/// </summary>
[Collection(ThinQuicCliNativeCollection.Name)]
public sealed class CliL3EndToEndTests
{
    private static readonly TimeSpan StartupTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan StopTimeout = TimeSpan.FromSeconds(30);

    private sealed class FakeGatewayBackend : IL3GatewayBackend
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
        public int StartCount { get; private set; }
        public int RollbackCount { get; private set; }
        public int DisposeCount { get; private set; }
        public int ClearLeaseCount { get; private set; }
        public ValueTask StartAsync(CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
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
        public Exception? ApplyFailure { get; set; }
        public int RollbackFailuresRemaining { get; set; }
        public ValueTask ApplyAsync(L3LeaseSnapshot lease, PlatformTunPlan plan, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ApplyCount++;
            AppliedLease = lease;
            AppliedPlan = plan;
            return ApplyFailure is null ? ValueTask.CompletedTask : ValueTask.FromException(ApplyFailure);
        }
        public ValueTask RollbackAsync(CancellationToken cancellationToken = default)
        {
            RollbackCount++;
            if (RollbackFailuresRemaining > 0)
            {
                RollbackFailuresRemaining--;
                return ValueTask.FromException(new IOException("injected rollback failure"));
            }
            return ValueTask.CompletedTask;
        }
        public ValueTask DisposeAsync() { DisposeCount++; return ValueTask.CompletedTask; }
    }

    private sealed class StubMaterialProvider : ICertificateMaterialProvider
    {
        private readonly ICertificateSource _source;
        public StubMaterialProvider(ICertificateSource source) => _source = source;
        public ValueTask<CertificateMaterialResult> CreateAsync(CertificateMaterialRequest request, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(CertificateMaterialResult.Success(_source));
    }

    private sealed class StubCertificateSource : ICertificateSource
    {
        private readonly CertificateLoadResult _load;
        public StubCertificateSource(CertificateLoadResult load) => _load = load;
        public string Name => "scripted-synthetic";
        public CertificateSourceKind Kind => CertificateSourceKind.SelfSigned;
        public bool Disposed { get; private set; }
        public ValueTask<CertificateLoadResult> LoadAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(_load);
        }
        public async IAsyncEnumerable<CertificateReloadSignal> WatchAsync(
            [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken)
        {
            await Task.CompletedTask.ConfigureAwait(false);
            yield break;
        }
        public ValueTask DisposeAsync() { Disposed = true; return ValueTask.CompletedTask; }
    }

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout, Func<string> failure)
    {
        var watch = System.Diagnostics.Stopwatch.StartNew();
        while (!condition())
        {
            if (watch.Elapsed > timeout) throw new TimeoutException(failure());
            await Task.Delay(25);
        }
    }

    private static int ParseTunnelPort(string output)
    {
        string line = output.Split('\n').Select(static text => text.TrimEnd('\r'))
            .First(text => text.StartsWith("quic-l3: ", StringComparison.Ordinal));
        string token = line.Split(' ', StringSplitOptions.RemoveEmptyEntries)
            .First(static part => part.StartsWith("port=", StringComparison.Ordinal));
        return int.Parse(token["port=".Length..], NumberStyles.None, CultureInfo.InvariantCulture);
    }

    private static int CountOccurrences(string text, string needle)
    {
        int count = 0;
        for (int index = 0; (index = text.IndexOf(needle, index, StringComparison.Ordinal)) >= 0; index += needle.Length) count++;
        return count;
    }

    [ThinQuicFact]
    public async Task ServerHost_serve_and_client_run_compose_l3_and_keep_tun_until_explicit_stop_after_session_fault()
    {
        using var directory = new CliTempDirectory();
        using var pki = CliSyntheticPki.Create("localhost", "localhost");
        string store = Path.Combine(directory.Root, "tokens");
        _ = new JsonFileBearerTokenStore(store);
        var tokens = new BearerTokenService(new JsonFileBearerTokenStore(store));
        using var issued = await tokens.IssueAsync("cli-l3-e2e", TimeSpan.FromMinutes(5));
        string token = issued.RevealSecret();
        using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, token);
        string trustRootPath = directory.WriteText("trust.pem", pki.Root.ExportCertificatePem());
        string serverState = Path.Combine(directory.Root, "server-l3-state");
        string clientState = Path.Combine(directory.Root, "client-l3-state");

        var serverDocument = new JsonObject
        {
            ["version"] = 1,
            ["domains"] = new JsonArray("localhost"),
            ["listeners"] = new JsonArray { new JsonObject { ["id"] = "primary", ["bind"] = "127.0.0.1", ["port"] = 18443 } },
            ["certificate"] = new JsonObject { ["kind"] = "selfSigned", ["acknowledgeRisk"] = true },
            ["cover"] = new JsonObject { ["mode"] = "welcome", ["welcome"] = new JsonObject { ["brandName"] = "L3 CLI E2E" } },
            ["l3"] = new JsonObject
            {
                ["bind"] = "127.0.0.1",
                ["port"] = 4433,
                ["tokenStoreDirectory"] = store,
                ["allow"] = new JsonArray
                {
                    new JsonObject { ["cidr"] = "0.0.0.0/0", ["protocols"] = new JsonArray("tcp", "udp"), ["anyPorts"] = true },
                    new JsonObject { ["cidr"] = "::/0", ["protocols"] = new JsonArray("icmpv6") },
                    new JsonObject { ["cidr"] = "0.0.0.0/0", ["protocols"] = new JsonArray("icmp") },
                },
                ["egressInterface"] = "eth0",
                ["stateDirectory"] = serverState,
                ["includeIpv6"] = true,
                ["ipv4Pool"] = "100.64.10.0/24",
                ["ipv4Gateway"] = "100.64.10.1",
                ["ipv6Pool"] = "fd00:10::/64",
                ["ipv6Gateway"] = "fd00:10::1",
                ["maxSessions"] = 8,
                ["mtu"] = 1500,
                ["ttlSeconds"] = 60,
            },
        };
        string serverConfigPath = directory.WriteText("server.json", serverDocument.ToJsonString());
        var load = CertificateLoadResult.Success(pki.Leaf, new X509Certificate2Collection { pki.Root });
        var source = new StubCertificateSource(load);
        var provider = new StubMaterialProvider(source);
        FakeGatewayBackend? gatewayBackend = null;
        L3LinuxGatewayOptions? gatewayOptions = null;
        var serverOptions = new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            CertificateMaterialProvider = provider,
            L3GatewayBackendFactory = options =>
            {
                gatewayOptions = options;
                gatewayBackend = new FakeGatewayBackend().Configure(options.LeaseOptions, options.Policy);
                return gatewayBackend;
            },
        };
        using var serverOutput = new PollingTextWriter();
        using var serverError = new PollingTextWriter();
        using var serverCts = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        Task<int> serverTask = ServerHostCommandLine.RunAsync(
            ["serve", "--config", serverConfigPath, "--ephemeral-ports-for-testing"],
            serverOutput, serverError, serverCts.Token, serverOptions);
        await WaitUntilAsync(() => serverOutput.Text.Contains("quic-l3: ", StringComparison.Ordinal), StartupTimeout,
            () => "ServerHost L3 listener did not start. out=" + serverOutput.Text + " err=" + serverError.Text);
        int tunnelPort = ParseTunnelPort(serverOutput.Text);
        Assert.True(tunnelPort is >= 1 and <= 65535);
        Assert.Contains("serve: listening", serverOutput.Text, StringComparison.Ordinal);
        Assert.Contains("carrier: QUIC-L3/1", serverOutput.Text, StringComparison.Ordinal);
        Assert.Contains("alpn=ts1-quic-l3/1", serverOutput.Text, StringComparison.Ordinal);
        Assert.NotNull(gatewayOptions);
        Assert.NotNull(gatewayBackend);
        Assert.Equal(1, gatewayBackend!.StartCount);
        Assert.Equal(string.Empty, serverError.Text);

        JsonObject clientDocument = CliTestConfig.SingleNode();
        clientDocument["nodes"]![0]!["endpoint"] = "https://127.0.0.1:" + tunnelPort.ToString(CultureInfo.InvariantCulture) + "/ts1";
        clientDocument["nodes"]![0]!["serverName"] = "localhost";
        clientDocument["l3"] = new JsonObject
        {
            ["nodeId"] = "edge-a",
            ["port"] = tunnelPort,
            ["capture"] = new JsonObject { ["mode"] = "split", ["routes"] = new JsonArray("203.0.113.0/24") },
            ["requestedMtu"] = 1500,
        };
        string clientConfigPath = directory.WriteText("client.json", clientDocument.ToJsonString());
        var clientTun = new FakeClientTun();
        var clientPlatform = new FakeClientPlatform();
        var hostStarted = new TaskCompletionSource<L3TunHost>(TaskCreationOptions.RunContinuationsAsynchronously);
        var runtime = new CliL3Runtime
        {
            StartHost = (options, cancellationToken) =>
            {
                var injected = new L3TunHostOptions
                {
                    RemoteEndPoint = options.RemoteEndPoint,
                    ServerName = options.ServerName,
                    TrustRoots = options.TrustRoots,
                    BearerToken = options.BearerToken,
                    Capture = options.Capture,
                    StateDirectory = clientState,
                    RequestedMtu = options.RequestedMtu,
                    CaptureTable = options.CaptureTable,
                    BypassRuleBasePriority = options.BypassRuleBasePriority,
                    DispatchRulePriority = options.DispatchRulePriority,
                    LocalInterfaces = [new LocalInterface(IPAddress.Parse("198.51.100.10"), 24)],
                    OpenTunDevice = _ => clientTun,
                    CreatePlatform = _ => clientPlatform,
                };
                return L3TunHost.StartAsync(injected, cancellationToken);
            },
            HostStarted = host => hostStarted.TrySetResult(host),
        };
        using var clientOutput = new PollingTextWriter();
        using var clientError = new PollingTextWriter();
        using var clientCts = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        Task<int> clientTask = CliCommandLine.RunAsync(
            ["run", "--config", clientConfigPath, "--l3", "--l3-state-dir", clientState, "--trust-root", trustRootPath],
            clientOutput, clientError, clientCts.Token, l3Runtime: runtime);
        await WaitUntilAsync(() => clientOutput.Text.Contains("run: ready", StringComparison.Ordinal), StartupTimeout,
            () => "Client CLI L3 host did not start. out=" + clientOutput.Text + " err=" + clientError.Text);
        L3TunHost host = await hostStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(L3TunHostState.Running, host.State);
        Assert.True(host.PlatformApplied);
        Assert.Equal(1, clientPlatform.ApplyCount);
        Assert.Equal(1UL, clientPlatform.AppliedLease!.Value.LeaseId);
        Assert.Equal("tsl3c0", clientPlatform.AppliedPlan!.Interface.Name);
        Assert.Equal(L3AddressFamilies.IPv4, clientPlatform.AppliedLease!.Value.FamilyMask);
        Assert.Equal(1500, clientPlatform.AppliedLease!.Value.Mtu);
        Assert.Equal(IPAddress.Parse("100.64.10.2"), clientPlatform.AppliedLease!.Value.Ipv4Address);
        Assert.Equal("tsl3c0", host.InterfaceName);
        Assert.Contains("carrier: QUIC-L3/1", clientOutput.Text, StringComparison.Ordinal);
        Assert.Contains("run: starting", clientOutput.Text, StringComparison.Ordinal);
        Assert.Contains("alpn=ts1-quic-l3/1", clientOutput.Text, StringComparison.Ordinal);
        Assert.Contains("capture=split routes=1", clientOutput.Text, StringComparison.Ordinal);
        Assert.Contains("mtu=1500", clientOutput.Text, StringComparison.Ordinal);
        Assert.DoesNotContain(token, clientOutput.Text + clientError.Text, StringComparison.Ordinal);
        Assert.False(clientTun.Disposed);

        // Stop the server first: the client session faults, but the CLI must keep the TUN and owned routes installed
        // until an explicit Ctrl+C cancellation reaches the host.
        serverCts.Cancel();
        int serverExit = await serverTask.WaitAsync(StopTimeout);
        using var stopTimeout = new CancellationTokenSource(StopTimeout);
        await WaitUntilAsync(() => clientError.Text.Contains("cli.l3_session_closed", StringComparison.Ordinal), StopTimeout,
            () => "Client CLI did not report the unexpected session closure. out=" + clientOutput.Text + " err=" + clientError.Text);
        // The completed session must not be re-awaited in a loop: the fault is reported exactly once and the process
        // waits for Ctrl+C without busy-spinning or terminating the still-installed tunnel.
        await Task.Delay(500);
        Assert.Equal(1, CountOccurrences(clientError.Text, "cli.l3_session_closed"));
        Assert.DoesNotContain("run: stopping", clientOutput.Text, StringComparison.Ordinal);
        Assert.False(clientTask.IsCompleted);
        Assert.Equal(L3TunHostState.Faulted, host.State);
        Assert.Equal("l3.session_closed", host.LastErrorCode);
        Assert.False(clientTun.Disposed);
        Assert.Equal(0, clientPlatform.RollbackCount);
        Assert.True(host.PlatformApplied);

        clientCts.Cancel();
        int clientExit = await clientTask.WaitAsync(StopTimeout);
        Assert.Equal(1, clientExit);
        Assert.Contains("run: stopping", clientOutput.Text, StringComparison.Ordinal);
        Assert.Contains("run: stopped", clientOutput.Text, StringComparison.Ordinal);
        Assert.Equal(L3TunHostState.Stopped, host.State);
        Assert.Equal(1, clientPlatform.RollbackCount);
        Assert.Equal(1, clientPlatform.DisposeCount);
        Assert.True(clientTun.Disposed);
        Assert.False(host.PlatformApplied);
        Assert.Equal(0, serverExit);
        Assert.Contains("serve: stopped", serverOutput.Text, StringComparison.Ordinal);
        Assert.Contains("serve: stopping", serverOutput.Text, StringComparison.Ordinal);
        Assert.Equal(1, gatewayBackend.RollbackCount);
        Assert.Equal(1, gatewayBackend.DisposeCount);
        Assert.True(source.Disposed);
    }

    [ThinQuicFact]
    public async Task ServerHost_serve_and_client_cli_retry_retained_host_cleanup_after_start_rollback_failures()
    {
        using var directory = new CliTempDirectory();
        using var pki = CliSyntheticPki.Create("localhost", "localhost");
        string store = Path.Combine(directory.Root, "tokens");
        _ = new JsonFileBearerTokenStore(store);
        var tokens = new BearerTokenService(new JsonFileBearerTokenStore(store));
        using var issued = await tokens.IssueAsync("cli-l3-retained", TimeSpan.FromMinutes(5));
        string token = issued.RevealSecret();
        using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, token);
        string trustRootPath = directory.WriteText("trust.pem", pki.Root.ExportCertificatePem());
        string serverState = Path.Combine(directory.Root, "server-l3-state");
        string clientState = Path.Combine(directory.Root, "client-l3-state");
        var serverDocument = new JsonObject
        {
            ["version"] = 1,
            ["domains"] = new JsonArray("localhost"),
            ["listeners"] = new JsonArray { new JsonObject { ["id"] = "primary", ["bind"] = "127.0.0.1", ["port"] = 18443 } },
            ["certificate"] = new JsonObject { ["kind"] = "selfSigned", ["acknowledgeRisk"] = true },
            ["cover"] = new JsonObject { ["mode"] = "welcome", ["welcome"] = new JsonObject { ["brandName"] = "L3 CLI retained E2E" } },
            ["l3"] = new JsonObject
            {
                ["bind"] = "127.0.0.1",
                ["port"] = 4433,
                ["tokenStoreDirectory"] = store,
                ["allow"] = new JsonArray
                {
                    new JsonObject { ["cidr"] = "0.0.0.0/0", ["protocols"] = new JsonArray("tcp", "udp"), ["anyPorts"] = true },
                },
                ["egressInterface"] = "eth0",
                ["stateDirectory"] = serverState,
                ["includeIpv6"] = true,
                ["ipv4Pool"] = "100.64.10.0/24",
                ["ipv4Gateway"] = "100.64.10.1",
                ["ipv6Pool"] = "fd00:10::/64",
                ["ipv6Gateway"] = "fd00:10::1",
                ["maxSessions"] = 8,
                ["mtu"] = 1500,
                ["ttlSeconds"] = 60,
            },
        };
        string serverConfigPath = directory.WriteText("server.json", serverDocument.ToJsonString());
        var source = new StubCertificateSource(CertificateLoadResult.Success(pki.Leaf, new X509Certificate2Collection { pki.Root }));
        FakeGatewayBackend? gatewayBackend = null;
        var serverOptions = new ServerHostOptions
        {
            UseEphemeralPortsForTesting = true,
            CertificateMaterialProvider = new StubMaterialProvider(source),
            L3GatewayBackendFactory = options =>
            {
                gatewayBackend = new FakeGatewayBackend().Configure(options.LeaseOptions, options.Policy);
                return gatewayBackend;
            },
        };
        using var serverOutput = new PollingTextWriter();
        using var serverError = new PollingTextWriter();
        using var serverCts = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        Task<int> serverTask = ServerHostCommandLine.RunAsync(
            ["serve", "--config", serverConfigPath, "--ephemeral-ports-for-testing"],
            serverOutput, serverError, serverCts.Token, serverOptions);
        await WaitUntilAsync(() => serverOutput.Text.Contains("quic-l3: ", StringComparison.Ordinal), StartupTimeout,
            () => "ServerHost L3 listener did not start. out=" + serverOutput.Text + " err=" + serverError.Text);
        int tunnelPort = ParseTunnelPort(serverOutput.Text);
        Assert.True(tunnelPort is >= 1 and <= 65535);

        JsonObject clientDocument = CliTestConfig.SingleNode();
        clientDocument["nodes"]![0]!["endpoint"] = "https://127.0.0.1:" + tunnelPort.ToString(CultureInfo.InvariantCulture) + "/ts1";
        clientDocument["nodes"]![0]!["serverName"] = "localhost";
        clientDocument["l3"] = new JsonObject
        {
            ["nodeId"] = "edge-a",
            ["port"] = tunnelPort,
            ["capture"] = new JsonObject { ["mode"] = "full" },
            ["requestedMtu"] = 1500,
        };
        string clientConfigPath = directory.WriteText("client.json", clientDocument.ToJsonString());
        var clientTun = new FakeClientTun();
        var clientPlatform = new FakeClientPlatform
        {
            ApplyFailure = new IOException("injected partial apply failure"),
            RollbackFailuresRemaining = 2,
        };
        var runtime = new CliL3Runtime
        {
            StartHost = (options, cancellationToken) =>
            {
                var injected = new L3TunHostOptions
                {
                    RemoteEndPoint = options.RemoteEndPoint,
                    ServerName = options.ServerName,
                    TrustRoots = options.TrustRoots,
                    BearerToken = options.BearerToken,
                    Capture = options.Capture,
                    StateDirectory = clientState,
                    RequestedMtu = options.RequestedMtu,
                    CaptureTable = options.CaptureTable,
                    BypassRuleBasePriority = options.BypassRuleBasePriority,
                    DispatchRulePriority = options.DispatchRulePriority,
                    LocalInterfaces = [new LocalInterface(IPAddress.Parse("198.51.100.10"), 24)],
                    OpenTunDevice = _ => clientTun,
                    CreatePlatform = _ => clientPlatform,
                };
                return L3TunHost.StartAsync(injected, cancellationToken);
            },
        };
        using var clientOutput = new PollingTextWriter();
        using var clientError = new PollingTextWriter();
        using var clientCts = new CancellationTokenSource(TimeSpan.FromSeconds(90));
        int clientExit = await CliCommandLine.RunAsync(
            ["run", "--config", clientConfigPath, "--l3", "--l3-state-dir", clientState, "--trust-root", trustRootPath],
            clientOutput, clientError, clientCts.Token, l3Runtime: runtime);

        Assert.Equal(1, clientExit);
        Assert.Contains("run: starting", clientOutput.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("run: ready", clientOutput.Text, StringComparison.Ordinal);
        Assert.Contains("cli.l3_rollback_failed", clientError.Text, StringComparison.Ordinal);
        Assert.Contains("run: cleanup-completed", clientError.Text, StringComparison.Ordinal);
        Assert.Contains("run: rejected", clientError.Text, StringComparison.Ordinal);
        Assert.DoesNotContain(token, clientOutput.Text + clientError.Text, StringComparison.Ordinal);
        Assert.Equal(1, clientPlatform.ApplyCount);
        Assert.Equal(3, clientPlatform.RollbackCount);
        Assert.Equal(1, clientPlatform.DisposeCount);
        Assert.True(clientTun.Disposed);
        Assert.NotNull(gatewayBackend);
        Assert.Equal(1, gatewayBackend!.StartCount);

        serverCts.Cancel();
        int serverExit = await serverTask.WaitAsync(StopTimeout);
        Assert.Equal(0, serverExit);
        Assert.Contains("serve: stopped", serverOutput.Text, StringComparison.Ordinal);
        Assert.Equal(1, gatewayBackend.RollbackCount);
        Assert.Equal(1, gatewayBackend.DisposeCount);
        Assert.True(source.Disposed);
    }
}
