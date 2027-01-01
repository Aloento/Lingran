using System.Collections.Immutable;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading.Channels;
using Lingran.ClientHost.Tests;
using Lingran.Config;
using Lingran.SplitTun.Addressing;
using Lingran.SplitTun.Platform;
using Lingran.TcpStack;
using Lingran.Tun.Host;
using Lingran.Tun.Packets;
using Lingran.Tun.Windows;
using HostTunDevice = Lingran.Tun.ITunDevice;

namespace Lingran.Cli.Tests;

/// <summary>
/// Exercises the opt-in CLI TUN slice with the real ClientHost/WindowsTunHost and injected
/// platform/device doubles. No Wintun adapter, route table or elevation is required or touched.
/// </summary>
public sealed class CliTunTests
{
    [Fact]
    public async Task Help_documents_the_opt_in_tun_options_and_limits()
    {
        CliHarnessResult result = await CliHarness.RunAsync(["run", "--help"]);

        Assert.Equal(0, result.ExitCode);
        Assert.Equal("", result.StandardError);
        Assert.Contains("--tun-adapter <name>", result.StandardOutput);
        Assert.Contains("--tun-state-dir <directory>", result.StandardOutput);
        Assert.Contains("--tun-create", result.StandardOutput);
        Assert.Contains("--tun-wintun-dll <file>", result.StandardOutput);
        Assert.Contains("still reject a configured tun section", result.StandardOutput);
        Assert.Contains("UDP and DNS are rejected", result.StandardOutput);
    }

    [Fact]
    public async Task Parser_requires_paired_tun_options_on_run_only()
    {
        string directory = Path.Combine(Path.GetTempPath(), "ts-tun-state");
        var cases = new (string[] Args, string Expected)[]
        {
            (["run", "--config", "client.json", "--tun-adapter", "ts-tun0"], "--tun-adapter requires --tun-state-dir <directory>."),
            (["run", "--config", "client.json", "--tun-state-dir", directory], "--tun-create, --tun-state-dir and --tun-wintun-dll require --tun-adapter <name>."),
            (["run", "--config", "client.json", "--tun-create"], "--tun-create, --tun-state-dir and --tun-wintun-dll require --tun-adapter <name>."),
            (["run", "--config", "client.json", "--tun-wintun-dll", "wintun.dll"], "--tun-create, --tun-state-dir and --tun-wintun-dll require --tun-adapter <name>."),
            (["check-config", "--config", "client.json", "--tun-adapter", "ts-tun0", "--tun-state-dir", directory], "unknown option."),
            (["check-config", "--config", "client.json", "--tun-create"], "unknown option."),
            (["run", "--config", "client.json", "--tun-adapter", "ts-tun0", "--tun-adapter", "other", "--tun-state-dir", directory], "--tun-adapter may be specified only once."),
            (["run", "--config", "client.json", "--tun-adapter", "ts-tun0", "--tun-state-dir", directory, "--tun-create", "--tun-create"], "--tun-create may be specified only once."),
            (["run", "--config", "client.json", "--tun-adapter", "ts-tun0", "--tun-state-dir", directory, "--tun-state-dir", directory], "--tun-state-dir may be specified only once."),
            (["run", "--config", "client.json", "--tun-adapter", "--tun-state-dir", directory], "--tun-adapter requires a non-empty adapter name."),
            (["run", "--config", "client.json", "--tun-adapter", "ts-tun0", "--tun-state-dir"], "--tun-state-dir requires a non-empty directory path."),
        };
        foreach ((string[] args, string expected) in cases)
        {
            CliHarnessResult result = await CliHarness.RunAsync(args);

            Assert.True(result.ExitCode == 2, "Expected usage exit 2 for: " + string.Join(' ', args));
            Assert.Equal("", result.StandardOutput);
            Assert.Contains("error: " + expected, result.StandardError);
            Assert.Contains("Usage:", result.StandardError);
        }
    }

    [Fact]
    public async Task Plain_run_still_rejects_a_configured_tun_section_without_calling_the_tun_runtime()
    {
        using var directory = new CliTempDirectory();
        int port = ClientHostTestData.ReserveLoopbackPort();
        JsonObject document = CliTestConfig.SingleNode(port: port);
        AddTun(document);
        string path = directory.WriteConfig(document);
        var runtime = new CliTunRuntime
        {
            ComposeHost = (_, _, _, _, _, _, _) => throw new InvalidOperationException("Plain run must not compose a TUN host."),
            CreateHost = _ => throw new InvalidOperationException("Plain run must not create a TUN host."),
        };
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        CliHarnessResult result = await CliHarness.RunAsync(
            ["run", "--config", path], timeout.Token, tunRuntime: runtime);

        Assert.Equal(1, result.ExitCode);
        Assert.Equal("", result.StandardOutput);
        Assert.Contains("error: client_host.unsupported_capability", result.StandardError);
        Assert.Contains("[$.tun]", result.StandardError);
        Assert.Contains("run: rejected", result.StandardError);
        Assert.DoesNotContain("run: starting", result.AllOutput);
        ClientHostTestData.AssertLoopbackPortAvailable(port);
    }

    [Fact]
    public void Prepare_maps_split_and_full_ipv4_configs_and_rejects_unsupported_combinations()
    {
        using var directory = new CliTempDirectory();
        string stateDirectory = directory.FilePath("tun-state");
        string dllPath = directory.FilePath("wintun.dll");

        JsonObject splitDocument = CliTestConfig.SingleNode();
        AddTun(splitDocument);
        CliLoadedConfig splitConfig = Load(splitDocument, allowTun: true);
        CliOptions options = RunOptions("ts-tun0", stateDirectory, create: true, dllPath: dllPath);
        CliTunPreparation split = CliTun.Prepare(options, splitConfig);

        Assert.True(split.IsValid, Describe(split));
        Assert.Empty(split.Diagnostics);
        CliTunPlan plan = Assert.IsType<CliTunPlan>(split.Plan);
        Assert.Equal("ts-tun0", plan.AdapterName);
        Assert.True(plan.CreateAdapter);
        Assert.Equal(stateDirectory, plan.StateDirectory);
        Assert.Equal(dllPath, plan.WintunDllPath);
        Assert.Equal(["203.0.113.0/24"], plan.Capture.IncludedRoutes!.Select(static route => route.ToString()).ToArray());

        JsonObject fullDocument = CliTestConfig.SingleNode();
        fullDocument["tun"] = new JsonObject
        {
            ["mode"] = "full",
            ["includeIpv6"] = false,
            ["routes"] = new JsonArray(),
        };
        CliTunPreparation full = CliTun.Prepare(RunOptions("ts-tun0", stateDirectory), Load(fullDocument, allowTun: true));
        Assert.True(full.IsValid, Describe(full));
        Assert.Equal(["0.0.0.0/0"], full.Plan!.Capture.IncludedRoutes!.Select(static route => route.ToString()).ToArray());

        AssertDiagnostic(CliTun.Prepare(options, splitConfig with { SystemProxyEnabled = true }), CliTun.SystemProxyUnsupportedCode);
        JsonObject dnsDocument = CliTestConfig.WithLoopbackUdpDns(CliTestConfig.SingleNode(), 53530);
        AddTun(dnsDocument);
        AssertDiagnostic(CliTun.Prepare(options, Load(dnsDocument, allowTun: true)), CliTun.DnsUnsupportedCode);
        AssertDiagnostic(CliTun.Prepare(options with { RuleSetStorePath = directory.FilePath("rules") }, splitConfig), CliTun.RuleSetUnsupportedCode);

        JsonObject ipv6Document = CliTestConfig.SingleNode();
        ipv6Document["tun"] = new JsonObject
        {
            ["mode"] = "split",
            ["includeIpv6"] = true,
            ["routes"] = new JsonArray("203.0.113.0/24", "fd00::/8"),
        };
        AssertDiagnostic(CliTun.Prepare(options, Load(ipv6Document, allowTun: true)), CliTun.Ipv6UnsupportedCode);

        JsonObject disabledDocument = CliTestConfig.SingleNode();
        AssertDiagnostic(CliTun.Prepare(options, Load(disabledDocument, allowTun: true)), CliTun.ConfigRequiredCode);
        AssertDiagnostic(CliTun.Prepare(RunOptions(adapter: null, stateDirectory: stateDirectory), splitConfig), CliTun.ConfigRequiredCode);
        AssertDiagnostic(CliTun.Prepare(RunOptions("bad|adapter", stateDirectory), splitConfig), CliTun.InvalidOptionsCode);
        AssertDiagnostic(CliTun.Prepare(RunOptions("ts-tun0", stateDirectory, dllPath: "relative.dll"), splitConfig), CliTun.InvalidOptionsCode);
        AssertDiagnostic(CliTun.Prepare(RunOptions("ts-tun0", "relative-state"), splitConfig), CliTun.InvalidStateDirectoryCode);
        AssertDiagnostic(CliTun.Prepare(RunOptions("ts-tun0", Path.GetPathRoot(stateDirectory)!), splitConfig), CliTun.InvalidStateDirectoryCode);

        CliConfigLoadResult plainLoad = CliConfigLoader.Parse(Encoding.UTF8.GetBytes(splitDocument.ToJsonString()), allowTun: false);
        Assert.False(plainLoad.IsValid);
        Assert.Contains(plainLoad.Diagnostics, static diagnostic => diagnostic.Path == "$.tun");
    }

    [Fact]
    public async Task Opt_in_cli_run_wires_the_real_hosts_and_cleans_up_journal_and_listener_on_exit()
    {
        using var directory = new CliTempDirectory();
        HostBuild build = await ClientHostTestData.CreateHostAsync();
        try
        {
            JsonObject document = CliTestConfig.SingleNode(port: build.Port);
            AddTun(document);
            string path = directory.WriteConfig(document);
            string stateDirectory = directory.FilePath("tun-state");
            var backend = new CliTestPlatformBackend();
            var device = new CliTestTunDevice("ts-tun-test", 1500);
            WindowsTunHostOptions? createdOptions = null;
            WindowsTunHost? createdHost = null;
            var runtime = new CliTunRuntime
            {
                ComposeHost = (_, _, _, _, _, _, _) => Task.FromResult<(Lingran.ClientHost.ClientHost? Host, IReadOnlyList<CliDiagnostic> Diagnostics)>((build.Host, [])),
                CreateHost = options =>
                {
                    createdOptions = options;
                    createdHost = new WindowsTunHost(options with
                    {
                        Backend = backend,
                        OpenDevice = _ => device,
                        TcpOptions = new VpnHoodTcpTerminatorOptions { HandlerTimeout = TimeSpan.FromSeconds(5) },
                    });
                    return createdHost;
                },
            };
            // Cancellation is the stop control for the long-running host, not a startup deadline.
            // Under load the journal apply and route setup can exceed a fixed short timer, so wait
            // for the readiness marker before requesting shutdown.
            using var stop = new CancellationTokenSource();
            using var output = new SynchronizedStringWriter();
            using var error = new SynchronizedStringWriter();
            Task<int> runTask = CliCommandLine.RunAsync(
                ["run", "--config", path, "--tun-adapter", "ts-tun-test", "--tun-state-dir", stateDirectory, "--tun-create"],
                output, error, stop.Token, tunRuntime: runtime);
            const string readyMarker = "tun: ready adapter=ts-tun-test mtu=1500";
            long readyDeadline = Environment.TickCount64 + (long)TimeSpan.FromSeconds(60).TotalMilliseconds;
            while (!runTask.IsCompleted
                && Environment.TickCount64 < readyDeadline
                && !output.ToString().Contains(readyMarker, StringComparison.Ordinal))
            {
                await Task.Delay(10);
            }
            if (!output.ToString().Contains(readyMarker, StringComparison.Ordinal))
            {
                stop.Cancel();
                try
                {
                    await runTask.WaitAsync(TimeSpan.FromSeconds(30));
                }
                catch (Exception)
                {
                }
                Assert.Fail("CLI did not report TUN readiness. stdout: " + output + " stderr: " + error);
            }

            stop.Cancel();
            using var shutdown = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            int exitCode = await runTask.WaitAsync(shutdown.Token);
            CliHarnessResult result = new(exitCode, output.ToString(), error.ToString());

            Assert.True(result.ExitCode == 0, "CLI run failed: " + result.AllOutput);
            Assert.Equal("", result.StandardError);
            Assert.Contains("run: starting", result.StandardOutput);
            Assert.Contains($"run: listening on 127.0.0.1:{build.Port}", result.StandardOutput);
            Assert.Contains("carrier: HTTP/3 exit (cover)", result.StandardOutput);
            Assert.Contains("exit: edge-a state=Connected carrier=HTTP/3 exit (cover)", result.StandardOutput);
            Assert.Contains("tun: starting adapter=ts-tun-test mode=create", result.StandardOutput);
            Assert.Contains("tun: ready adapter=ts-tun-test mtu=1500", result.StandardOutput);
            Assert.Contains("tun-data-path: IPv4 TCP only; UDP and DNS rejected; IPv6 not captured", result.StandardOutput);
            Assert.Contains("run: stopping", result.StandardOutput);
            Assert.Contains("run: stopped", result.StandardOutput);

            WindowsTunHostOptions selected = Assert.IsType<WindowsTunHostOptions>(createdOptions);
            WindowsTunHost host = Assert.IsType<WindowsTunHost>(createdHost);
            Assert.Equal("ts-tun-test", selected.InterfaceName);
            Assert.Equal(WindowsTunAdapterMode.Create, selected.AdapterMode);
            Assert.Null(selected.WintunDllPath);
            Assert.Equal(["198.51.100.10"], selected.RelayEndpoints.Select(static address => address.ToString()).ToArray());
            Assert.Equal(["203.0.113.0/24"], selected.Capture.IncludedRoutes!.Select(static route => route.ToString()).ToArray());
            Assert.Null(selected.Backend);

            Assert.Equal(WindowsTunHostState.Stopped, host.Status.State);
            Assert.NotNull(host.Status.TransactionId);
            Assert.True(device.Disposed);
            Assert.Empty(backend.State);
            PlatformTunPlan plan = Assert.Single(backend.Plans);
            Assert.Contains(plan.CaptureRoutes, static route => route.Prefix.ToString() == "203.0.113.0/24");
            Assert.Contains(plan.BypassRoutes, static route => route.Prefix.ToString() == "198.51.100.10/32");
            Assert.Equal(Lingran.SplitTun.Protection.ProtectionKind.LocalHost, plan.CapturePlan.Protections.Match(IPAddress.Parse("10.77.0.1"))!.Kind);
            Assert.Contains(plan.BypassRoutes, static route => route.Prefix.ToString() == "10.0.0.0/8");
            Assert.DoesNotContain(plan.BypassRoutes, static route => route.Prefix.ToString() == "203.0.113.0/24");

            using (FilePlatformJournalStore store = FilePlatformJournalStore.Open(stateDirectory))
            {
                PlatformTransactionJournal journal = Assert.Single(await store.LoadAllAsync());
                Assert.Equal(host.Status.TransactionId, journal.TransactionId);
                Assert.Equal("windows-tun", journal.PlatformId);
                Assert.Equal(PlatformTransactionStatus.RolledBack, journal.Status);
                Assert.Empty(await store.LoadIncompleteAsync());
            }
            ClientHostTestData.AssertLoopbackPortAvailable(build.Port);
        }
        finally
        {
            await build.DisposeAsync();
        }
    }

    [Fact]
    public async Task Opt_in_cli_run_reports_apply_failure_and_stops_listener_device_and_journal()
    {
        using var directory = new CliTempDirectory();
        HostBuild build = await ClientHostTestData.CreateHostAsync();
        try
        {
            JsonObject document = CliTestConfig.SingleNode(port: build.Port);
            AddTun(document);
            string path = directory.WriteConfig(document);
            string stateDirectory = directory.FilePath("tun-state");
            var backend = new CliTestPlatformBackend { FailApplyKeyContains = "test:interface" };
            var device = new CliTestTunDevice("ts-tun-test", 1500);
            var runtime = new CliTunRuntime
            {
                ComposeHost = (_, _, _, _, _, _, _) => Task.FromResult<(Lingran.ClientHost.ClientHost? Host, IReadOnlyList<CliDiagnostic> Diagnostics)>((build.Host, [])),
                CreateHost = options => new WindowsTunHost(options with
                {
                    Backend = backend,
                    OpenDevice = _ => device,
                }),
            };
            using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(10));

            CliHarnessResult result = await CliHarness.RunAsync(
                ["run", "--config", path, "--tun-adapter", "ts-tun-test", "--tun-state-dir", stateDirectory],
                cancellation.Token, tunRuntime: runtime);

            Assert.Equal(1, result.ExitCode);
            Assert.Contains("tun: starting adapter=ts-tun-test mode=open-existing", result.StandardOutput);
            Assert.DoesNotContain("tun: ready", result.AllOutput);
            Assert.Contains("error: cli.tun_route_apply_failed", result.StandardError);
            Assert.Contains("run: rejected", result.StandardError);
            Assert.True(backend.FailedApply);
            Assert.True(device.Disposed);
            Assert.Empty(backend.State);
            using (FilePlatformJournalStore store = FilePlatformJournalStore.Open(stateDirectory))
            {
                Assert.Empty(await store.LoadIncompleteAsync());
                PlatformTransactionJournal journal = Assert.Single(await store.LoadAllAsync());
                Assert.Equal(PlatformTransactionStatus.RolledBack, journal.Status);
            }
            ClientHostTestData.AssertLoopbackPortAvailable(build.Port);
        }
        finally
        {
            await build.DisposeAsync();
        }
    }

    [Fact]
    public async Task Opt_in_cli_run_reports_rollback_failed_when_apply_and_compensation_both_fail()
    {
        using var directory = new CliTempDirectory();
        HostBuild build = await ClientHostTestData.CreateHostAsync();
        try
        {
            JsonObject document = CliTestConfig.SingleNode(port: build.Port);
            AddTun(document);
            string path = directory.WriteConfig(document);
            string stateDirectory = directory.FilePath("tun-state");
            var backend = new CliTestPlatformBackend
            {
                FailApplyKeyContains = "test:interface",
                FailRollbackKeyContains = "test:interface",
            };
            var device = new CliTestTunDevice("ts-tun-test", 1500);
            var runtime = new CliTunRuntime
            {
                ComposeHost = (_, _, _, _, _, _, _) => Task.FromResult<(Lingran.ClientHost.ClientHost? Host, IReadOnlyList<CliDiagnostic> Diagnostics)>((build.Host, [])),
                CreateHost = options => new WindowsTunHost(options with
                {
                    Backend = backend,
                    OpenDevice = _ => device,
                }),
            };
            using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(10));

            CliHarnessResult result = await CliHarness.RunAsync(
                ["run", "--config", path, "--tun-adapter", "ts-tun-test", "--tun-state-dir", stateDirectory],
                cancellation.Token, tunRuntime: runtime);

            Assert.Equal(1, result.ExitCode);
            Assert.Contains("tun: starting adapter=ts-tun-test mode=open-existing", result.StandardOutput);
            Assert.DoesNotContain("tun: ready", result.AllOutput);
            Assert.Contains("error: cli.tun_rollback_failed", result.StandardError);
            Assert.Contains("run: rejected", result.StandardError);
            Assert.True(device.Disposed);
            using (FilePlatformJournalStore store = FilePlatformJournalStore.Open(stateDirectory))
            {
                PlatformTransactionJournal journal = Assert.Single(await store.LoadAllAsync());
                Assert.Equal(PlatformTransactionStatus.RollbackFailed, journal.Status);
                Assert.Contains(await store.LoadIncompleteAsync(), item => item.TransactionId == journal.TransactionId && item.Status == PlatformTransactionStatus.RollbackFailed);
            }
            ClientHostTestData.AssertLoopbackPortAvailable(build.Port);
        }
        finally
        {
            await build.DisposeAsync();
        }
    }

    private static void AddTun(JsonObject document)
    {
        document["tun"] = new JsonObject
        {
            ["mode"] = "split",
            ["includeIpv6"] = false,
            ["routes"] = new JsonArray("203.0.113.0/24"),
        };
    }

    private static CliLoadedConfig Load(JsonObject document, bool allowTun)
    {
        CliConfigLoadResult result = CliConfigLoader.Parse(Encoding.UTF8.GetBytes(document.ToJsonString()), allowTun);
        Assert.True(result.IsValid, string.Join(" | ", result.Diagnostics.Select(static diagnostic => diagnostic.Code + " " + diagnostic.Path + ": " + diagnostic.Message)));
        return Assert.IsType<CliLoadedConfig>(result.Config);
    }

    private static CliOptions RunOptions(string? adapter, string? stateDirectory, bool create = false, string? dllPath = null) =>
        new(CliCommandKind.Run, "client.json", null, false, null,
            TunAdapter: adapter, TunCreate: create, TunStateDirectory: stateDirectory, TunWintunDllPath: dllPath);

    private static string Describe(CliTunPreparation preparation) =>
        string.Join(" | ", preparation.Diagnostics.Select(static diagnostic => diagnostic.Code + " " + diagnostic.Path + ": " + diagnostic.Message));

    private static void AssertDiagnostic(CliTunPreparation preparation, string expectedCode)
    {
        Assert.False(preparation.IsValid);
        Assert.Null(preparation.Plan);
        Assert.Contains(preparation.Diagnostics, diagnostic => diagnostic.Code == expectedCode);
    }

    internal sealed class CliTestPlatformBackend : ITunPlatformBackend
    {
        public string PlatformId => "windows-tun";
        public Dictionary<string, string> State { get; } = new(StringComparer.Ordinal);
        public List<PlatformTunPlan> Plans { get; } = [];
        public string? FailApplyKeyContains { get; init; }
        public string? FailRollbackKeyContains { get; init; }
        public bool FailedApply { get; private set; }

        public ValueTask<PlatformChangeSet> PrepareAsync(PlatformTunPlan plan, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Plans.Add(plan);
            return ValueTask.FromResult(new PlatformChangeSet
            {
                Description = "CLI wiring test change for " + plan.Interface.Name,
                Changes = ImmutableArray.Create(new PlatformResourceChange
                {
                    Key = new PlatformResourceKey("test", "interface"),
                    Value = plan.Interface.Name + ":" + plan.Interface.Mtu.ToString(System.Globalization.CultureInfo.InvariantCulture),
                }),
            });
        }

        public ValueTask<string?> ReadAsync(PlatformResourceKey key, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(State.TryGetValue(key.ToString(), out string? value) ? value : null);
        }

        public ValueTask WriteAsync(PlatformResourceKey key, string? value, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (value is not null && FailApplyKeyContains is not null && !FailedApply
                && key.ToString().Contains(FailApplyKeyContains, StringComparison.Ordinal))
            {
                FailedApply = true;
                throw new IOException("Injected TUN route apply failure.");
            }
            if (value is null && FailRollbackKeyContains is not null
                && key.ToString().Contains(FailRollbackKeyContains, StringComparison.Ordinal))
            {
                throw new IOException("Injected TUN rollback failure.");
            }
            if (value is null)
                State.Remove(key.ToString());
            else
                State[key.ToString()] = value;
            return ValueTask.CompletedTask;
        }
    }

    internal sealed class CliTestTunDevice : HostTunDevice
    {
        private readonly Channel<byte[]> _incoming = Channel.CreateUnbounded<byte[]>();
        private int _disposed;

        public CliTestTunDevice(string name, int mtu)
        {
            Name = name;
            Mtu = mtu;
            MaxPacketBytes = mtu + 40;
        }

        public string Name { get; }
        public int Mtu { get; }
        public int MaxPacketBytes { get; }
        public bool Disposed => Volatile.Read(ref _disposed) != 0;

        public async ValueTask<ParsedIpPacket> ReadPacketAsync(CancellationToken cancellationToken = default)
        {
            byte[] packet = await _incoming.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            return IpPacketParser.ParseSingle(packet);
        }

        public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.CompletedTask;
        }

        public ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
                _incoming.Writer.TryComplete();
            return ValueTask.CompletedTask;
        }

        public void Dispose() => DisposeAsync().AsTask().GetAwaiter().GetResult();
    }
}
