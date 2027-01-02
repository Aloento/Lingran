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
using Lingran.Tun.Windows;

namespace Lingran.Cli.Tests;

/// <summary>
/// Exercises the automatic CLI TUN path with the real ClientHost/ProxyTunHost and injected
/// platform/device doubles. No platform TUN adapter, route table or elevation is required or touched.
/// </summary>
public sealed class CliTunTests
{
    [Fact]
    public async Task Help_documents_automatic_tun_and_all_data_plane_protocols()
    {
        CliHarnessResult result = await CliHarness.RunAsync(["run", "--help"]);

        Assert.Equal(0, result.ExitCode);
        Assert.Equal("", result.StandardError);
        Assert.Contains("--tun-adapter <name>", result.StandardOutput);
        Assert.Contains("--tun-state-dir <directory>", result.StandardOutput);
        Assert.Contains("--tun-create", result.StandardOutput);
        Assert.Contains("--tun-wintun-dll <file>", result.StandardOutput);
        Assert.Contains("tun.mode is split or", result.StandardOutput);
        Assert.Contains("TCP, UDP (including DNS sent to UDP/53", result.StandardOutput);
        Assert.Contains("ICMPv4 echo", result.StandardOutput);
        Assert.Contains("ICMPv6 echo", result.StandardOutput);
        Assert.Contains("tun.includeIpv6 defaults to true", result.StandardOutput);
        Assert.Contains("IPv4-only tunnel", result.StandardOutput);
        Assert.DoesNotContain("currently supports IPv4 only", result.StandardOutput);
        Assert.Contains("Linux and macOS", result.StandardOutput);
        Assert.Contains("no direct fallback", result.StandardOutput);
    }

    [Fact]
    public async Task Parser_keeps_tun_options_run_only_and_rejects_bad_shapes()
    {
        string directory = Path.Combine(Path.GetTempPath(), "ts-tun-state");
        var cases = new (string[] Args, string Expected)[]
        {
            (["check-config", "--config", "client.json", "--tun-adapter", "ts-tun0", "--tun-state-dir", directory], "unknown option."),
            (["check-config", "--config", "client.json", "--tun-create"], "unknown option."),
            (["run", "--config", "client.json", "--tun-adapter", "ts-tun0", "--tun-adapter", "other", "--tun-state-dir", directory], "--tun-adapter may be specified only once."),
            (["run", "--config", "client.json", "--tun-adapter", "ts-tun0", "--tun-state-dir", directory, "--tun-create", "--tun-create"], "--tun-create may be specified only once."),
            (["run", "--config", "client.json", "--tun-adapter", "ts-tun0", "--tun-state-dir", directory, "--tun-state-dir", directory], "--tun-state-dir may be specified only once."),
            (["run", "--config", "client.json", "--tun-adapter", "--tun-state-dir", directory], "--tun-adapter requires a non-empty adapter name."),
            (["run", "--config", "client.json", "--tun-state-dir"], "--tun-state-dir requires a non-empty directory path."),
            (["run", "--config", "client.json", "--system-dns", "--tun-state-dir", directory], "--system-dns requires --system-dns-state-dir <directory>."),
        };
        foreach ((string[] args, string expected) in cases)
        {
            CliHarnessResult result = await CliHarness.RunAsync(args);

            Assert.True(result.ExitCode == 2, "Expected usage exit 2 for: " + string.Join(' ', args));
            Assert.Equal("", result.StandardOutput);
            Assert.Contains("error: " + expected, result.StandardError);
            Assert.Contains("Usage:", result.StandardError);
        }

        CliHarnessResult conflict = await CliHarness.RunAsync([
            "run", "--config", "client.json", "--system-dns", "--system-dns-state-dir", directory,
            "--tun-state-dir", directory]);
        Assert.Equal(2, conflict.ExitCode);
        Assert.Contains("--system-dns cannot be combined with --tun-* options.", conflict.StandardError);
    }

    [Fact]
    public async Task Parser_accepts_unpaired_tun_overrides_without_requiring_a_state_dir()
    {
        if (!OperatingSystem.IsWindows())
            return;
        using var directory = new CliTempDirectory();
        string dll = directory.FilePath("wintun.dll");
        string missingConfig = directory.FilePath("missing.json");

        CliHarnessResult result = await CliHarness.RunAsync([
            "run", "--config", missingConfig, "--tun-adapter", "custom", "--tun-create", "--tun-wintun-dll", dll]);

        Assert.Equal(1, result.ExitCode);
        Assert.Contains("client_host.config_file_unreadable", result.StandardError);
        Assert.DoesNotContain("requires --tun-state-dir", result.StandardError);
        Assert.DoesNotContain("Usage:", result.StandardError);
    }

    [Fact]
    public async Task Plain_run_with_disabled_tun_stays_on_socks_and_never_creates_a_tun_host()
    {
        using var directory = new CliTempDirectory();
        HostBuild build = await ClientHostTestData.CreateHostAsync();
        try
        {
            JsonObject document = CliTestConfig.SingleNode(port: build.Port);
            document["tun"] = new JsonObject
            {
                ["mode"] = "disabled",
                ["includeIpv6"] = false,
                ["routes"] = new JsonArray(),
            };
            string path = directory.WriteConfig(document);
            var runtime = new CliTunRuntime
            {
                ComposeHost = (_, _, _, _, _, _, _) => Task.FromResult<(Lingran.ClientHost.ClientHost? Host, IReadOnlyList<CliDiagnostic> Diagnostics)>((build.Host, [])),
                CreateHost = (_, _) => throw new InvalidOperationException("A disabled TUN configuration must not create a TUN host."),
            };
            using var stop = new CancellationTokenSource();
            using var output = new SynchronizedStringWriter();
            using var error = new SynchronizedStringWriter();
            Task<int> runTask = CliCommandLine.RunAsync(
                ["run", "--config", path], output, error, stop.Token, tunRuntime: runtime);
            await WaitForOutputAsync(runTask, output, error, "run: listening on 127.0.0.1:" + build.Port.ToString(System.Globalization.CultureInfo.InvariantCulture), stop);

            stop.Cancel();
            using var shutdown = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            int exitCode = await runTask.WaitAsync(shutdown.Token);
            CliHarnessResult result = new(exitCode, output.ToString(), error.ToString());

            Assert.True(result.ExitCode == 0, "CLI run failed: " + result.AllOutput);
            Assert.Equal("", result.StandardError);
            Assert.Contains("run: starting", result.StandardOutput);
            Assert.DoesNotContain("tun: starting", result.StandardOutput);
            Assert.DoesNotContain("tun: ready", result.StandardOutput);
            Assert.DoesNotContain("tun-data-path:", result.StandardOutput);
            ClientHostTestData.AssertLoopbackPortAvailable(build.Port);
        }
        finally
        {
            await build.DisposeAsync();
        }
    }

    [Fact]
    public void Prepare_maps_cross_platform_configs_and_rejects_unsupported_combinations()
    {
        using var directory = new CliTempDirectory();
        string stateDirectory = directory.FilePath("tun-state");
        string dllPath = directory.FilePath("wintun.dll");

        JsonObject splitDocument = CliTestConfig.SingleNode();
        AddTun(splitDocument);
        CliLoadedConfig splitConfig = Load(splitDocument, allowTun: true);
        CliOptions options = RunOptions("ts-tun0", stateDirectory, create: true, dllPath: dllPath);
        CliTunPreparation split = CliTun.Prepare(options, splitConfig, windows: true);

        Assert.True(split.IsValid, Describe(split));
        Assert.Empty(split.Diagnostics);
        CliTunPlan plan = Assert.IsType<CliTunPlan>(split.Plan);
        Assert.Equal("ts-tun0", plan.InterfaceName);
        Assert.True(plan.CreateAdapter);
        Assert.Equal(stateDirectory, plan.StateDirectory);
        Assert.Equal(dllPath, plan.WintunDllPath);
        Assert.True(plan.IncludeIpv6);
        Assert.Equal(TunMode.Split, plan.Mode);
        Assert.Equal(["203.0.113.0/24"], plan.Capture.IncludedRoutes!.Select(static route => route.ToString()).ToArray());

        JsonObject fullDocument = CliTestConfig.SingleNode();
        fullDocument["tun"] = new JsonObject
        {
            ["mode"] = "full",
            ["includeIpv6"] = false,
            ["routes"] = new JsonArray(),
        };
        CliTunPreparation full = CliTun.Prepare(RunOptions(adapter: null, stateDirectory: null), Load(fullDocument, allowTun: true), windows: true);
        Assert.True(full.IsValid, Describe(full));
        Assert.Equal(CliTun.DefaultAdapterName, full.Plan!.InterfaceName);
        Assert.Equal(TunMode.Full, full.Plan.Mode);
        Assert.False(full.Plan.IncludeIpv6);
        Assert.Equal(CliTun.DefaultStateDirectory(), full.Plan.StateDirectory);
        Assert.True(CliTun.IsValidStateDirectory(full.Plan.StateDirectory));
        Assert.Equal("full", full.Plan.Capture.Mode == Lingran.SplitTun.Routing.CaptureMode.FullTunnel ? "full" : "unexpected");
        Assert.True(full.Plan.BypassLan);
        Assert.Equal(1400, full.Plan.Mtu);

        JsonObject lanOptInDocument = CliTestConfig.SingleNode();
        lanOptInDocument["tun"] = new JsonObject
        {
            ["mode"] = "full",
            ["includeIpv6"] = false,
            ["bypassLan"] = false,
            ["mtu"] = 1300,
        };
        CliTunPreparation lanOptIn = CliTun.Prepare(RunOptions(adapter: null, stateDirectory: null), Load(lanOptInDocument, allowTun: true), windows: true);
        Assert.True(lanOptIn.IsValid, Describe(lanOptIn));
        Assert.False(lanOptIn.Plan!.BypassLan);
        Assert.Equal(1300, lanOptIn.Plan.Mtu);
        string tunLine = CliTun.DataPlaneLine(lanOptIn.Plan);
        Assert.Contains("mtu=1300", tunLine);
        Assert.Contains("LAN capture opted in", tunLine);
        Assert.Contains("mtu=1400", CliTun.DataPlaneLine(full.Plan));
        Assert.Contains("LAN-bypass", CliTun.DataPlaneLine(full.Plan));

        CliTunPreparation unix = CliTun.Prepare(RunOptions(adapter: null, stateDirectory: stateDirectory), splitConfig, windows: false);
        Assert.True(unix.IsValid, Describe(unix));
        Assert.Null(unix.Plan!.InterfaceName);
        Assert.False(unix.Plan.CreateAdapter);
        Assert.Null(unix.Plan.WintunDllPath);
        Assert.Equal(stateDirectory, unix.Plan.StateDirectory);
        Assert.True(unix.Plan.IncludeIpv6);
        Assert.Equal(["203.0.113.0/24"], unix.Plan.Capture.IncludedRoutes!.Select(static route => route.ToString()).ToArray());

        AssertDiagnostic(CliTun.Prepare(options, splitConfig, windows: false), CliTun.UnsupportedPlatformCode);
        AssertDiagnostic(CliTun.Prepare(RunOptions(null, stateDirectory, create: true), splitConfig, windows: false), CliTun.UnsupportedPlatformCode);
        AssertDiagnostic(CliTun.Prepare(RunOptions(null, stateDirectory, dllPath: dllPath), splitConfig, windows: false), CliTun.UnsupportedPlatformCode);

        JsonObject ipv6Document = CliTestConfig.SingleNode();
        ipv6Document["tun"] = new JsonObject
        {
            ["mode"] = "split",
            ["includeIpv6"] = true,
            ["routes"] = new JsonArray("203.0.113.0/24", "fd00::/8"),
        };
        CliLoadedConfig ipv6Config = Load(ipv6Document, allowTun: true);
        CliTunPreparation ipv6 = CliTun.Prepare(options, ipv6Config, windows: true);
        Assert.True(ipv6.IsValid, Describe(ipv6));
        Assert.True(ipv6.Plan!.IncludeIpv6);
        Assert.Equal(["203.0.113.0/24", "fd00::/8"], ipv6.Plan.Capture.IncludedRoutes!.Select(static route => route.ToString()).ToArray());
        CliTunPreparation ipv6Unix = CliTun.Prepare(RunOptions(null, stateDirectory), ipv6Config, windows: false);
        Assert.True(ipv6Unix.IsValid, Describe(ipv6Unix));
        Assert.True(ipv6Unix.Plan!.IncludeIpv6);

        AssertDiagnostic(CliTun.Prepare(options, splitConfig with { SystemProxyEnabled = true }, windows: true), CliTun.SystemProxyUnsupportedCode);
        JsonObject dnsDocument = CliTestConfig.WithLoopbackUdpDns(CliTestConfig.SingleNode(), 53530);
        AddTun(dnsDocument);
        AssertDiagnostic(CliTun.Prepare(options, Load(dnsDocument, allowTun: true), windows: true), CliTun.DnsUnsupportedCode);
        AssertDiagnostic(CliTun.Prepare(options with { RuleSetStorePath = directory.FilePath("rules") }, splitConfig, windows: true), CliTun.RuleSetUnsupportedCode);

        CliLoadedConfig ipv6RouteWithoutIpv6 = splitConfig with
        {
            Tun = new TunConfig
            {
                Mode = TunMode.Split,
                IncludeIpv6 = false,
                Routes = ImmutableArray.Create("fd00::/8"),
            },
        };
        AssertDiagnostic(CliTun.Prepare(options, ipv6RouteWithoutIpv6, windows: true), CliTun.RouteInvalidCode);

        JsonObject disabledDocument = CliTestConfig.SingleNode();
        CliLoadedConfig disabledConfig = Load(disabledDocument, allowTun: true);
        CliTunPreparation notConfigured = CliTun.Prepare(options, disabledConfig, windows: true);
        Assert.False(notConfigured.IsValid);
        AssertDiagnostic(notConfigured, CliTun.ConfigRequiredCode);
        CliTunPreparation plain = CliTun.Prepare(RunOptions(null, null), disabledConfig, windows: true);
        Assert.True(plain.IsValid, Describe(plain));
        Assert.Null(plain.Plan);

        AssertDiagnostic(CliTun.Prepare(RunOptions("bad|adapter", stateDirectory), splitConfig, windows: true), CliTun.InvalidOptionsCode);
        AssertDiagnostic(CliTun.Prepare(RunOptions("bad adapter", stateDirectory), splitConfig, windows: true), CliTun.InvalidOptionsCode);
        AssertDiagnostic(CliTun.Prepare(RunOptions("ts-tun0", stateDirectory, dllPath: "relative.dll"), splitConfig, windows: true), CliTun.InvalidOptionsCode);
        AssertDiagnostic(CliTun.Prepare(RunOptions("ts-tun0", "relative-state"), splitConfig, windows: true), CliTun.InvalidStateDirectoryCode);
        AssertDiagnostic(CliTun.Prepare(RunOptions("ts-tun0", Path.GetPathRoot(stateDirectory)!), splitConfig, windows: true), CliTun.InvalidStateDirectoryCode);

        CliConfigLoadResult plainLoad = CliConfigLoader.Parse(Encoding.UTF8.GetBytes(splitDocument.ToJsonString()), allowTun: false);
        Assert.False(plainLoad.IsValid);
        Assert.Contains(plainLoad.Diagnostics, static diagnostic => diagnostic.Path == "$.tun");
        Assert.True(Load(splitDocument, allowTun: true).Tun is not null);
    }

    [Fact]
    public async Task Check_config_validates_tun_with_ipv6_without_opening_a_device_or_state_directory()
    {
        using var directory = new CliTempDirectory();
        JsonObject document = CliTestConfig.SingleNode();
        document["tun"] = new JsonObject
        {
            ["mode"] = "split",
            ["routes"] = new JsonArray("203.0.113.0/24", "fd00::/8"),
        };
        string path = directory.WriteConfig(document);
        string defaultStateDirectory = CliTun.DefaultStateDirectory();
        bool existedBefore = Directory.Exists(defaultStateDirectory);

        CliHarnessResult result = await CliHarness.RunAsync(["check-config", "--config", path]);

        Assert.Equal(0, result.ExitCode);
        Assert.Equal("", result.StandardError);
        Assert.Contains("check-config: accepted", result.StandardOutput);
        Assert.Contains($"tun: configured mode=split adapter={(OperatingSystem.IsWindows() ? CliTun.DefaultAdapterName : "platform-default")} capture=2 route(s) IPv6=enabled mtu=1400 bypass-lan=true state-dir={defaultStateDirectory}", result.StandardOutput);
        Assert.Contains("tun-data-path: TCP, UDP, DNS(UDP/53), ICMPv4 echo, ICMPv6 echo; mode=split; IPv6=enabled; mtu=1400; LAN-bypass (RFC1918/CGNAT/ULA excluded); all captured flows via ClientHost carriers (StreamCore, FastTCP, TLS-TCP), no direct fallback", result.StandardOutput);
        Assert.Equal(existedBefore, Directory.Exists(defaultStateDirectory));
    }

    [Fact]
    public async Task Check_config_rejects_tun_with_custom_dns_before_creating_dns_or_tun_io()
    {
        using var directory = new CliTempDirectory();
        JsonObject document = CliTestConfig.WithLoopbackUdpDns(CliTestConfig.SingleNode(), 53530);
        AddTun(document);
        string path = directory.WriteConfig(document);

        CliHarnessResult result = await CliHarness.RunAsync(["check-config", "--config", path]);

        Assert.Equal(1, result.ExitCode);
        Assert.Equal("", result.StandardOutput);
        Assert.Contains("error: cli.tun_dns_unsupported [$.dns]:", result.StandardError);
        Assert.Contains("UDP/53", result.StandardError);
        Assert.Contains("check-config: rejected", result.StandardError);
    }

    [Fact]
    public async Task Auto_enabled_cli_run_wires_ProxyTunHost_and_cleans_up_journal_listener_and_device()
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
            ProxyTunHostOptions? createdOptions = null;
            ProxyTunHost? createdHost = null;
            Lingran.ClientHost.ClientHost? composedHost = null;
            var runtime = new CliTunRuntime
            {
                ComposeHost = (_, _, _, _, _, _, _) => Task.FromResult<(Lingran.ClientHost.ClientHost? Host, IReadOnlyList<CliDiagnostic> Diagnostics)>((build.Host, [])),
                CreateHost = (clientHost, options) =>
                {
                    composedHost = clientHost;
                    createdOptions = options;
                    createdHost = new ProxyTunHost(clientHost, options with
                    {
                        Backend = backend,
                        OpenDevice = _ => device,
                        TcpOptions = new VpnHoodTcpTerminatorOptions { HandlerTimeout = TimeSpan.FromSeconds(5) },
                    });
                    return createdHost;
                },
            };
            using var stop = new CancellationTokenSource();
            using var output = new SynchronizedStringWriter();
            using var error = new SynchronizedStringWriter();
            Task<int> runTask = CliCommandLine.RunAsync(
                ["run", "--config", path, "--tun-state-dir", stateDirectory],
                output, error, stop.Token, tunRuntime: runtime);
            await WaitForOutputAsync(runTask, output, error, "tun: ready adapter=ts-tun-test mtu=1400", stop);

            stop.Cancel();
            using var shutdown = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            int exitCode = await runTask.WaitAsync(shutdown.Token);
            CliHarnessResult result = new(exitCode, output.ToString(), error.ToString());

            Assert.True(result.ExitCode == 0, "CLI run failed: " + result.AllOutput);
            Assert.Equal("", result.StandardError);
            Assert.Contains("run: starting", result.StandardOutput);
            Assert.Contains($"run: listening on 127.0.0.1:{build.Port}", result.StandardOutput);
            Assert.Contains("carrier: StreamCore", result.StandardOutput);
            Assert.Contains("exit: edge-a state=Connected carrier=StreamCore", result.StandardOutput);
            string expectedAdapter = OperatingSystem.IsWindows() ? CliTun.DefaultAdapterName : "platform-default";
            Assert.Contains($"tun: starting adapter={expectedAdapter} mode=split adapter-mode=open-existing IPv6=enabled", result.StandardOutput);
            Assert.Contains("tun: ready adapter=ts-tun-test mtu=1400", result.StandardOutput);
            Assert.Contains("mode=split IPv6=enabled bypass-lan=true transaction=", result.StandardOutput);
            Assert.Contains("tun-data-path: TCP, UDP, DNS(UDP/53), ICMPv4 echo, ICMPv6 echo; mode=split; IPv6=enabled; mtu=1400; LAN-bypass (RFC1918/CGNAT/ULA excluded); all captured flows via ClientHost carriers (StreamCore, FastTCP, TLS-TCP), no direct fallback", result.StandardOutput);
            Assert.Contains("run: stopping", result.StandardOutput);
            Assert.Contains("run: stopped", result.StandardOutput);

            ProxyTunHostOptions selected = Assert.IsType<ProxyTunHostOptions>(createdOptions);
            ProxyTunHost host = Assert.IsType<ProxyTunHost>(createdHost);
            Assert.Same(build.Host, composedHost);
            Assert.Equal(OperatingSystem.IsWindows() ? CliTun.DefaultAdapterName : null, selected.InterfaceName);
            Assert.Equal(WindowsTunAdapterMode.OpenExisting, selected.AdapterMode);
            Assert.Null(selected.WintunDllPath);
            Assert.Equal(stateDirectory, selected.StateDirectory);
            Assert.Null(selected.Backend);
            Assert.Null(selected.JournalStore);
            Assert.Null(selected.OpenTcpFlow);
            Assert.Null(selected.OpenUdpFlow);
            Assert.Null(selected.OpenIcmpFlow);
            Assert.True(selected.EnableIpv6);
            Assert.Equal(["198.51.100.10"], selected.RelayEndpoints.Select(static address => address.ToString()).ToArray());
            Assert.Equal(["203.0.113.0/24"], selected.Capture.IncludedRoutes!.Select(static route => route.ToString()).ToArray());

            Assert.Equal(ProxyTunHostState.Stopped, host.Status.State);
            Assert.NotNull(host.Status.TransactionId);
            Assert.True(device.Disposed);
            Assert.Empty(backend.State);
            PlatformTunPlan plan = Assert.Single(backend.Plans);
            Assert.Contains(plan.CaptureRoutes, static route => route.Prefix.ToString() == "203.0.113.0/24");
            Assert.NotNull(plan.Interface.IPv6Address);
            Assert.Contains(plan.BypassRoutes, static route => route.Prefix.ToString() == "198.51.100.10/32");
            Assert.Equal(Lingran.SplitTun.Protection.ProtectionKind.LocalHost, plan.CapturePlan.Protections.Match(IPAddress.Parse("10.77.0.1"))!.Kind);
            Assert.Contains(plan.BypassRoutes, static route => route.Prefix.ToString() == "10.0.0.0/8");
            Assert.DoesNotContain(plan.BypassRoutes, static route => route.Prefix.ToString() == "203.0.113.0/24");

            using (FilePlatformJournalStore store = FilePlatformJournalStore.Open(stateDirectory))
            {
                PlatformTransactionJournal journal = Assert.Single(await store.LoadAllAsync());
                Assert.Equal(host.Status.TransactionId, journal.TransactionId);
                Assert.Equal(backend.PlatformId, journal.PlatformId);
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
    public async Task Auto_enabled_cli_run_forwards_windows_overrides_and_full_ipv4_capture()
    {
        using var directory = new CliTempDirectory();
        HostBuild build = await ClientHostTestData.CreateHostAsync();
        try
        {
            JsonObject document = CliTestConfig.SingleNode(port: build.Port);
            document["tun"] = new JsonObject
            {
                ["mode"] = "full",
                ["includeIpv6"] = false,
                ["routes"] = new JsonArray(),
            };
            string path = directory.WriteConfig(document);
            string stateDirectory = directory.FilePath("tun-state");
            string dllPath = directory.FilePath("wintun.dll");
            var backend = new CliTestPlatformBackend();
            var device = new CliTestTunDevice("ts-tun-full", 1400);
            ProxyTunHostOptions? createdOptions = null;
            var runtime = new CliTunRuntime
            {
                ComposeHost = (_, _, _, _, _, _, _) => Task.FromResult<(Lingran.ClientHost.ClientHost? Host, IReadOnlyList<CliDiagnostic> Diagnostics)>((build.Host, [])),
                CreateHost = (clientHost, options) =>
                {
                    createdOptions = options;
                    return new ProxyTunHost(clientHost, options with
                    {
                        Backend = backend,
                        OpenDevice = _ => device,
                        TcpOptions = new VpnHoodTcpTerminatorOptions { HandlerTimeout = TimeSpan.FromSeconds(5) },
                    });
                },
            };
            List<string> args = ["run", "--config", path, "--tun-state-dir", stateDirectory];
            if (OperatingSystem.IsWindows())
                args.AddRange(["--tun-adapter", "ts-tun-full", "--tun-create", "--tun-wintun-dll", dllPath]);
            using var stop = new CancellationTokenSource();
            using var output = new SynchronizedStringWriter();
            using var error = new SynchronizedStringWriter();
            Task<int> runTask = CliCommandLine.RunAsync(args.ToArray(), output, error, stop.Token, tunRuntime: runtime);
            await WaitForOutputAsync(runTask, output, error, "tun: ready adapter=ts-tun-full mtu=1400", stop);

            stop.Cancel();
            using var shutdown = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            int exitCode = await runTask.WaitAsync(shutdown.Token);
            CliHarnessResult result = new(exitCode, output.ToString(), error.ToString());

            Assert.True(result.ExitCode == 0, "CLI run failed: " + result.AllOutput);
            Assert.Equal("", result.StandardError);
            ProxyTunHostOptions selected = Assert.IsType<ProxyTunHostOptions>(createdOptions);
            if (OperatingSystem.IsWindows())
            {
                Assert.Equal("ts-tun-full", selected.InterfaceName);
                Assert.Equal(WindowsTunAdapterMode.Create, selected.AdapterMode);
                Assert.Equal(dllPath, selected.WintunDllPath);
                Assert.Contains("tun: starting adapter=ts-tun-full mode=full adapter-mode=create IPv6=disabled", result.StandardOutput);
            }
            else
            {
                Assert.Null(selected.InterfaceName);
                Assert.Equal(WindowsTunAdapterMode.OpenExisting, selected.AdapterMode);
                Assert.Null(selected.WintunDllPath);
                Assert.Contains("tun: starting adapter=platform-default mode=full adapter-mode=open-existing IPv6=disabled", result.StandardOutput);
            }
            Assert.Equal(Lingran.SplitTun.Routing.CaptureMode.FullTunnel, selected.Capture.Mode);
            Assert.True(device.Disposed);
            Assert.Empty(backend.State);
            Assert.Contains("mode=full IPv6=disabled", result.StandardOutput);
            Assert.Contains("mode=full; IPv6=disabled;", result.StandardOutput);
        }
        finally
        {
            await build.DisposeAsync();
        }
    }

    [Fact]
    public async Task Cli_run_reports_apply_failure_and_cleans_up_listener_device_and_journal()
    {
        using var directory = new CliTempDirectory();
        HostBuild build = await ClientHostTestData.CreateHostAsync();
        try
        {
            JsonObject document = CliTestConfig.SingleNode(port: build.Port);
            AddTun(document);
            string path = directory.WriteConfig(document);
            string stateDirectory = directory.FilePath("tun-state");
            var backend = new CliTestPlatformBackend { FailApplyKeyContains = "test.route.capture" };
            var device = new CliTestTunDevice("ts-tun-test", 1500);
            var runtime = new CliTunRuntime
            {
                ComposeHost = (_, _, _, _, _, _, _) => Task.FromResult<(Lingran.ClientHost.ClientHost? Host, IReadOnlyList<CliDiagnostic> Diagnostics)>((build.Host, [])),
                CreateHost = (clientHost, options) => new ProxyTunHost(clientHost, options with
                {
                    Backend = backend,
                    OpenDevice = _ => device,
                }),
            };
            using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(30));

            CliHarnessResult result = await CliHarness.RunAsync(
                ["run", "--config", path, "--tun-state-dir", stateDirectory],
                cancellation.Token, tunRuntime: runtime);

            Assert.Equal(1, result.ExitCode);
            Assert.Contains("tun: starting adapter=", result.StandardOutput);
            Assert.Contains("mode=split", result.StandardOutput);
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
    public async Task Cli_run_reports_rollback_failed_when_apply_and_compensation_both_fail()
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
                FailApplyKeyContains = "test.route.capture",
                FailRollbackKeyContains = "test.route.capture",
            };
            var device = new CliTestTunDevice("ts-tun-test", 1500);
            var runtime = new CliTunRuntime
            {
                ComposeHost = (_, _, _, _, _, _, _) => Task.FromResult<(Lingran.ClientHost.ClientHost? Host, IReadOnlyList<CliDiagnostic> Diagnostics)>((build.Host, [])),
                CreateHost = (clientHost, options) => new ProxyTunHost(clientHost, options with
                {
                    Backend = backend,
                    OpenDevice = _ => device,
                }),
            };
            using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(30));

            CliHarnessResult result = await CliHarness.RunAsync(
                ["run", "--config", path, "--tun-state-dir", stateDirectory],
                cancellation.Token, tunRuntime: runtime);

            Assert.Equal(1, result.ExitCode);
            Assert.Contains("tun: starting adapter=", result.StandardOutput);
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

    [Fact]
    public async Task Cli_run_reports_device_open_failure_before_touching_routes_and_stops_listener()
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
            var runtime = new CliTunRuntime
            {
                ComposeHost = (_, _, _, _, _, _, _) => Task.FromResult<(Lingran.ClientHost.ClientHost? Host, IReadOnlyList<CliDiagnostic> Diagnostics)>((build.Host, [])),
                CreateHost = (clientHost, options) => new ProxyTunHost(clientHost, options with
                {
                    Backend = backend,
                    OpenDevice = _ => throw new IOException("Injected device open failure."),
                }),
            };
            using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(30));

            CliHarnessResult result = await CliHarness.RunAsync(
                ["run", "--config", path, "--tun-state-dir", stateDirectory],
                cancellation.Token, tunRuntime: runtime);

            Assert.Equal(1, result.ExitCode);
            Assert.DoesNotContain("tun: ready", result.AllOutput);
            Assert.Contains("error: cli.tun_device_open_failed", result.StandardError);
            Assert.Contains("run: rejected", result.StandardError);
            Assert.Empty(backend.Plans);
            Assert.Empty(backend.State);
            ClientHostTestData.AssertLoopbackPortAvailable(build.Port);
        }
        finally
        {
            await build.DisposeAsync();
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Prepare_defaults_ipv6_on_and_honors_explicit_false_on_every_platform(bool windows)
    {
        using var directory = new CliTempDirectory();
        string stateDirectory = directory.FilePath("tun-state");
        JsonObject defaults = CliTestConfig.SingleNode();
        defaults["tun"] = new JsonObject
        {
            ["mode"] = "split",
            ["routes"] = new JsonArray("203.0.113.0/24", "fd00::/8"),
        };
        CliTunPreparation enabled = CliTun.Prepare(RunOptions(null, stateDirectory), Load(defaults, allowTun: true), windows);
        Assert.True(enabled.IsValid, Describe(enabled));
        Assert.True(enabled.Plan!.IncludeIpv6);
        Assert.Contains(enabled.Plan.Capture.IncludedRoutes!, static route => route.ToString() == "fd00::/8");

        JsonObject disabled = CliTestConfig.SingleNode();
        disabled["tun"] = new JsonObject
        {
            ["mode"] = "split",
            ["includeIpv6"] = false,
            ["routes"] = new JsonArray("203.0.113.0/24"),
        };
        CliTunPreparation ipv4Only = CliTun.Prepare(RunOptions(null, stateDirectory), Load(disabled, allowTun: true), windows);
        Assert.True(ipv4Only.IsValid, Describe(ipv4Only));
        Assert.False(ipv4Only.Plan!.IncludeIpv6);
        Assert.All(ipv4Only.Plan.Capture.IncludedRoutes!, static route => Assert.True(route.IsIPv4));
    }

    [Fact]
    public void Host_failure_formats_the_backend_code_and_message()
    {
        using var error = new StringWriter();

        CliTun.WriteHostFailure(error, new ProxyTunHostException("tun.device_open_failed", "backend detail"));

        string text = error.ToString();
        Assert.Contains("error: cli.tun_device_open_failed []: backend detail", text);
    }

    [Fact]
    public async Task Default_runtime_factory_wires_ProxyTunHost_to_ClientHost_and_exposes_all_three_adapters()
    {
        using var directory = new CliTempDirectory();
        HostBuild build = await ClientHostTestData.CreateHostAsync();
        try
        {
            var backend = new CliTestPlatformBackend();
            var device = new CliTestTunDevice("ts-tun-factory", 1500);
            string stateDirectory = directory.FilePath("factory-state");
            ProxyTunHostOptions options = new()
            {
                InterfaceName = null,
                EnableIpv6 = true,
                Capture = Lingran.SplitTun.Routing.CaptureConfiguration.Split(
                    IpPrefix.Parse("203.0.113.0/24")),
                RelayEndpoints = [IPAddress.Parse("198.51.100.10")],
                StateDirectory = stateDirectory,
                Backend = backend,
                OpenDevice = _ => device,
            };
            ProxyTunHostOptions withExplicitOpener = options with
            {
                OpenTcpFlow = (_, _, _) => throw new InvalidOperationException("The test opener must not be called."),
            };

            Assert.Throws<ArgumentException>(() => CliTunRuntime.Live.CreateHost(build.Host, withExplicitOpener));

            await using ProxyTunHost host = CliTunRuntime.Live.CreateHost(build.Host, options);
            await host.StartAsync();

            Assert.Equal(ProxyTunHostState.Running, host.Status.State);
            Assert.Equal("ts-tun-factory", host.Status.InterfaceName);
            Assert.NotNull(host.Status.TcpAdapter);
            Assert.NotNull(host.Status.Udp);
            Assert.NotNull(host.Status.Icmp);
            Assert.Equal(["203.0.113.0/24"], host.Status.CaptureRoutes.Select(static route => route.ToString()).ToArray());
            PlatformTunPlan plan = Assert.Single(backend.Plans);
            Assert.Equal("ts-tun-factory", plan.Interface.Name);
            Assert.NotNull(plan.Interface.IPv6Address);
            Assert.Contains(plan.CaptureRoutes, static route => route.Prefix.ToString() == "203.0.113.0/24");
            Assert.Contains(plan.BypassRoutes, static route => route.Prefix.ToString() == "198.51.100.10/32");

            await host.StopAsync();
            Assert.Equal(ProxyTunHostState.Stopped, host.Status.State);
            Assert.True(device.Disposed);
            Assert.Empty(backend.State);
        }
        finally
        {
            await build.DisposeAsync();
        }
    }

    private static async Task WaitForOutputAsync(
        Task<int> runTask, SynchronizedStringWriter output, SynchronizedStringWriter error,
        string marker, CancellationTokenSource stop)
    {
        long deadline = Environment.TickCount64 + (long)TimeSpan.FromSeconds(60).TotalMilliseconds;
        while (!runTask.IsCompleted
            && Environment.TickCount64 < deadline
            && !output.ToString().Contains(marker, StringComparison.Ordinal))
        {
            await Task.Delay(10);
        }
        if (output.ToString().Contains(marker, StringComparison.Ordinal))
            return;
        stop.Cancel();
        try
        {
            await runTask.WaitAsync(TimeSpan.FromSeconds(30));
        }
        catch (Exception)
        {
        }
        Assert.Fail("CLI did not report '" + marker + "'. stdout: " + output + " stderr: " + error);
    }

    private static void AddTun(JsonObject document)
    {
        document["tun"] = new JsonObject
        {
            ["mode"] = "split",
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
            var changes = ImmutableArray.CreateBuilder<PlatformResourceChange>();
            changes.Add(Change("test.interface.mtu", plan.Interface.Mtu.ToString(System.Globalization.CultureInfo.InvariantCulture)));
            changes.Add(Change("test.interface.address|ipv4", plan.Interface.IPv4Address + "/32"));
            if (plan.Interface.IPv6Address is { } ipv6)
                changes.Add(Change("test.interface.address|ipv6", ipv6 + "/128"));
            foreach (PlatformRouteRequirement route in plan.BypassRoutes)
                changes.Add(Change("test.route.bypass|" + route.Prefix, "bypass:" + route.Prefix));
            foreach (PlatformRouteRequirement route in plan.CaptureRoutes)
                changes.Add(Change("test.route.capture|" + route.Prefix, "capture:" + route.Prefix));
            return ValueTask.FromResult(new PlatformChangeSet
            {
                Description = "CLI wiring test change for " + plan.Interface.Name,
                Changes = changes.ToImmutable(),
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
            string name = key.ToString();
            if (value is not null && FailApplyKeyContains is not null && !FailedApply
                && name.Contains(FailApplyKeyContains, StringComparison.Ordinal))
            {
                FailedApply = true;
                throw new IOException("Injected TUN route apply failure.");
            }
            if (value is null && FailRollbackKeyContains is not null
                && name.Contains(FailRollbackKeyContains, StringComparison.Ordinal))
            {
                throw new IOException("Injected TUN rollback failure.");
            }
            if (value is null)
                State.Remove(name);
            else
                State[name] = value;
            return ValueTask.CompletedTask;
        }

        private static PlatformResourceChange Change(string name, string value) => new()
        {
            Key = new PlatformResourceKey("test", name),
            Value = value,
        };
    }

    internal sealed class CliTestTunDevice : Lingran.Client.Net.ITunDevice
    {
        private readonly Channel<byte[]> _incoming = Channel.CreateUnbounded<byte[]>();
        private int _disposed;

        public CliTestTunDevice(string name, int mtu)
        {
            InterfaceName = name;
            Mtu = mtu;
        }

        public string? InterfaceName { get; set; }
        public int Mtu { get; }
        public bool Disposed => Volatile.Read(ref _disposed) != 0;

        public void Inject(byte[] packet) => _incoming.Writer.TryWrite(packet);

        public async ValueTask<int> ReadPacketAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            byte[] packet;
            try
            {
                packet = await _incoming.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (ChannelClosedException)
            {
                return 0;
            }
            if (packet.Length > buffer.Length) return -1;
            packet.AsSpan().CopyTo(buffer.Span);
            return packet.Length;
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
