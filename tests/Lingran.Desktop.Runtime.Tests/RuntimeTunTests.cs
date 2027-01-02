using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Lingran.Config;
using Lingran.Desktop.Runtime;
using Lingran.SplitTun.Addressing;
using Lingran.SplitTun.Routing;
using Lingran.Tun.Host;
using Lingran.Tun.Windows;

namespace Lingran.Desktop.Runtime.Tests;

public sealed class RuntimeTunTests
{
    private static JsonObject WithTun(JsonObject tun)
    {
        JsonObject document = RuntimeTestData.SingleNode();
        document["tun"] = tun;
        return document;
    }

    private static JsonObject FullTun() => new()
    {
        ["mode"] = "full",
        ["includeIpv6"] = true,
    };

    private static JsonObject SplitTun(bool includeIpv6 = true) => new()
    {
        ["mode"] = "split",
        ["includeIpv6"] = includeIpv6,
        ["routes"] = new JsonArray("10.0.0.0/8", "2001:db8::/32"),
    };

    private static async Task<DesktopConfigLoadResult> LoadAsync(JsonObject document, DesktopRuntimeLoadOptions? options = null) =>
        await DesktopRuntimeConfigLoader.LoadUtf8Async(Encoding.UTF8.GetBytes(document.ToJsonString()), options ?? RuntimeTestData.ExplicitSecrets(), CancellationToken.None);

    private static ProxyTunHostStatus HostStatus(ProxyTunHostState state, string? iface = "Lingran", string? error = null) =>
        new(state, iface, 1500, null, [], [], null, null, null, null, null, null, error);

    private sealed class FakeTunHost : IDesktopTunHost
    {
        public ProxyTunHostStatus Status { get; set; } = HostStatus(ProxyTunHostState.Running);
        public ProxyTunHostStatus? FinalStatus { get; init; }
        public Exception? StartException { get; init; }
        public Exception? StopException { get; init; }
        public int Starts { get; private set; }
        public int Stops { get; private set; }
        public bool Disposed { get; private set; }

        public Task StartAsync(CancellationToken cancellationToken)
        {
            Starts++;
            return StartException is null ? Task.CompletedTask : Task.FromException(StartException);
        }

        public Task StopAsync()
        {
            Stops++;
            if (StopException is not null)
                return Task.FromException(StopException);
            if (FinalStatus is not null)
                Status = FinalStatus;
            return Task.CompletedTask;
        }

        public ValueTask DisposeAsync()
        {
            Disposed = true;
            return ValueTask.CompletedTask;
        }
    }

    private static IReadOnlyList<IPEndPoint> Relays(params string[] addresses) =>
        addresses.Select(address => new IPEndPoint(IPAddress.Parse(address), 443)).ToArray();

    [Fact]
    public async Task Tun_loads_disabled_by_default_and_enabled_full_or_split_maps_summary_without_opening_a_device()
    {
        DesktopConfigLoadResult defaults = await LoadAsync(RuntimeTestData.SingleNode());
        Assert.True(defaults.IsValid, string.Join(Environment.NewLine, defaults.Diagnostics));
        Assert.Equal(TunMode.Disabled, defaults.Config!.Summary.TunMode);
        Assert.False(defaults.Config.Summary.TunIncludeIpv6);
        Assert.Empty(defaults.Config.Summary.TunRoutes);
        Assert.DoesNotContain(defaults.Diagnostics, item => item.Code.StartsWith("desktop_runtime.tun", StringComparison.Ordinal));

        DesktopConfigLoadResult full = await LoadAsync(WithTun(FullTun()));
        Assert.True(full.IsValid, string.Join(Environment.NewLine, full.Diagnostics));
        Assert.Equal(TunMode.Full, full.Config!.Summary.TunMode);
        Assert.True(full.Config.Summary.TunIncludeIpv6);
        Assert.Empty(full.Config.Summary.TunRoutes);
        Assert.DoesNotContain(full.Diagnostics, item => item.Code.StartsWith("desktop_runtime.tun", StringComparison.Ordinal));

        DesktopConfigLoadResult split = await LoadAsync(WithTun(SplitTun()));
        Assert.True(split.IsValid, string.Join(Environment.NewLine, split.Diagnostics));
        Assert.Equal(TunMode.Split, split.Config!.Summary.TunMode);
        Assert.True(split.Config.Summary.TunIncludeIpv6);
        Assert.Equal(["10.0.0.0/8", "2001:db8::/32"], split.Config.Summary.TunRoutes);
        Assert.True(defaults.Config.Summary.TunBypassLan);
        Assert.Equal(1400, defaults.Config.Summary.TunMtu);
        Assert.True(full.Config.Summary.TunBypassLan);
        Assert.Equal(1400, full.Config.Summary.TunMtu);
    }

    [Fact]
    public async Task Tun_bypass_lan_and_mtu_map_into_summary_and_host_options()
    {
        JsonObject tun = FullTun();
        tun["bypassLan"] = false;
        tun["mtu"] = 1300;
        DesktopConfigLoadResult loaded = await LoadAsync(WithTun(tun));
        Assert.True(loaded.IsValid, string.Join(Environment.NewLine, loaded.Diagnostics));
        Assert.False(loaded.Config!.Summary.TunBypassLan);
        Assert.Equal(1300, loaded.Config.Summary.TunMtu);
        ProxyTunHostOptions options = DesktopTunRuntime.BuildOptions(loaded.Config.Config.Tun, loaded.Config.Options, Relays("198.51.100.10"));
        Assert.False(options.BypassLan);
        Assert.Equal(1300, options.Mtu);

        DesktopConfigLoadResult defaults = await LoadAsync(WithTun(FullTun()));
        ProxyTunHostOptions defaultOptions = DesktopTunRuntime.BuildOptions(defaults.Config!.Config.Tun, defaults.Config.Options, Relays("198.51.100.10"));
        Assert.True(defaultOptions.BypassLan);
        Assert.Equal(1400, defaultOptions.Mtu);
    }

    [Fact]
    public async Task Tun_with_system_dns_takeover_is_rejected_as_a_validation_error()
    {
        DesktopRuntimeLoadOptions options = RuntimeTestData.ExplicitSecrets() with { EnableSystemDns = true };
        DesktopConfigLoadResult loaded = await LoadAsync(WithTun(SplitTun()), options);
        Assert.False(loaded.IsValid);
        Assert.Contains(loaded.Diagnostics, item => item.Code == DesktopTunRuntime.SystemDnsConflictCode);
        Assert.DoesNotContain("1.1.1.1", DesktopTunRuntime.SystemDnsConflictMessage);

        await using var runtime = new DesktopClientRuntime();
        DesktopRuntimeOperationResult result = await runtime.LoadAsync(WithTun(FullTun()).ToJsonString(), options);
        Assert.False(result.Succeeded);
        Assert.Equal(DesktopTunRuntime.SystemDnsConflictCode, result.Error?.Code);
        Assert.Equal(DesktopRuntimeErrorKind.Validation, result.Error?.Kind);
        Assert.Equal(DesktopRuntimeState.Failed, runtime.Snapshot.State);
        Assert.Null(runtime.Snapshot.Configuration);
        Assert.Null(runtime.Snapshot.Tun);
    }

    [Fact]
    public async Task Tun_with_invalid_interface_or_state_directory_fails_load_with_clear_codes()
    {
        DesktopRuntimeLoadOptions badInterface = RuntimeTestData.ExplicitSecrets() with { TunInterface = "bad name" };
        DesktopConfigLoadResult interfaceLoad = await LoadAsync(WithTun(FullTun()), badInterface);
        Assert.False(interfaceLoad.IsValid);
        Assert.Contains(interfaceLoad.Diagnostics, item => item.Code == DesktopTunRuntime.InvalidInterfaceCode);

        DesktopRuntimeLoadOptions relative = RuntimeTestData.ExplicitSecrets() with { TunStateDirectory = "relative/tun-state" };
        DesktopConfigLoadResult relativeLoad = await LoadAsync(WithTun(SplitTun()), relative);
        Assert.False(relativeLoad.IsValid);
        Assert.Contains(relativeLoad.Diagnostics, item => item.Code == DesktopTunRuntime.InvalidStateDirectoryCode);

        string root = Path.GetPathRoot(Path.GetTempPath())!;
        DesktopRuntimeLoadOptions rootOptions = RuntimeTestData.ExplicitSecrets() with { TunStateDirectory = root };
        DesktopConfigLoadResult rootLoad = await LoadAsync(WithTun(FullTun()), rootOptions);
        Assert.False(rootLoad.IsValid);
        Assert.Contains(rootLoad.Diagnostics, item => item.Code == DesktopTunRuntime.InvalidStateDirectoryCode);
    }

    [Fact]
    public async Task Enabled_tun_requests_administrator_privilege_evaluation_without_connecting()
    {
        DesktopConfigLoadResult loaded = await LoadAsync(WithTun(FullTun()));
        Assert.True(loaded.IsValid, string.Join(Environment.NewLine, loaded.Diagnostics));
        DesktopRuntimePrivilegeRequirement requirement = await DesktopRuntimePrivileges.EvaluateAsync(loaded.Config!, CancellationToken.None);
        Assert.True(requirement.Required);
        Assert.Contains("tun", requirement.Reasons);
        Assert.Contains("tun", requirement.Message, StringComparison.Ordinal);

        DesktopConfigLoadResult disabled = await LoadAsync(RuntimeTestData.SingleNode());
        DesktopRuntimePrivilegeRequirement none = await DesktopRuntimePrivileges.EvaluateAsync(disabled.Config!, CancellationToken.None);
        Assert.DoesNotContain("tun", none.Reasons);
    }

    [Fact]
    public async Task Tun_disabled_session_never_creates_a_host_or_requires_relays()
    {
        int factoryCalls = 0;
        var session = new DesktopTunSession(() => [], options =>
        {
            factoryCalls++;
            return new FakeTunHost();
        });

        DesktopTunStart start = await session.StartAsync(new TunConfig(), RuntimeTestData.ExplicitSecrets(), CancellationToken.None);

        Assert.False(start.Active);
        Assert.False(start.Status.Enabled);
        Assert.Equal("disabled", start.Status.Mode);
        Assert.Null(start.Error);
        Assert.Equal(0, factoryCalls);
        Assert.False(session.IsActive);
    }

    [Fact]
    public async Task Tun_without_a_connected_direct_exit_fails_closed_without_creating_a_host()
    {
        int factoryCalls = 0;
        var session = new DesktopTunSession(() => [], options =>
        {
            factoryCalls++;
            return new FakeTunHost();
        });

        DesktopTunStart start = await session.StartAsync(
            new TunConfig { Mode = TunMode.Full, IncludeIpv6 = true }, RuntimeTestData.ExplicitSecrets(), CancellationToken.None);

        Assert.False(start.Active);
        Assert.True(start.Status.Enabled);
        Assert.False(start.Status.Active);
        Assert.Equal("full", start.Status.Mode);
        Assert.Equal("blocked", start.Status.State);
        Assert.Equal(DesktopTunRuntime.RelayUnavailableCode, start.Status.ErrorCode);
        Assert.Equal(DesktopTunRuntime.RelayUnavailableMessage, start.Status.Message);
        Assert.Equal(DesktopTunRuntime.RelayUnavailableCode, start.Error?.Code);
        Assert.Equal(0, factoryCalls);
        Assert.False(session.IsActive);
        Assert.NotNull(session.Status);
        Assert.False(session.Status!.Active);
    }

    [Fact]
    public async Task Tun_full_session_maps_options_and_reports_active_three_protocols_then_stops_and_releases()
    {
        DesktopRuntimeLoadOptions options = RuntimeTestData.ExplicitSecrets() with
        {
            TunInterface = "CustomTun",
            TunStateDirectory = Path.Combine(Path.GetTempPath(), "lingran-tun-tests", "state"),
        };
        ProxyTunHostOptions? captured = null;
        FakeTunHost host = new();
        var session = new DesktopTunSession(
            () => Relays("203.0.113.10", "203.0.113.10", "2001:db8::5"),
            value =>
            {
                captured = value;
                return host;
            });

        DesktopTunStart start = await session.StartAsync(
            new TunConfig { Mode = TunMode.Full, IncludeIpv6 = true }, options, CancellationToken.None);

        Assert.True(start.Active);
        Assert.Null(start.Error);
        Assert.NotNull(captured);
        Assert.Equal("CustomTun", captured!.InterfaceName);
        Assert.True(captured.EnableIpv6);
        Assert.Equal(CaptureMode.FullTunnel, captured.Capture.Mode);
        Assert.Equal(DesktopTunRuntime.ResolveStateDirectory(options), captured.StateDirectory);
        Assert.Equal(options.TunStateDirectory, captured.StateDirectory);
        Assert.Equal(
            [IPAddress.Parse("203.0.113.10"), IPAddress.Parse("2001:db8::5")],
            captured.RelayEndpoints);
        Assert.Equal(OperatingSystem.IsWindows() ? WindowsTunAdapterMode.Create : WindowsTunAdapterMode.OpenExisting, captured.AdapterMode);
        Assert.Equal(1, host.Starts);
        Assert.True(session.IsActive);
        Assert.Same(start.Status, session.Status);
        Assert.Equal("running", start.Status.State);
        Assert.Equal("full", start.Status.Mode);
        Assert.Equal("Lingran", start.Status.InterfaceName);
        Assert.True(start.Status.IncludeIpv6);
        Assert.True(start.Status.Tcp);
        Assert.True(start.Status.Udp);
        Assert.True(start.Status.Icmp);
        Assert.False(session.RelaysChanged());

        DesktopTunStart stop = await session.StopAsync();

        Assert.False(stop.Active);
        Assert.Null(stop.Error);
        Assert.Equal("stopped", stop.Status.State);
        Assert.False(stop.Status.Active);
        Assert.Equal("full", stop.Status.Mode);
        Assert.True(stop.Status.Tcp && stop.Status.Udp && stop.Status.Icmp);
        Assert.Equal(1, host.Stops);
        Assert.True(host.Disposed);
        Assert.False(session.IsActive);
        Assert.False(session.RelaysChanged());

        DesktopTunStart secondStop = await session.StopAsync();
        Assert.False(secondStop.Active);
        Assert.Equal(1, host.Stops);
    }

    [Fact]
    public async Task Tun_split_session_maps_routes_and_honours_ipv4_only_choice()
    {
        ProxyTunHostOptions? captured = null;
        var session = new DesktopTunSession(
            () => Relays("203.0.113.10"),
            value =>
            {
                captured = value;
                return new FakeTunHost();
            });

        DesktopTunStart start = await session.StartAsync(
            new TunConfig { Mode = TunMode.Split, IncludeIpv6 = false, Routes = ["10.0.0.0/8", "192.168.1.0/24"] },
            RuntimeTestData.ExplicitSecrets(), CancellationToken.None);

        Assert.True(start.Active);
        Assert.NotNull(captured);
        Assert.False(captured!.EnableIpv6);
        Assert.Equal(CaptureMode.SplitTunnel, captured.Capture.Mode);
        Assert.Equal(
            [IpPrefix.Parse("10.0.0.0/8"), IpPrefix.Parse("192.168.1.0/24")],
            captured.Capture.IncludedRoutes);
        string expectedState = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Lingran", "tun");
        Assert.Equal(expectedState, captured.StateDirectory);
        Assert.Equal("split", start.Status.Mode);
        Assert.False(start.Status.IncludeIpv6);
        Assert.True(start.Status.Tcp && start.Status.Udp && start.Status.Icmp);
        Assert.Null(captured.InterfaceName);
    }

    [Fact]
    public async Task Tun_session_detects_relay_changes_and_tears_down_when_a_started_host_is_not_running()
    {
        string[] current = ["203.0.113.10"];
        var hosts = new List<FakeTunHost>();
        var session = new DesktopTunSession(
            () => Relays(current),
            _ =>
            {
                var host = new FakeTunHost();
                hosts.Add(host);
                return host;
            });

        DesktopTunStart start = await session.StartAsync(
            new TunConfig { Mode = TunMode.Full }, RuntimeTestData.ExplicitSecrets(), CancellationToken.None);
        Assert.True(start.Active);
        Assert.False(session.RelaysChanged());
        current = ["203.0.113.11"];
        Assert.True(session.RelaysChanged());
        await session.StopAsync();
        Assert.True(hosts[0].Disposed);

        FakeTunHost broken = new() { Status = HostStatus(ProxyTunHostState.Faulted, null, "tun.ipv6_unsupported") };
        var failing = new DesktopTunSession(() => Relays("203.0.113.10"), _ => broken);
        DesktopTunStart failed = await failing.StartAsync(
            new TunConfig { Mode = TunMode.Full, IncludeIpv6 = true }, RuntimeTestData.ExplicitSecrets(), CancellationToken.None);
        Assert.False(failed.Active);
        Assert.Equal("faulted", failed.Status.State);
        Assert.Equal("tun.ipv6_unsupported", failed.Status.ErrorCode);
        Assert.Contains("does not support IPv6", failed.Status.Message);
        Assert.Equal("tun.ipv6_unsupported", failed.Error?.Code);
        Assert.True(broken.Disposed);
        Assert.False(failing.IsActive);
    }

    [Fact]
    public async Task Tun_start_failures_are_typed_and_release_the_host()
    {
        FakeTunHost routeFailure = new() { StartException = new ProxyTunHostException("tun.route_apply_failed", "Routes were not applied.") };
        var routeSession = new DesktopTunSession(() => Relays("203.0.113.10"), _ => routeFailure);
        DesktopTunStart route = await routeSession.StartAsync(
            new TunConfig { Mode = TunMode.Full }, RuntimeTestData.ExplicitSecrets(), CancellationToken.None);
        Assert.False(route.Active);
        Assert.Equal("tun.route_apply_failed", route.Status.ErrorCode);
        Assert.Equal("faulted", route.Status.State);
        Assert.Equal("Routes were not applied.", route.Status.Message);
        Assert.True(routeFailure.Disposed);
        Assert.False(routeSession.IsActive);

        FakeTunHost boom = new() { StartException = new InvalidOperationException("boom") };
        var genericSession = new DesktopTunSession(() => Relays("203.0.113.10"), _ => boom);
        DesktopTunStart generic = await genericSession.StartAsync(
            new TunConfig { Mode = TunMode.Split, Routes = ["10.0.0.0/8"] }, RuntimeTestData.ExplicitSecrets(), CancellationToken.None);
        Assert.False(generic.Active);
        Assert.Equal("tun.start_failed", generic.Status.ErrorCode);
        Assert.Contains("Administrator/root", generic.Status.Message);
        Assert.True(boom.Disposed);
    }

    [Fact]
    public async Task Tun_stop_reports_faulted_state_when_rollback_failed()
    {
        FakeTunHost host = new() { FinalStatus = HostStatus(ProxyTunHostState.Faulted, "Lingran", "tun.rollback_failed") };
        var session = new DesktopTunSession(() => Relays("203.0.113.10"), _ => host);
        Assert.True((await session.StartAsync(
            new TunConfig { Mode = TunMode.Full }, RuntimeTestData.ExplicitSecrets(), CancellationToken.None)).Active);

        DesktopTunStart stop = await session.StopAsync();

        Assert.False(stop.Active);
        Assert.Equal("faulted", stop.Status.State);
        Assert.Equal("tun.rollback_failed", stop.Status.ErrorCode);
        Assert.Contains("recovery journal", stop.Status.Message);
        Assert.Equal("tun.rollback_failed", stop.Error?.Code);
        Assert.True(host.Disposed);
    }

    [Fact]
    public async Task Tun_session_rejects_a_second_start_while_active()
    {
        var session = new DesktopTunSession(() => Relays("203.0.113.10"), _ => new FakeTunHost());
        Assert.True((await session.StartAsync(
            new TunConfig { Mode = TunMode.Full }, RuntimeTestData.ExplicitSecrets(), CancellationToken.None)).Active);
        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await session.StartAsync(new TunConfig { Mode = TunMode.Full }, RuntimeTestData.ExplicitSecrets(), CancellationToken.None));
        await session.StopAsync();
    }

    [Fact]
    public async Task Tun_windows_creation_failure_retries_an_existing_wintun_adapter()
    {
        if (!OperatingSystem.IsWindows())
            return;
        var captured = new List<ProxyTunHostOptions>();
        FakeTunHost first = new() { StartException = new ProxyTunHostException("tun.device_open_failed", "No adapter.") };
        FakeTunHost second = new();
        var session = new DesktopTunSession(
            () => Relays("203.0.113.10"),
            options =>
            {
                captured.Add(options);
                return captured.Count == 1 ? first : second;
            });

        DesktopTunStart start = await session.StartAsync(
            new TunConfig { Mode = TunMode.Full }, RuntimeTestData.ExplicitSecrets(), CancellationToken.None);

        Assert.True(start.Active);
        Assert.Equal(2, captured.Count);
        Assert.Equal(WindowsTunAdapterMode.Create, captured[0].AdapterMode);
        Assert.Equal(WindowsTunAdapterMode.OpenExisting, captured[1].AdapterMode);
        Assert.True(first.Disposed);
        Assert.Equal(1, second.Starts);
        await session.StopAsync();
    }
}
