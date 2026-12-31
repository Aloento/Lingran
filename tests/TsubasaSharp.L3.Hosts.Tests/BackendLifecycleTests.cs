using System.Net;
using System.Text.Json;
using TsubasaSharp.L3.Quic;

namespace TsubasaSharp.L3.Hosts.Tests;

public sealed class BackendLifecycleTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "tsl3-gw-" + Guid.NewGuid().ToString("N"));

    public BackendLifecycleTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private sealed record Fixture(string Directory, L3LinuxGatewayOptions Options, FakeKernel Kernel, FakeSysctl Sysctl, FakeConntrack Conntrack, FakePlatformTun Tun, L3LinuxGatewayBackend Backend);

    private static bool IsPerTunKey(string key) => key.Contains(".conf.tsl3s0.", StringComparison.Ordinal);

    private static void ResetPerTunSysctls(FakeSysctl sysctl)
    {
        sysctl.Values["net.ipv4.conf.tsl3s0.rp_filter"] = "1";
        sysctl.Values["net.ipv6.conf.tsl3s0.accept_ra"] = "1";
        sysctl.Values["net.ipv6.conf.tsl3s0.autoconf"] = "1";
        sysctl.Values["net.ipv6.conf.tsl3s0.disable_ipv6"] = "0";
    }

    private Fixture NewFixture(string name = "gw", byte families = L3AddressFamilies.All)
    {
        string dir = Path.Combine(_root, name);
        Directory.CreateDirectory(dir);
        var kernel = new FakeKernel();
        var sysctl = HostTestOptions.CreateSysctl(families);
        sysctl.KeyExists = key => !IsPerTunKey(key) || kernel.TunExists;
        var conntrack = new FakeConntrack();
        var tun = new FakePlatformTun();
        L3LinuxGatewayOptions options = HostTestOptions.Create(dir, families);
        tun.OnDispose = () => kernel.TunExists = false;
        var backend = new L3LinuxGatewayBackend(options, kernel, sysctl, conntrack, _ =>
        {
            kernel.TunExists = true;
            ResetPerTunSysctls(sysctl);
            return tun;
        }, enforceHost: false);
        return new Fixture(dir, options, kernel, sysctl, conntrack, tun, backend);
    }

    private static string Journal(Fixture f) => Path.Combine(f.Directory, f.Options.JournalFileName);

    [Fact]
    public async Task Start_applies_owned_state_then_rollback_removes_only_owned_objects()
    {
        Fixture f = NewFixture();
        await f.Backend.StartAsync();
        Assert.Equal(L3GatewayBackendState.Running, f.Backend.State);
        Assert.True(f.Kernel.TunExists);
        Assert.Equal(1500, f.Kernel.TunMtu);
        Assert.Equal("1", f.Sysctl.Values["net.ipv4.ip_forward"]);
        Assert.Equal("2", f.Sysctl.Values["net.ipv4.conf.tsl3s0.rp_filter"]);
        Assert.Equal("1", f.Sysctl.Values["net.ipv6.conf.all.forwarding"]);
        Assert.Equal("0", f.Sysctl.Values["net.ipv6.conf.tsl3s0.accept_ra"]);
        Assert.Equal("0", f.Sysctl.Values["net.ipv6.conf.tsl3s0.autoconf"]);
        Assert.Contains("tsl3", f.Kernel.Tables);
        Assert.Contains("other", f.Kernel.Tables);
        Assert.Single(f.Kernel.Rules[4]);
        Assert.Single(f.Kernel.Rules[6]);
        Assert.Single(f.Kernel.Routes[4]);
        Assert.Single(f.Kernel.Routes[6]);
        Assert.NotNull(f.Kernel.LastNftScript);
        Assert.Contains("masquerade", f.Kernel.LastNftScript);
        Assert.Equal(["100.64.10.0/24", "fd00:10::/64"], f.Conntrack.Pools);
        Assert.True(File.Exists(Journal(f)));
        L3GatewayJournal journal = L3GatewayJournal.Deserialize(File.ReadAllText(Journal(f)));
        Assert.True(journal.Matches(f.Options));
        Assert.Equal(5, journal.Sysctls.Count);
        Assert.Equal("0", journal.Sysctls.Single(s => s.Key == "net.ipv4.ip_forward").Original);
        Assert.Equal("tsl3s0", f.Backend.TunDevice.Name);
        Assert.Equal(1500, f.Backend.TunDevice.Mtu);
        // Non-owning adapter used by the server must not close the backend's TUN.
        await f.Backend.TunDevice.DisposeAsync();
        Assert.False(f.Tun.Disposed);

        // Lease cleaner clears both addresses and fails closed on an injected cleanup failure.
        var lease = HostTestOptions.Lease();
        Assert.True(await f.Backend.ClearLeaseAsync(lease));
        Assert.Equal(["100.64.10.2", "fd00:10::2"], f.Conntrack.Addresses);
        f.Conntrack.AddressResult = false;
        Assert.False(await f.Backend.ClearLeaseAsync(lease));
        f.Conntrack.AddressResult = true;

        Assert.True(await f.Backend.RollbackAsync());
        Assert.Equal(L3GatewayBackendState.RolledBack, f.Backend.State);
        Assert.True(f.Tun.Disposed);
        Assert.False(File.Exists(Journal(f)));
        Assert.Equal(["other"], f.Kernel.Tables.OrderBy(x => x).ToArray());
        Assert.Empty(f.Kernel.Rules[4]);
        Assert.Empty(f.Kernel.Rules[6]);
        Assert.Empty(f.Kernel.Routes[4]);
        Assert.Empty(f.Kernel.Routes[6]);
        Assert.Equal("0", f.Sysctl.Values["net.ipv4.ip_forward"]);
        Assert.Equal("1", f.Sysctl.Values["net.ipv4.conf.tsl3s0.rp_filter"]);
        Assert.Equal("0", f.Sysctl.Values["net.ipv6.conf.all.forwarding"]);
        Assert.Equal("1", f.Sysctl.Values["net.ipv6.conf.tsl3s0.accept_ra"]);
        Assert.Equal("1", f.Sysctl.Values["net.ipv6.conf.tsl3s0.autoconf"]);
        Assert.Throws<InvalidOperationException>(() => f.Backend.TunDevice);
        Assert.True(await f.Backend.RollbackAsync());
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Apply_failure_rolls_back_clears_journal_and_allows_retry()
    {
        Fixture f = NewFixture();
        f.Kernel.FailWhen = (_, a) => a.Count > 0 && a[0] == "-f";
        await Assert.ThrowsAsync<L3GatewayException>(() => f.Backend.StartAsync().AsTask());
        Assert.Equal(L3GatewayBackendState.RolledBack, f.Backend.State);
        Assert.True(f.Tun.Disposed);
        Assert.False(File.Exists(Journal(f)));
        Assert.Equal(["other"], f.Kernel.Tables.OrderBy(x => x).ToArray());
        Assert.Empty(f.Kernel.Rules[4]);
        Assert.Empty(f.Kernel.Routes[4]);
        Assert.Equal("0", f.Sysctl.Values["net.ipv4.ip_forward"]);
        Assert.Equal("1", f.Sysctl.Values["net.ipv4.conf.tsl3s0.rp_filter"]);
        Assert.Equal("0", f.Sysctl.Values["net.ipv6.conf.all.forwarding"]);

        f.Kernel.FailWhen = null;
        await f.Backend.StartAsync();
        Assert.Equal(L3GatewayBackendState.Running, f.Backend.State);
        Assert.Contains("tsl3", f.Kernel.Tables);
        await f.Backend.DisposeAsync();
        Assert.False(File.Exists(Journal(f)));
        Assert.Equal("0", f.Sysctl.Values["net.ipv4.ip_forward"]);
    }

    [Fact]
    public async Task Failed_rollback_keeps_journal_and_faults_then_retry_succeeds()
    {
        Fixture f = NewFixture();
        await f.Backend.StartAsync();
        f.Kernel.FailWhen = (_, a) => a.Count >= 2 && a[0] == "delete" && a[1] == "table";
        Assert.False(await f.Backend.RollbackAsync());
        Assert.Equal(L3GatewayBackendState.Faulted, f.Backend.State);
        Assert.NotNull(f.Backend.LastError);
        Assert.True(File.Exists(Journal(f)));
        Assert.Contains("tsl3", f.Kernel.Tables);

        f.Kernel.FailWhen = null;
        Assert.True(await f.Backend.RollbackAsync());
        Assert.Equal(L3GatewayBackendState.RolledBack, f.Backend.State);
        Assert.False(File.Exists(Journal(f)));
        Assert.Equal(["other"], f.Kernel.Tables.OrderBy(x => x).ToArray());
        Assert.Equal("0", f.Sysctl.Values["net.ipv4.ip_forward"]);
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Foreign_sysctl_change_blocks_rollback_until_restored()
    {
        Fixture f = NewFixture();
        await f.Backend.StartAsync();
        f.Sysctl.Values["net.ipv4.ip_forward"] = "9";
        Assert.False(await f.Backend.RollbackAsync());
        Assert.Equal(L3GatewayBackendState.Faulted, f.Backend.State);
        Assert.True(File.Exists(Journal(f)));
        Assert.Contains("ip_forward", f.Backend.LastError);
        Assert.Equal("9", f.Sysctl.Values["net.ipv4.ip_forward"]);

        f.Sysctl.Values["net.ipv4.ip_forward"] = "1";
        Assert.True(await f.Backend.RollbackAsync());
        Assert.Equal("0", f.Sysctl.Values["net.ipv4.ip_forward"]);
        Assert.False(File.Exists(Journal(f)));
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Startup_conntrack_failure_fails_closed_and_rolls_back()
    {
        Fixture f = NewFixture();
        f.Conntrack.PoolResult = false;
        await Assert.ThrowsAsync<L3GatewayException>(() => f.Backend.StartAsync().AsTask());
        Assert.Equal(L3GatewayBackendState.RolledBack, f.Backend.State);
        Assert.True(f.Tun.Disposed);
        Assert.False(File.Exists(Journal(f)));
        Assert.Equal(["other"], f.Kernel.Tables.OrderBy(x => x).ToArray());
        Assert.Equal("0", f.Sysctl.Values["net.ipv4.ip_forward"]);

        f.Conntrack.PoolResult = true;
        await f.Backend.StartAsync();
        Assert.Equal(L3GatewayBackendState.Running, f.Backend.State);
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Ipv4_only_start_skips_ipv6_state_and_restores_only_touched_sysctls()
    {
        Fixture f = NewFixture(families: L3AddressFamilies.IPv4);
        await f.Backend.StartAsync();
        Assert.Equal("1", f.Sysctl.Values["net.ipv4.ip_forward"]);
        Assert.Equal("2", f.Sysctl.Values["net.ipv4.conf.tsl3s0.rp_filter"]);
        Assert.Equal("1", f.Sysctl.Values["net.ipv6.conf.tsl3s0.disable_ipv6"]);
        Assert.Equal("0", f.Sysctl.Values["net.ipv6.conf.all.forwarding"]);
        Assert.Equal("1", f.Sysctl.Values["net.ipv6.conf.tsl3s0.accept_ra"]);
        Assert.Single(f.Kernel.Rules[4]);
        Assert.Empty(f.Kernel.Rules[6]);
        Assert.Empty(f.Kernel.Routes[6]);
        Assert.Equal(["100.64.10.0/24"], f.Conntrack.Pools);
        Assert.DoesNotContain("ip6 ", f.Kernel.LastNftScript);
        L3GatewayJournal journal = L3GatewayJournal.Deserialize(File.ReadAllText(Journal(f)));
        Assert.Contains(journal.Sysctls, s => s.Key == "net.ipv6.conf.tsl3s0.disable_ipv6" && s.Applied == "1");
        Assert.DoesNotContain(journal.Sysctls, s => s.Key.StartsWith("net.ipv6", StringComparison.Ordinal) && s.Key != "net.ipv6.conf.tsl3s0.disable_ipv6");
        Assert.DoesNotContain(journal.Sysctls, s => s.Key.StartsWith("net.ipv4.conf.tsl3s0.disable_ipv6", StringComparison.Ordinal));
        await f.Backend.RollbackAsync();
        Assert.Equal("0", f.Sysctl.Values["net.ipv4.ip_forward"]);
        Assert.Equal("1", f.Sysctl.Values["net.ipv4.conf.tsl3s0.rp_filter"]);
        Assert.Equal("0", f.Sysctl.Values["net.ipv6.conf.tsl3s0.disable_ipv6"]);
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Ipv6_only_start_does_not_touch_ipv4_forwarding_or_disable_ipv6_on_tun()
    {
        Fixture f = NewFixture(families: L3AddressFamilies.IPv6);
        await f.Backend.StartAsync();
        Assert.Equal("0", f.Sysctl.Values["net.ipv4.ip_forward"]);
        Assert.Equal("1", f.Sysctl.Values["net.ipv6.conf.all.forwarding"]);
        Assert.Equal("0", f.Sysctl.Values["net.ipv6.conf.tsl3s0.accept_ra"]);
        Assert.Equal("0", f.Sysctl.Values["net.ipv6.conf.tsl3s0.autoconf"]);
        Assert.Equal("0", f.Sysctl.Values["net.ipv6.conf.tsl3s0.disable_ipv6"]);
        L3GatewayJournal journal = L3GatewayJournal.Deserialize(File.ReadAllText(Journal(f)));
        Assert.Equal(3, journal.Sysctls.Count);
        Assert.DoesNotContain(journal.Sysctls, s => s.Key.Contains("disable_ipv6", StringComparison.Ordinal));
        Assert.Single(f.Kernel.Rules[6]);
        Assert.Empty(f.Kernel.Rules[4]);
        Assert.DoesNotContain("ip saddr", f.Kernel.LastNftScript);
        await f.Backend.RollbackAsync();
        Assert.Equal("0", f.Sysctl.Values["net.ipv6.conf.all.forwarding"]);
        Assert.Equal("1", f.Sysctl.Values["net.ipv6.conf.tsl3s0.accept_ra"]);
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Preflight_conflicts_refuse_mutation()
    {
        var conflicts = new (string Name, Action<FakeKernel, FakeSysctl> Seed)[]
        {
            ("egress", (k, _) => k.EgressExists = false),
            ("egress-down", (k, _) => k.EgressUp = false),
            ("egress-mtu", (k, _) => k.EgressMtu = 500),
            ("egress-no-address", (k, _) => k.HasEgressV4 = false),
            ("egress-no-default-route", (k, _) => k.DefaultRouteV4 = false),
            ("local-address-in-pool", (k, _) => k.Addresses[4].Add(("eth0", "100.64.10.55/24"))),
            ("egress-subnet-overlaps-pool", (k, _) => k.Addresses[4] = [("eth0", "100.64.10.2/24")]),
            ("existing-tun", (k, _) => k.TunExists = true),
            ("existing-table", (k, _) => k.Tables.Add("tsl3")),
            ("existing-rule", (k, _) => k.Rules[4].Add((4240, "100.64.10.0/24", 4242))),
            ("foreign-rule-same-priority", (k, _) => k.Rules[4].Add((4240, "10.0.0.0/8", 99))),
            ("foreign-route", (k, _) => k.Routes[4].Add("100.64.10.0/24 dev eth1 table 4242")),
            ("missing-sysctl", (_, s) => s.Values.Remove("net.ipv4.ip_forward")),
        };
        int index = 0;
        foreach ((string name, Action<FakeKernel, FakeSysctl> seed) in conflicts)
        {
            string dir = Path.Combine(_root, "conflict" + index++);
            Directory.CreateDirectory(dir);
            var kernel = new FakeKernel();
            var sysctl = HostTestOptions.CreateSysctl(L3AddressFamilies.IPv4);
            var conntrack = new FakeConntrack();
            var tun = new FakePlatformTun();
            seed(kernel, sysctl);
            sysctl.KeyExists = key => !IsPerTunKey(key) || kernel.TunExists;
            bool wasTunPresent = kernel.TunExists;
            tun.OnDispose = () => kernel.TunExists = false;
            L3LinuxGatewayOptions options = HostTestOptions.Create(dir, L3AddressFamilies.IPv4);
            var backend = new L3LinuxGatewayBackend(options, kernel, sysctl, conntrack, _ =>
            {
                kernel.TunExists = true;
                ResetPerTunSysctls(sysctl);
                return tun;
            }, enforceHost: false);
            L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(() => backend.StartAsync().AsTask());
            Assert.True(ex.Message.Length > 0);
            Assert.True(name.Length > 0);
            Assert.False(tun.Disposed, "conflict " + name);
            Assert.Equal(L3GatewayBackendState.Stopped, backend.State);
            Assert.False(File.Exists(Path.Combine(dir, options.JournalFileName)), "journal " + name);
            Assert.DoesNotContain(kernel.Invocations, line => line.Contains(" link set ", StringComparison.Ordinal));
            Assert.DoesNotContain(kernel.Invocations, line => line.Contains("-f ", StringComparison.Ordinal));
            Assert.Equal(wasTunPresent, kernel.TunExists);
            Assert.Empty(conntrack.Pools);
            await backend.DisposeAsync();
        }
    }

    [Fact]
    public async Task Preflight_accepts_kernel_missing_fib_table_but_rejects_other_route_read_errors()
    {
        Fixture f = NewFixture("missing-table");
        bool fail = true;
        f.Kernel.FailWhen = (_, a) => fail && a.Count >= 4 && a[1] == "route" && a[2] == "show" && a[3] == "table";
        f.Kernel.FailMessage = "Error: ipv4: FIB table does not exist.\nDump terminated";
        // Make the injected failure affect only the preflight probe, not the later verified readbacks.
        f.Kernel.FailWhen = (_, a) =>
        {
            bool hit = fail && a.Count >= 4 && a[1] == "route" && a[2] == "show" && a[3] == "table";
            if (hit) fail = false;
            return hit;
        };
        await f.Backend.StartAsync();
        Assert.Equal(L3GatewayBackendState.Running, f.Backend.State);
        await f.Backend.DisposeAsync();

        Fixture bad = NewFixture("bad-table-read");
        bad.Kernel.FailWhen = (_, a) => a.Count >= 4 && a[1] == "route" && a[2] == "show" && a[3] == "table";
        bad.Kernel.FailMessage = "permission denied";
        await Assert.ThrowsAsync<L3GatewayException>(() => bad.Backend.StartAsync().AsTask());
        Assert.Equal(L3GatewayBackendState.Stopped, bad.Backend.State);
        await bad.Backend.DisposeAsync();
    }

    [Theory]
    [InlineData("tun-open")]
    [InlineData("link-set")]
    [InlineData("addr-add")]
    [InlineData("sysctl-write")]
    public async Task Early_apply_failure_before_route_creation_rolls_back_and_retries_on_fresh_fib_table(string stage)
    {
        string dir = Path.Combine(_root, "early-" + stage);
        Directory.CreateDirectory(dir);
        var kernel = new FakeKernel();
        FakeSysctl sysctl = HostTestOptions.CreateSysctl();
        sysctl.KeyExists = key => !IsPerTunKey(key) || kernel.TunExists;
        var conntrack = new FakeConntrack();
        var tun = new FakePlatformTun();
        tun.OnDispose = () => kernel.TunExists = false;
        L3LinuxGatewayOptions options = HostTestOptions.Create(dir);
        kernel.FailWhen = (_, a) =>
        {
            bool hit = stage switch
            {
                "link-set" => a.Count >= 2 && a[0] == "link" && a[1] == "set",
                "addr-add" => (a.Count >= 2 && a[0] == "addr" && a[1] == "add") || (a.Count >= 3 && a[0] == "-4" && a[1] == "addr" && a[2] == "add"),
                _ => false,
            };
            return hit;
        };
        if (stage == "sysctl-write") sysctl.FailWritesOnce.Add("net.ipv4.ip_forward");
        bool failOpen = stage == "tun-open";
        var backend = new L3LinuxGatewayBackend(options, kernel, sysctl, conntrack, _ =>
        {
            if (failOpen) { failOpen = false; throw new IOException("injected TUN open failure"); }
            kernel.TunExists = true;
            ResetPerTunSysctls(sysctl);
            return tun;
        }, enforceHost: false);

        L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(() => backend.StartAsync().AsTask());
        Assert.Contains("rolled back", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(L3GatewayBackendState.RolledBack, backend.State);
        Assert.False(File.Exists(Path.Combine(dir, options.JournalFileName)));
        Assert.Empty(kernel.Rules[4]);
        Assert.Empty(kernel.Rules[6]);
        Assert.Empty(kernel.Routes[4]);
        Assert.Empty(kernel.Routes[6]);
        Assert.Equal(["other"], kernel.Tables.OrderBy(x => x, StringComparer.Ordinal).ToArray());
        Assert.False(kernel.TunExists);
        Assert.Equal("0", sysctl.Values["net.ipv4.ip_forward"]);
        Assert.Equal("0", sysctl.Values["net.ipv6.conf.all.forwarding"]);
        // The failed apply never reached route creation: neither family ever allocated the fresh FIB table.
        Assert.DoesNotContain(options.RouteTable, kernel.AllocatedRouteTables[4]);
        Assert.DoesNotContain(options.RouteTable, kernel.AllocatedRouteTables[6]);
        if (stage == "tun-open") Assert.False(tun.Disposed); else Assert.True(tun.Disposed);

        // Preflight accepts the fresh missing-FIB result and the retry succeeds on the same state directory.
        kernel.FailWhen = null;
        await backend.StartAsync();
        Assert.Equal(L3GatewayBackendState.Running, backend.State);
        Assert.Contains(options.RouteTable, kernel.AllocatedRouteTables[4]);
        Assert.Contains(options.RouteTable, kernel.AllocatedRouteTables[6]);
        Assert.True(await backend.RollbackAsync());
        Assert.Equal(L3GatewayBackendState.RolledBack, backend.State);
        Assert.False(File.Exists(Path.Combine(dir, options.JournalFileName)));
        Assert.Empty(kernel.Routes[4]);
        Assert.Empty(kernel.Routes[6]);
        await backend.DisposeAsync();
    }

    [Fact]
    public async Task Orphan_journal_on_fresh_fib_table_recovers_but_other_route_read_errors_still_fail_closed()
    {
        string dir = Path.Combine(_root, "recover-fresh-fib");
        Directory.CreateDirectory(dir);
        L3LinuxGatewayOptions options = HostTestOptions.Create(dir);
        var kernel = new FakeKernel();
        kernel.Tables.Add("tsl3");
        kernel.Rules[4].Add((4240, "100.64.10.0/24", 4242));
        kernel.Rules[6].Add((4240, "fd00:10::/64", 4242));
        FakeSysctl sysctl = HostTestOptions.CreateSysctl();
        sysctl.KeyExists = key => !IsPerTunKey(key) || kernel.TunExists;
        var journal = L3GatewayJournal.Create(options, 1500);
        (string Key, string Original, string Applied)[] entries =
        [
            ("net.ipv4.ip_forward", "0", "1"),
            ("net.ipv4.conf.tsl3s0.rp_filter", "1", "2"),
            ("net.ipv6.conf.all.forwarding", "0", "1"),
            ("net.ipv6.conf.tsl3s0.accept_ra", "1", "0"),
            ("net.ipv6.conf.tsl3s0.autoconf", "1", "0"),
        ];
        foreach ((string key, string original, string applied) in entries)
        {
            journal.Sysctls.Add(new L3SysctlJournalEntry { Key = key, Original = original, Applied = applied });
            if (!IsPerTunKey(key)) sysctl.Values[key] = applied;
        }
        File.WriteAllText(Path.Combine(dir, options.JournalFileName), JsonSerializer.Serialize(journal));
        // Neither family has routes nor has ever allocated the private table in this fresh namespace.
        L3CommandResult probe = await kernel.RunAsync("/usr/sbin/ip", ["-4", "route", "show", "table", options.RouteTable.ToString(System.Globalization.CultureInfo.InvariantCulture)]);
        Assert.False(probe.Succeeded);
        Assert.Contains("FIB table does not exist", probe.StandardError + probe.StandardOutput, StringComparison.Ordinal);
        Assert.DoesNotContain(options.RouteTable, kernel.AllocatedRouteTables[4]);
        Assert.DoesNotContain(options.RouteTable, kernel.AllocatedRouteTables[6]);

        var tun = new FakePlatformTun();
        tun.OnDispose = () => kernel.TunExists = false;
        var backend = new L3LinuxGatewayBackend(options, kernel, sysctl, new FakeConntrack(), _ =>
        {
            kernel.TunExists = true;
            ResetPerTunSysctls(sysctl);
            return tun;
        }, enforceHost: false);
        await backend.StartAsync();
        Assert.Equal(L3GatewayBackendState.Running, backend.State);
        Assert.Equal("1", sysctl.Values["net.ipv4.ip_forward"]);
        Assert.Equal("1", sysctl.Values["net.ipv6.conf.all.forwarding"]);
        L3GatewayJournal fresh = L3GatewayJournal.Deserialize(File.ReadAllText(Path.Combine(dir, options.JournalFileName)));
        Assert.Equal("0", fresh.Sysctls.Single(s => s.Key == "net.ipv4.ip_forward").Original);
        Assert.Equal("0", fresh.Sysctls.Single(s => s.Key == "net.ipv6.conf.all.forwarding").Original);
        Assert.Single(kernel.Routes[4]);
        Assert.Single(kernel.Routes[6]);
        Assert.True(await backend.RollbackAsync());
        Assert.Equal("0", sysctl.Values["net.ipv4.ip_forward"]);
        Assert.Equal("0", sysctl.Values["net.ipv6.conf.all.forwarding"]);
        Assert.False(File.Exists(Path.Combine(dir, options.JournalFileName)));
        await backend.DisposeAsync();

        // Only the exact missing-FIB error is treated as an empty table. A permission/read failure during
        // rollback must still fault and retain the journal.
        Fixture bad = NewFixture("rollback-route-read-error");
        await bad.Backend.StartAsync();
        bad.Kernel.FailWhen = (_, a) => a.Count >= 4 && a[1] == "route" && a[2] == "show" && a[3] == "table";
        bad.Kernel.FailMessage = "permission denied";
        Assert.False(await bad.Backend.RollbackAsync());
        Assert.Equal(L3GatewayBackendState.Faulted, bad.Backend.State);
        Assert.True(File.Exists(Journal(bad)));
    }

    [Fact]
    public async Task Orphan_journal_is_recovered_before_fresh_start_and_ignores_vanished_per_tun_sysctls()
    {
        string dir = Path.Combine(_root, "recover");
        Directory.CreateDirectory(dir);
        L3LinuxGatewayOptions options = HostTestOptions.Create(dir);
        var kernel = new FakeKernel();
        FakeSysctl sysctl = HostTestOptions.CreateSysctl();
        sysctl.KeyExists = key => !IsPerTunKey(key) || kernel.TunExists;
        // Simulate the residue of a crashed process: table, rules, routes and applied sysctls survive; no TUN handle.
        kernel.TunExists = false;
        kernel.Tables.Add("tsl3");
        kernel.Rules[4].Add((4240, "100.64.10.0/24", 4242));
        kernel.Rules[6].Add((4240, "fd00:10::/64", 4242));
        kernel.Routes[4].Add("100.64.10.0/24 dev tsl3s0 table 4242");
        kernel.Routes[6].Add("fd00:10::/64 dev tsl3s0 table 4242");
        var journal = L3GatewayJournal.Create(options, 1500);
        (string Key, string Original, string Applied)[] entries =
        [
            ("net.ipv4.ip_forward", "0", "1"),
            ("net.ipv4.conf.tsl3s0.rp_filter", "1", "2"),
            ("net.ipv6.conf.all.forwarding", "0", "1"),
            ("net.ipv6.conf.tsl3s0.accept_ra", "1", "0"),
            ("net.ipv6.conf.tsl3s0.autoconf", "1", "0"),
        ];
        foreach ((string key, string original, string applied) in entries)
        {
            journal.Sysctls.Add(new L3SysctlJournalEntry { Key = key, Original = original, Applied = applied });
            sysctl.Values[key] = applied;
        }
        File.WriteAllText(Path.Combine(dir, options.JournalFileName), JsonSerializer.Serialize(journal));
        Assert.Throws<FileNotFoundException>(() => sysctl.ReadAsync("net.ipv6.conf.tsl3s0.accept_ra").AsTask().GetAwaiter().GetResult());
        var conntrack = new FakeConntrack();
        var tun = new FakePlatformTun();
        tun.OnDispose = () => kernel.TunExists = false;
        var backend = new L3LinuxGatewayBackend(options, kernel, sysctl, conntrack, _ =>
        {
            kernel.TunExists = true;
            ResetPerTunSysctls(sysctl);
            return tun;
        }, enforceHost: false);
        await backend.StartAsync();
        Assert.Equal(L3GatewayBackendState.Running, backend.State);
        Assert.Equal("1", sysctl.Values["net.ipv4.ip_forward"]);
        Assert.Equal("2", sysctl.Values["net.ipv4.conf.tsl3s0.rp_filter"]);
        Assert.Equal("0", sysctl.Values["net.ipv6.conf.tsl3s0.accept_ra"]);
        Assert.Contains("tsl3", kernel.Tables);
        Assert.Single(kernel.Rules[4]);
        Assert.Single(kernel.Routes[6]);
        L3GatewayJournal fresh = L3GatewayJournal.Deserialize(File.ReadAllText(Path.Combine(dir, options.JournalFileName)));
        Assert.Equal("0", fresh.Sysctls.Single(s => s.Key == "net.ipv4.ip_forward").Original);
        Assert.Equal("1", fresh.Sysctls.Single(s => s.Key == "net.ipv6.conf.tsl3s0.accept_ra").Original);
        await backend.DisposeAsync();
        Assert.Equal("0", sysctl.Values["net.ipv4.ip_forward"]);
        Assert.Equal("1", sysctl.Values["net.ipv6.conf.tsl3s0.accept_ra"]);
        Assert.Equal("0", sysctl.Values["net.ipv6.conf.all.forwarding"]);
    }

    [Fact]
    public async Task Orphan_journal_with_different_options_fails_closed_and_is_retained()
    {
        string dir = Path.Combine(_root, "mismatch");
        Directory.CreateDirectory(dir);
        L3LinuxGatewayOptions options = HostTestOptions.Create(dir);
        L3GatewayJournal foreign = L3GatewayJournal.Create(options with { NftTableName = "oldtable" }, 1500);
        string journalPath = Path.Combine(dir, options.JournalFileName);
        File.WriteAllText(journalPath, JsonSerializer.Serialize(foreign));
        var kernel = new FakeKernel();
        var sysctl = HostTestOptions.CreateSysctl();
        var tun = new FakePlatformTun();
        tun.OnDispose = () => kernel.TunExists = false;
        var backend = new L3LinuxGatewayBackend(options, kernel, sysctl, new FakeConntrack(), _ => tun, enforceHost: false);
        await Assert.ThrowsAsync<L3GatewayException>(() => backend.StartAsync().AsTask());
        Assert.True(File.Exists(journalPath));
        Assert.False(tun.Disposed);
        Assert.Empty(kernel.Invocations);
        await backend.DisposeAsync();
    }

    [Fact]
    public async Task Verify_readback_mismatch_rolls_back_and_allows_retry()
    {
        Fixture f = NewFixture();
        f.Kernel.OverrideNftReadback = "{\"nftables\":[{\"table\":{\"family\":\"inet\",\"name\":\"tsl3\",\"handle\":1}}]}";
        await Assert.ThrowsAsync<L3GatewayException>(() => f.Backend.StartAsync().AsTask());
        Assert.Equal(L3GatewayBackendState.RolledBack, f.Backend.State);
        Assert.False(File.Exists(Journal(f)));
        Assert.Equal(["other"], f.Kernel.Tables.OrderBy(x => x).ToArray());
        Assert.True(f.Tun.Disposed);
        f.Kernel.OverrideNftReadback = null;
        await f.Backend.StartAsync();
        Assert.Equal(L3GatewayBackendState.Running, f.Backend.State);
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Rollback_refuses_to_delete_foreign_route_at_same_prefix_and_retains_journal()
    {
        Fixture f = NewFixture();
        await f.Backend.StartAsync();
        f.Kernel.Routes[4].RemoveAll(r => r.StartsWith("100.64.10.0/24 ", StringComparison.Ordinal));
        f.Kernel.Routes[4].Add("100.64.10.0/24 dev eth1 table 4242");
        Assert.False(await f.Backend.RollbackAsync());
        Assert.Equal(L3GatewayBackendState.Faulted, f.Backend.State);
        Assert.True(File.Exists(Journal(f)));
        Assert.Contains("100.64.10.0/24 dev eth1 table 4242", f.Kernel.Routes[4]);

        // Restore the owned route identity, then retry: no table flush, only the recorded route is removed.
        f.Kernel.Routes[4].RemoveAll(r => r.StartsWith("100.64.10.0/24 ", StringComparison.Ordinal));
        f.Kernel.Routes[4].Add("100.64.10.0/24 dev tsl3s0 table 4242");
        Assert.True(await f.Backend.RollbackAsync());
        Assert.False(File.Exists(Journal(f)));
        Assert.Empty(f.Kernel.Routes[4]);
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Tun_dispose_failure_keeps_reference_and_allows_retry_rollback()
    {
        Fixture f = NewFixture();
        await f.Backend.StartAsync();
        f.Tun.FailDisposeTimes = 1;
        Assert.False(await f.Backend.RollbackAsync());
        Assert.Equal(L3GatewayBackendState.Faulted, f.Backend.State);
        Assert.True(File.Exists(Journal(f)));
        Assert.Equal(1, f.Tun.DisposeCount);
        Assert.True(await f.Backend.RollbackAsync());
        Assert.Equal(L3GatewayBackendState.RolledBack, f.Backend.State);
        Assert.Equal(2, f.Tun.DisposeCount);
        Assert.False(File.Exists(Journal(f)));
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Lease_cleaner_uses_only_assigned_families_and_never_reserved_placeholders()
    {
        Fixture f = NewFixture();
        // Stopped backend must fail closed.
        Assert.False(await f.Backend.ClearLeaseAsync(HostTestOptions.Lease()));
        await f.Backend.StartAsync();
        var v4Only = HostTestOptions.Lease(families: L3AddressFamilies.IPv4, v6: IPAddress.IPv6Any);
        Assert.True(await f.Backend.ClearLeaseAsync(v4Only));
        Assert.Equal(["100.64.10.2"], f.Conntrack.Addresses);

        var v6Only = HostTestOptions.Lease(families: L3AddressFamilies.IPv6, v4: IPAddress.Any);
        Assert.True(await f.Backend.ClearLeaseAsync(v6Only));
        Assert.Equal(["100.64.10.2", "fd00:10::2"], f.Conntrack.Addresses);

        var invalidDual = HostTestOptions.Lease(families: L3AddressFamilies.All, v6: IPAddress.IPv6Any);
        Assert.False(await f.Backend.ClearLeaseAsync(invalidDual));
        var invalidV4 = HostTestOptions.Lease(families: L3AddressFamilies.IPv4, v4: IPAddress.Any);
        Assert.False(await f.Backend.ClearLeaseAsync(invalidV4));
        var outsidePool = HostTestOptions.Lease(families: L3AddressFamilies.IPv4, v4: IPAddress.Parse("100.64.11.2"));
        Assert.False(await f.Backend.ClearLeaseAsync(outsidePool));
        var reserved = HostTestOptions.Lease() with { State = L3LeaseState.Reserved };
        Assert.True(await f.Backend.ClearLeaseAsync(reserved));
        var invalidMask = HostTestOptions.Lease() with { FamilyMask = 0 };
        Assert.False(await f.Backend.ClearLeaseAsync(invalidMask));
        Assert.Equal(2, f.Conntrack.Addresses.Count);
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task State_lock_prevents_two_gateways_on_one_directory()
    {
        Fixture a = NewFixture("lock");
        await a.Backend.StartAsync();
        var secondKernel = new FakeKernel();
        var secondTun = new FakePlatformTun();
        secondTun.OnDispose = () => secondKernel.TunExists = false;
        var second = new L3LinuxGatewayBackend(a.Options, secondKernel, HostTestOptions.CreateSysctl(), new FakeConntrack(), _ => secondTun, enforceHost: false);
        L3GatewayException ex = await Assert.ThrowsAsync<L3GatewayException>(() => second.StartAsync().AsTask());
        Assert.Contains("lock", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(L3GatewayBackendState.Stopped, second.State);
        await second.DisposeAsync();
        await a.Backend.DisposeAsync();
        Assert.Equal(L3GatewayBackendState.RolledBack, a.Backend.State);

        var third = new L3LinuxGatewayBackend(a.Options, secondKernel, HostTestOptions.CreateSysctl(), new FakeConntrack(), _ => secondTun, enforceHost: false);
        await third.StartAsync();
        Assert.Equal(L3GatewayBackendState.Running, third.State);
        await third.DisposeAsync();
    }

    [Fact]
    public void Host_rejects_mismatched_gateway_and_server_lease_or_policy()
    {
        L3PolicyTable policy = L3PolicyTable.Create([]);
        L3LinuxGatewayOptions gateway = HostTestOptions.Create(_root, L3AddressFamilies.All, policy);
        L3QuicServerOptions Server(L3LeaseOptions leases, L3PolicyTable p) => new()
        {
            ListenEndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            ServerCertificate = null!,
            Authenticator = null!,
            Policy = p,
            LeaseOptions = leases,
        };
        L3GatewayHost.ValidateMatchingConfiguration(gateway, Server(gateway.LeaseOptions, policy));
        Assert.Throws<ArgumentException>(() => L3GatewayHost.ValidateMatchingConfiguration(gateway, Server(L3LeaseOptions.CreateDefault(L3AddressFamilies.IPv4), policy)));
        Assert.Throws<ArgumentException>(() => L3GatewayHost.ValidateMatchingConfiguration(gateway, Server(L3LeaseOptions.CreateDefault(L3AddressFamilies.All, maxSessions: 9) with { Mtu = 1400 }, policy)));
        Assert.Throws<ArgumentException>(() => L3GatewayHost.ValidateMatchingConfiguration(gateway, Server(gateway.LeaseOptions, L3PolicyTable.Create([]))));
        L3LinuxGatewayOptions wrongPool = gateway with { LeaseOptions = new L3LeaseOptions { EnabledFamilies = L3AddressFamilies.IPv4, Ipv4Pool = new L3IpPrefix(IPAddress.Parse("100.64.20.0"), 24), Ipv4Gateway = IPAddress.Parse("100.64.20.1") } };
        Assert.Throws<ArgumentException>(() => L3GatewayHost.ValidateMatchingConfiguration(wrongPool, Server(gateway.LeaseOptions, policy)));
    }
}
