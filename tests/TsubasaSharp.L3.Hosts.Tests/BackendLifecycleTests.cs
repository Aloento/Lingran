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

    private Fixture NewFixture(string name = "gw", byte families = L3AddressFamilies.All, Action<FakeKernel>? seed = null)
    {
        string dir = Path.Combine(_root, name);
        Directory.CreateDirectory(dir);
        var kernel = new FakeKernel();
        seed?.Invoke(kernel);
        var sysctl = HostTestOptions.CreateSysctl(families);
        var conntrack = new FakeConntrack();
        var tun = new FakePlatformTun();
        L3LinuxGatewayOptions options = HostTestOptions.Create(dir, families);
        tun.OnDispose = () => kernel.TunExists = false;
        var backend = new L3LinuxGatewayBackend(options, kernel, sysctl, conntrack, _ => tun, enforceHost: false);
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
        Assert.Equal("1", f.Sysctl.Values["net.ipv4.conf.tsl3s0.disable_ipv6"]);
        Assert.Equal("0", f.Sysctl.Values["net.ipv6.conf.all.forwarding"]);
        Assert.Equal("1", f.Sysctl.Values["net.ipv6.conf.tsl3s0.accept_ra"]);
        Assert.Single(f.Kernel.Rules[4]);
        Assert.Empty(f.Kernel.Rules[6]);
        Assert.Empty(f.Kernel.Routes[6]);
        Assert.Equal(["100.64.10.0/24"], f.Conntrack.Pools);
        Assert.DoesNotContain("ip6 ", f.Kernel.LastNftScript);
        L3GatewayJournal journal = L3GatewayJournal.Deserialize(File.ReadAllText(Journal(f)));
        Assert.DoesNotContain(journal.Sysctls, s => s.Key.StartsWith("net.ipv6", StringComparison.Ordinal));
        await f.Backend.RollbackAsync();
        Assert.Equal("0", f.Sysctl.Values["net.ipv4.ip_forward"]);
        Assert.Equal("1", f.Sysctl.Values["net.ipv4.conf.tsl3s0.rp_filter"]);
        Assert.Equal("0", f.Sysctl.Values["net.ipv4.conf.tsl3s0.disable_ipv6"]);
        await f.Backend.DisposeAsync();
    }

    [Fact]
    public async Task Preflight_conflicts_refuse_mutation()
    {
        var conflicts = new (string Name, Action<FakeKernel, FakeSysctl> Seed)[]
        {
            ("egress", (k, _) => k.EgressExists = false),
            ("existing-tun", (k, _) => k.TunExists = true),
            ("existing-table", (k, _) => k.Tables.Add("tsl3")),
            ("existing-rule", (k, _) => k.Rules[4].Add((4240, "100.64.10.0/24", 4242))),
            ("foreign-route", (k, _) => k.Routes[4].Add("100.64.10.0/24 dev eth1 table 4242")),
            ("missing-sysctl", (_, s) => s.Values.Remove("net.ipv4.ip_forward")),
        };
        int index = 0;
        foreach ((string name, Action<FakeKernel, FakeSysctl> seed) in conflicts)
        {
            Fixture? f = null;
            f = NewFixture("conflict" + index++, L3AddressFamilies.IPv4, k => { });
            // Seed sysctl separately before constructing the backend.
            f.Kernel.Tables.Remove("tsl3");
            FakeSysctl sysctl = HostTestOptions.CreateSysctl(L3AddressFamilies.IPv4);
            seed(f.Kernel, sysctl);
            var tun = new FakePlatformTun();
            tun.OnDispose = () => f.Kernel.TunExists = false;
            var backend = new L3LinuxGatewayBackend(f.Options, f.Kernel, sysctl, f.Conntrack, _ => tun, enforceHost: false);
            await Assert.ThrowsAsync<L3GatewayException>(() => backend.StartAsync().AsTask());
            Assert.False(tun.Disposed);
            Assert.Equal(L3GatewayBackendState.Stopped, backend.State);
            Assert.False(File.Exists(Path.Combine(f.Directory, f.Options.JournalFileName)));
            Assert.DoesNotContain(f.Kernel.Invocations, line => line.Contains(" link set ", StringComparison.Ordinal));
            Assert.DoesNotContain(f.Kernel.Invocations, line => line.Contains(" nft -f ", StringComparison.Ordinal) || line.Contains("-f ", StringComparison.Ordinal));
            await backend.DisposeAsync();
        }
    }

    [Fact]
    public async Task Orphan_journal_is_recovered_before_fresh_start()
    {
        string dir = Path.Combine(_root, "recover");
        Directory.CreateDirectory(dir);
        L3LinuxGatewayOptions options = HostTestOptions.Create(dir);
        var kernel = new FakeKernel();
        FakeSysctl sysctl = HostTestOptions.CreateSysctl();
        // Simulate the residue of a crashed process: table, rules, routes and applied sysctls survive; no TUN handle.
        kernel.Tables.Add("tsl3");
        kernel.Rules[4].Add((4240, "100.64.10.0/24", 4242));
        kernel.Rules[6].Add((4240, "fd00:10::/64", 4242));
        kernel.Routes[4].Add("100.64.10.0/24 dev tsl3s0 table 4242");
        kernel.Routes[6].Add("fd00:10::/64 dev tsl3s0 table 4242");
        var journal = L3GatewayJournal.Create(options);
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
        var conntrack = new FakeConntrack();
        var tun = new FakePlatformTun();
        tun.OnDispose = () => kernel.TunExists = false;
        var backend = new L3LinuxGatewayBackend(options, kernel, sysctl, conntrack, _ => tun, enforceHost: false);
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
    }

    [Fact]
    public async Task Orphan_journal_with_different_options_fails_closed_and_is_retained()
    {
        string dir = Path.Combine(_root, "mismatch");
        Directory.CreateDirectory(dir);
        L3LinuxGatewayOptions options = HostTestOptions.Create(dir);
        L3GatewayJournal foreign = L3GatewayJournal.Create(options with { NftTableName = "oldtable" });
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