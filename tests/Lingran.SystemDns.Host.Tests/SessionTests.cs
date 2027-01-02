using System.Net;
using System.Net.Sockets;
using Lingran.Config;
using Lingran.Dns;

namespace Lingran.SystemDns.Host.Tests;

public sealed class SessionTests
{
    [Fact]
    public async Task Session_resolves_arbitrary_domains_over_udp_and_tcp_on_both_loopback_families_and_restores_on_stop()
    {
        await using var upstream = new LoopbackUdpDnsUpstream("203.0.113.7");
        using var state = new TempDirectory();
        var backend = new MemoryDnsBackend();
        var manager = new SystemDnsTransactionManager(backend, state.Path);
        var session = new SystemDnsSession(TestConfig.Custom(TestConfig.Udp(upstream.Port)), manager, trustRoots: null, port: 0);

        SystemDnsStartResult started = await session.StartAsync();

        Assert.True(started.Succeeded, started.Error);
        Assert.True(session.IsRunning);
        Assert.Equal(SystemDnsOutcome.Applied, started.Apply!.Outcome);
        Assert.Equal(backend.Desired, backend.Current);
        Assert.True(File.Exists(session.JournalFilePath));
        Assert.NotNull(session.Ipv4UdpEndPoint);
        Assert.NotNull(session.Ipv4TcpEndPoint);
        Assert.NotNull(session.Ipv6UdpEndPoint);
        Assert.NotNull(session.Ipv6TcpEndPoint);

        string[] names = ["arbitrary.example.test", "www.example.org", "api.service.invalid"];
        IPEndPoint[] udpEndpoints = [session.Ipv4UdpEndPoint!, session.Ipv6UdpEndPoint!];
        IPEndPoint[] tcpEndpoints = [session.Ipv4TcpEndPoint!, session.Ipv6TcpEndPoint!];
        foreach (IPEndPoint endpoint in udpEndpoints)
        {
            foreach (string name in names)
            {
                DnsMessage response = await RealDns.UdpQueryAsync(endpoint, RealDns.Query(name));
                Assert.Equal(DnsRcode.NoError, response.Rcode);
                Assert.Equal(IPAddress.Parse("203.0.113.7"), RealDns.Address(response));
            }
        }
        foreach (IPEndPoint endpoint in tcpEndpoints)
        {
            foreach (string name in names)
            {
                DnsMessage response = await RealDns.TcpQueryAsync(endpoint, RealDns.Query(name));
                Assert.Equal(DnsRcode.NoError, response.Rcode);
                Assert.Equal(IPAddress.Parse("203.0.113.7"), RealDns.Address(response));
            }
        }
        Assert.True(upstream.QueryCount >= 6, "Upstream query count: " + upstream.QueryCount);
        Assert.Contains("arbitrary.example.test", upstream.QueriedNames);
        Assert.Equal("127.0.0.1", backend.Current);

        IPEndPoint oldV4Udp = session.Ipv4UdpEndPoint;
        IPEndPoint oldV4Tcp = session.Ipv4TcpEndPoint;
        SystemDnsOperationResult stopped = await session.StopAsync();
        Assert.True(stopped.Succeeded, stopped.Message);
        Assert.Equal(SystemDnsOutcome.Restored, stopped.Outcome);
        Assert.Equal(backend.Original, backend.Current);
        Assert.False(session.IsRunning);
        Assert.Null(session.Ipv4UdpEndPoint);
        Assert.Null(session.Ipv4TcpEndPoint);
        Assert.Null(session.Ipv6UdpEndPoint);
        Assert.Null(session.Ipv6TcpEndPoint);
        Assert.False(File.Exists(session.JournalFilePath));

        using (var udpProbe = new UdpClient(new IPEndPoint(IPAddress.Loopback, oldV4Udp.Port)))
        using (var tcpProbe = new TcpListener(IPAddress.Loopback, oldV4Tcp.Port))
        {
            tcpProbe.Start();
            tcpProbe.Stop();
        }

        int restores = backend.RestoreCalls;
        SystemDnsOperationResult secondStop = await session.StopAsync();
        Assert.True(secondStop.Succeeded);
        Assert.Equal(SystemDnsOutcome.AlreadyRestored, secondStop.Outcome);
        Assert.Equal(restores, backend.RestoreCalls);
    }

    [Fact]
    public async Task Listener_bind_failure_does_not_apply_system_dns_or_leave_a_journal()
    {
        await using var upstream = new LoopbackUdpDnsUpstream();
        using var state = new TempDirectory();
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        int occupiedPort = ((IPEndPoint)probe.LocalEndpoint).Port;
        try
        {
            var backend = new MemoryDnsBackend();
            var manager = new SystemDnsTransactionManager(backend, state.Path);
            var session = new SystemDnsSession(TestConfig.Custom(TestConfig.Udp(upstream.Port)), manager, trustRoots: null, port: occupiedPort);

            SystemDnsStartResult started = await session.StartAsync();

            Assert.False(started.Succeeded);
            Assert.Contains("127.0.0.1", started.Error);
            Assert.Contains("system DNS was not changed", started.Error, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(0, backend.ApplyCalls);
            Assert.Equal(backend.Original, backend.Current);
            Assert.False(File.Exists(manager.JournalFilePath));
            Assert.False(session.IsRunning);
            Assert.Null(started.Apply);
            SystemDnsOperationResult stopped = await session.StopAsync();
            Assert.Equal(SystemDnsOutcome.AlreadyRestored, stopped.Outcome);
            Assert.Equal(backend.Original, backend.Current);
            Assert.Equal(0, backend.ApplyCalls);
        }
        finally
        {
            probe.Stop();
        }
    }

    [Fact]
    public async Task Policy_rejection_keeps_system_dns_unchanged()
    {
        using var state = new TempDirectory();
        var backend = new MemoryDnsBackend();
        var manager = new SystemDnsTransactionManager(backend, state.Path);
        var session = new SystemDnsSession(new DnsConfig(), manager, port: 0);

        SystemDnsStartResult started = await session.StartAsync();

        Assert.False(started.Succeeded);
        Assert.Contains(SystemDnsPolicy.CustomDnsRequiredCode, started.Error);
        Assert.Equal(0, backend.ApplyCalls);
        Assert.Equal(backend.Original, backend.Current);
        Assert.False(File.Exists(manager.JournalFilePath));
        Assert.False(session.IsRunning);
    }

    [Fact]
    public async Task Encrypted_upstream_without_an_explicit_trust_root_is_rejected_before_listening()
    {
        using var state = new TempDirectory();
        var backend = new MemoryDnsBackend();
        var manager = new SystemDnsTransactionManager(backend, state.Path);
        DnsConfig dns = TestConfig.Custom(TestConfig.Doh("https://1.1.1.1/dns-query"));
        var session = new SystemDnsSession(dns, manager, trustRoots: null, port: 0);

        SystemDnsStartResult started = await session.StartAsync();

        Assert.False(started.Succeeded);
        Assert.Contains(SystemDnsPolicy.TrustRootRequiredCode, started.Error);
        Assert.Equal(0, backend.ApplyCalls);
        Assert.False(session.IsRunning);
        Assert.False(File.Exists(manager.JournalFilePath));
    }

    [Fact]
    public async Task Restore_failure_retains_the_journal_reports_it_and_still_releases_the_listeners()
    {
        await using var upstream = new LoopbackUdpDnsUpstream();
        using var state = new TempDirectory();
        var backend = new MemoryDnsBackend();
        var manager = new SystemDnsTransactionManager(backend, state.Path);
        var session = new SystemDnsSession(TestConfig.Custom(TestConfig.Udp(upstream.Port)), manager, trustRoots: null, port: 0);
        SystemDnsStartResult started = await session.StartAsync();
        Assert.True(started.Succeeded, started.Error);
        IPEndPoint oldV4Tcp = session.Ipv4TcpEndPoint!;
        backend.FailRestore = true;

        SystemDnsOperationResult stopped = await session.StopAsync();

        Assert.False(stopped.Succeeded);
        Assert.Equal(SystemDnsOutcome.PermissionDenied, stopped.Outcome);
        Assert.Contains("journal was retained", stopped.Message, StringComparison.OrdinalIgnoreCase);
        Assert.True(File.Exists(session.JournalFilePath));
        Assert.False(session.IsRunning);
        Assert.Null(session.Ipv4TcpEndPoint);
        using (var tcpProbe = new TcpListener(IPAddress.Loopback, oldV4Tcp.Port))
        {
            tcpProbe.Start();
            tcpProbe.Stop();
        }

        backend.FailRestore = false;
        SystemDnsOperationResult recovered = await manager.RecoverAsync();
        Assert.True(recovered.Succeeded, recovered.Message);
        Assert.Equal(SystemDnsOutcome.Recovered, recovered.Outcome);
        Assert.Equal(backend.Original, backend.Current);
        Assert.False(File.Exists(session.JournalFilePath));
    }
}
