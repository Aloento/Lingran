using System.Diagnostics;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace TsubasaSharp.V1.Dns.Host.Tests;

public sealed class DnsHostTransportTests
{
    [Fact]
    public async Task TcpUpstream_IsUsedOnlyThroughItsConfiguredPoolRoute()
    {
        await using var udpUpstream = new LocalUdpDnsServer((query, _) =>
            ValueTask.FromResult<DnsMessage?>(TestDns.AnswerA(query, "203.0.113.31", 60)));
        await using var tcpUpstream = new LocalTcpDnsServer((query, _) =>
            ValueTask.FromResult<DnsMessage?>(TestDns.AnswerA(query, "203.0.113.32", 60)));
        DnsConfig config = HostConfig.Custom(
            [HostConfig.Pool("udp-pool", HostConfig.Udp(udpUpstream.Port)), HostConfig.Pool("tcp-pool", HostConfig.Tcp(tcpUpstream.Port))],
            "udp-pool");
        DnsHostCreateResult created = DnsHost.Create(config, new DnsHostOptions
        {
            Routing = new DnsHostRoutingOptions
            {
                Routes = [new DnsPoolRouteRule(DnsDomainMatchKind.ExactDomain, "tcp.test.invalid", "tcp-pool")],
            },
        });
        Assert.True(created.Succeeded, created.Error?.Message);
        await using DnsHost host = created.Host!;
        DnsHostStartResult started = await host.StartAsync();
        Assert.True(started.Succeeded, started.Error?.Message);

        var plain = await HostStub.UdpQueryAsync(started.UdpEndPoint!, TestDns.Query("plain.test.invalid"));
        Assert.Equal(IPAddress.Parse("203.0.113.31"), HostReply.Address(plain.Response));
        var tcp = await HostStub.UdpQueryAsync(started.UdpEndPoint!, TestDns.Query("tcp.test.invalid"));
        Assert.Equal(IPAddress.Parse("203.0.113.32"), HostReply.Address(tcp.Response));
        Assert.Equal(1, udpUpstream.QueryCount);
        Assert.Equal(1, tcpUpstream.QueryCount);
        Assert.Empty(udpUpstream.ServerErrors);
        Assert.Empty(tcpUpstream.ServerErrors);

        DnsHostPoolStatus tcpPool = host.GetStatus().Pools.Single(pool => pool.PoolId == "tcp-pool");
        Assert.Equal([DnsUpstreamKind.Tcp], tcpPool.UpstreamKinds);
        Assert.Equal(1, tcpPool.UpstreamQueries);
        Assert.Equal(DnsPoolState.Healthy, tcpPool.State);
    }

    [Fact]
    public async Task DohUpstream_UsesExplicitBootstrapPoolOverrideAndSafeStatus()
    {
        await using var doh = new LocalDohServer(TlsTestMaterial.Instance.Valid, (query, _) =>
            Task.FromResult(new DohReply { Body = DnsWireCodec.Encode(TestDns.AnswerA(query, "203.0.113.61", 75)) }));
        DnsConfig config = HostConfig.One(HostConfig.Doh($"https://doh.test.invalid:{doh.Port}/dns-query"));

        DnsHostCreateResult missing = DnsHost.Create(config, new DnsHostOptions
        {
            TrustRoots = new X509Certificate2Collection(TlsTestMaterial.Instance.TrustedRoot),
        });
        Assert.False(missing.Succeeded);
        Assert.Equal(DnsHostErrorCodes.BootstrapRequired, missing.Error?.Code);

        DnsHostCreateResult created = DnsHost.Create(config, new DnsHostOptions
        {
            TrustRoots = new X509Certificate2Collection(TlsTestMaterial.Instance.TrustedRoot),
            BootstrapAddresses = Bootstrap(("doh.test.invalid", IPAddress.Parse("127.0.0.2"))),
            PoolOptions = new Dictionary<string, DnsHostPoolOptions>
            {
                ["pool"] = new() { BootstrapAddresses = Bootstrap(("doh.test.invalid", IPAddress.Loopback)) },
            },
        });
        Assert.True(created.Succeeded, created.Error?.Message);
        await using DnsHost host = created.Host!;
        DnsHostStartResult started = await host.StartAsync();
        Assert.True(started.Succeeded, started.Error?.Message);

        var reply = await HostStub.UdpQueryAsync(started.UdpEndPoint!, TestDns.Query("doh-query.test.invalid", id: 0x2201));
        Assert.Equal((ushort)0x2201, reply.Response.Id);
        Assert.Equal(DnsRcode.NoError, reply.Response.Rcode);
        Assert.Equal(IPAddress.Parse("203.0.113.61"), HostReply.Address(reply.Response));
        Assert.Equal(75u, Assert.Single(reply.Response.Answers).Ttl);
        Assert.Equal(1, doh.RequestCount);
        Assert.Equal("doh.test.invalid", doh.LastSniHostName);
        Assert.Empty(doh.ServerErrors);

        DnsHostPoolStatus pool = Assert.Single(host.GetStatus().Pools);
        Assert.Equal([DnsUpstreamKind.Doh], pool.UpstreamKinds);
        Assert.Equal(1, pool.UpstreamQueries);
        Assert.Equal(1, pool.Succeeded);

        string statusJson = JsonSerializer.Serialize(host.GetStatus());
        Assert.DoesNotContain("doh.test.invalid", statusJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("dns-query", statusJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("127.0.0.2", statusJson, StringComparison.Ordinal);
        Assert.DoesNotContain("https://", statusJson, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("\"PoolId\":\"pool\"", statusJson, StringComparison.Ordinal);
    }

    [Fact]
    public async Task DotUpstream_UsesExplicitBootstrapAndDoesNotNeedHostnameBootstrapWhenMissingFailsCreate()
    {
        int calls = 0;
        await using var dot = new LocalDotServer(TlsTestMaterial.Instance.Valid, (query, _) =>
        {
            Interlocked.Increment(ref calls);
            return ValueTask.FromResult(TestDns.AnswerA(query, "203.0.113.62", 60));
        });
        DnsConfig config = HostConfig.One(HostConfig.Dot("dot.test.invalid", dot.Port));
        DnsHostCreateResult missing = DnsHost.Create(config, new DnsHostOptions
        {
            TrustRoots = new X509Certificate2Collection(TlsTestMaterial.Instance.TrustedRoot),
        });
        Assert.False(missing.Succeeded);
        Assert.Equal(DnsHostErrorCodes.BootstrapRequired, missing.Error?.Code);

        DnsHostCreateResult created = DnsHost.Create(config, new DnsHostOptions
        {
            TrustRoots = new X509Certificate2Collection(TlsTestMaterial.Instance.TrustedRoot),
            BootstrapAddresses = Bootstrap(("dot.test.invalid", IPAddress.Loopback)),
        });
        Assert.True(created.Succeeded, created.Error?.Message);
        await using DnsHost host = created.Host!;
        DnsHostStartResult started = await host.StartAsync();
        Assert.True(started.Succeeded, started.Error?.Message);

        var reply = await HostStub.UdpQueryAsync(started.UdpEndPoint!, TestDns.Query("dot-query.test.invalid"));
        Assert.Equal(DnsRcode.NoError, reply.Response.Rcode);
        Assert.Equal(IPAddress.Parse("203.0.113.62"), HostReply.Address(reply.Response));
        Assert.Equal(1, Volatile.Read(ref calls));
        Assert.Equal("dot.test.invalid", dot.LastSniHostName);
        Assert.Empty(dot.ServerErrors);
        DnsHostPoolStatus pool = Assert.Single(host.GetStatus().Pools);
        Assert.Equal([DnsUpstreamKind.Dot], pool.UpstreamKinds);
        Assert.Equal(1, pool.UpstreamQueries);
    }

    [Fact]
    public async Task PrimaryOnly_HttpFailureReturnsServerFailure_AndNeverTriesConfiguredPlaintextSibling()
    {
        await using var failingDoh = new LocalDohServer(TlsTestMaterial.Instance.Valid, (_, _) =>
            Task.FromResult(new DohReply { StatusCode = 500, ContentType = "application/dns-message", Body = [] }));
        await using var plaintext = new LocalUdpDnsServer((query, _) =>
            ValueTask.FromResult<DnsMessage?>(TestDns.AnswerA(query, "203.0.113.71", 60)));
        DnsConfig config = HostConfig.Custom(
            [HostConfig.Pool("secure", HostConfig.Doh($"https://doh.test.invalid:{failingDoh.Port}/dns-query"), HostConfig.Udp(plaintext.Port))],
            "secure");
        DnsHostCreateResult created = DnsHost.Create(config, new DnsHostOptions
        {
            TrustRoots = new X509Certificate2Collection(TlsTestMaterial.Instance.TrustedRoot),
            BootstrapAddresses = Bootstrap(("doh.test.invalid", IPAddress.Loopback)),
        });
        Assert.True(created.Succeeded, created.Error?.Message);
        await using DnsHost host = created.Host!;
        DnsHostStartResult started = await host.StartAsync();
        Assert.True(started.Succeeded, started.Error?.Message);

        var reply = await HostStub.UdpQueryAsync(started.UdpEndPoint!, TestDns.Query("primary.test.invalid"));
        Assert.Equal(DnsRcode.ServerFailure, reply.Response.Rcode);
        Assert.Empty(reply.Response.Answers);
        Assert.Equal(1, failingDoh.RequestCount);
        Assert.Equal(0, plaintext.QueryCount);
        Assert.Equal(DnsHostUpstreamStrategy.PrimaryOnly, host.GetStatus().UpstreamStrategy);
        DnsHostPoolStatus pool = Assert.Single(host.GetStatus().Pools);
        Assert.Equal(2, pool.UpstreamCount);
        Assert.Equal(1, pool.ActiveUpstreamCount);
        Assert.Equal([DnsUpstreamKind.Doh, DnsUpstreamKind.Udp], pool.UpstreamKinds);
        Assert.Equal(1, pool.UpstreamQueries);
        Assert.Equal(1, pool.Failed);
        Assert.Equal(DnsUpstreamFailure.HttpStatus, pool.LastFailureKind);
        Assert.Equal(0, plaintext.QueryCount);
    }

    [Fact]
    public async Task RoundRobin_RotatesPerQuery_AndDoesNotRetryAFailedSlotOnASibling()
    {
        await using var bad = new LocalUdpDnsServer((_, _) =>
            ValueTask.FromResult<DnsMessage?>(TestDns.AnswerA(TestDns.Query("wrong-question.test.invalid"), "203.0.113.99")));
        await using var good = new LocalUdpDnsServer((query, _) =>
            ValueTask.FromResult<DnsMessage?>(TestDns.AnswerA(query, "203.0.113.82", 60)));
        DnsConfig config = HostConfig.Custom([HostConfig.Pool("rr", HostConfig.Udp(bad.Port), HostConfig.Udp(good.Port))], "rr");
        DnsHostCreateResult created = DnsHost.Create(config, new DnsHostOptions
        {
            UpstreamStrategy = DnsHostUpstreamStrategy.RoundRobin,
            PoolOptions = new Dictionary<string, DnsHostPoolOptions>
            {
                ["rr"] = new() { FailureThreshold = 5, CircuitBreakDuration = TimeSpan.FromSeconds(30) },
            },
        });
        Assert.True(created.Succeeded, created.Error?.Message);
        await using DnsHost host = created.Host!;
        DnsHostStartResult started = await host.StartAsync();
        Assert.True(started.Succeeded, started.Error?.Message);

        var first = await HostStub.UdpQueryAsync(started.UdpEndPoint!, TestDns.Query("one.rr.test.invalid"));
        Assert.Equal(DnsRcode.ServerFailure, first.Response.Rcode);
        Assert.Equal(1, bad.QueryCount);
        Assert.Equal(0, good.QueryCount);

        var second = await HostStub.UdpQueryAsync(started.UdpEndPoint!, TestDns.Query("two.rr.test.invalid"));
        Assert.Equal(DnsRcode.NoError, second.Response.Rcode);
        Assert.Equal(IPAddress.Parse("203.0.113.82"), HostReply.Address(second.Response));
        Assert.Equal(1, bad.QueryCount);
        Assert.Equal(1, good.QueryCount);

        var third = await HostStub.UdpQueryAsync(started.UdpEndPoint!, TestDns.Query("three.rr.test.invalid"));
        Assert.Equal(DnsRcode.ServerFailure, third.Response.Rcode);
        Assert.Equal(2, bad.QueryCount);
        Assert.Equal(1, good.QueryCount);

        DnsHostStatus status = host.GetStatus();
        DnsHostPoolStatus pool = Assert.Single(status.Pools);
        Assert.Equal(DnsHostUpstreamStrategy.RoundRobin, status.UpstreamStrategy);
        Assert.Equal(2, pool.UpstreamCount);
        Assert.Equal(2, pool.ActiveUpstreamCount);
        Assert.Equal(3, pool.UpstreamQueries);
        Assert.Equal(2, pool.Failed);
        Assert.Equal(1, pool.Succeeded);
        Assert.Equal(DnsUpstreamFailure.Protocol, pool.LastFailureKind);
    }

    [Fact]
    public async Task PoolTimeout_ReturnsServerFailure_AndRecordsTypedTimeout()
    {
        await using var slow = new LocalUdpDnsServer(async (_, cancellationToken) =>
        {
            await Task.Delay(TimeSpan.FromSeconds(30), cancellationToken);
            return (DnsMessage?)null;
        });
        DnsConfig config = HostConfig.One(HostConfig.Udp(slow.Port));
        DnsHostCreateResult created = DnsHost.Create(config, new DnsHostOptions
        {
            PoolOptions = new Dictionary<string, DnsHostPoolOptions>
            {
                ["pool"] = new() { Timeout = TimeSpan.FromMilliseconds(150) },
            },
        });
        Assert.True(created.Succeeded, created.Error?.Message);
        await using DnsHost host = created.Host!;
        DnsHostStartResult started = await host.StartAsync();
        Assert.True(started.Succeeded, started.Error?.Message);

        var watch = Stopwatch.StartNew();
        var reply = await HostStub.UdpQueryAsync(started.UdpEndPoint!, TestDns.Query("timeout.test.invalid"));
        watch.Stop();
        Assert.Equal(DnsRcode.ServerFailure, reply.Response.Rcode);
        Assert.Empty(reply.Response.Answers);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(4), $"The pool timeout did not bound the request: {watch.Elapsed}.");

        DnsHostPoolStatus pool = Assert.Single(host.GetStatus().Pools);
        Assert.Equal(1, pool.UpstreamQueries);
        Assert.True(pool.Timeouts >= 1);
        Assert.True(pool.Failed >= 1);
        Assert.Equal(DnsUpstreamFailure.Timeout, pool.LastFailureKind);
        Assert.True(slow.QueryCount >= 1);
    }

    private static Dictionary<string, IReadOnlyList<IPAddress>> Bootstrap(params (string Host, IPAddress Address)[] entries)
    {
        var result = new Dictionary<string, IReadOnlyList<IPAddress>>(StringComparer.OrdinalIgnoreCase);
        foreach ((string host, IPAddress address) in entries)
        {
            result[host] = [address];
        }
        return result;
    }
}
