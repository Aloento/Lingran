using System.Net;
using System.Net.Sockets;
using System.Text.Json;

namespace TsubasaSharp.V1.Dns.Host.Tests;

public sealed class DnsHostFakeIpTests
{
    [Fact]
    public async Task ExplicitRules_AllocateSessionLeases_AndReverseOnlyLiveMappedAddresses()
    {
        var clock = new ManualTimeProvider();
        await using var upstream = new LocalUdpDnsServer((query, _) =>
            ValueTask.FromResult<DnsMessage?>(TestDns.AnswerA(query, "203.0.113.150", ttl: 60)));
        DnsConfig config = HostConfig.One(
            HostConfig.Udp(upstream.Port),
            fakeIpEnabled: true,
            fakeIpPrefixes: ["198.18.0.0/15", "2001:db8:198::/48"]);
        DnsHostCreateResult created = DnsHost.Create(config, new DnsHostOptions
        {
            EnableTcp = true,
            TimeProvider = clock,
            FakeIp = new DnsHostFakeIpOptions
            {
                SessionId = "session-a",
                Rules = [new FakeIpDomainRule(DnsDomainMatchKind.ExactDomain, "fake.test.invalid")],
                LeaseTtl = TimeSpan.FromSeconds(30),
                MaxLeases = 32,
                MaxLeasesPerSession = 32,
                MaxAllocationAttempts = 32,
            },
        });
        Assert.True(created.Succeeded, created.Error?.Message);
        await using DnsHost host = created.Host!;
        DnsHostStartResult started = await host.StartAsync();
        Assert.True(started.Succeeded, started.Error?.Message);
        IPEndPoint stub = started.UdpEndPoint!;
        FakeIpManager manager = host.FakeIpManager!;
        Assert.NotNull(manager);

        var v4Reply = await HostStub.UdpQueryAsync(stub, TestDns.Query("fake.test.invalid", id: 0x2101));
        Assert.Equal(DnsRcode.NoError, v4Reply.Response.Rcode);
        Assert.True(v4Reply.Response.AuthoritativeAnswer);
        IPAddress v4Address = HostReply.Address(v4Reply.Response);
        Assert.Equal(AddressFamily.InterNetwork, v4Address.AddressFamily);
        Assert.True(manager.IsVirtualAddress(v4Address));
        Assert.True(manager.Options.IPv4Prefix.Contains(v4Address));
        Assert.Equal(30u, Assert.Single(v4Reply.Response.Answers).Ttl);
        Assert.Equal(1, manager.Count);

        var v4Again = await HostStub.UdpQueryAsync(stub, TestDns.Query("fake.test.invalid", id: 0x2102));
        Assert.Equal(v4Address, HostReply.Address(v4Again.Response));
        Assert.Equal(30u, Assert.Single(v4Again.Response.Answers).Ttl);
        Assert.Equal(1, manager.Count);
        Assert.True(manager.TryGetForward("session-a", DnsName.Parse("fake.test.invalid"), DnsRecordType.A, out FakeIpLease? v4Lease));
        Assert.Equal(v4Address, v4Lease!.Address);
        Assert.Equal(FakeIpAddressKind.VirtualMapped, manager.Classify(v4Address, "session-a"));
        Assert.Equal(FakeIpLookupStatus.SessionMismatch, manager.Lookup(v4Address, "other-session").Status);
        Assert.False(manager.TryGetForward("other-session", DnsName.Parse("fake.test.invalid"), DnsRecordType.A, out _));

        var v6Reply = await HostStub.TcpQueryAsync(stub, TestDns.Query("fake.test.invalid", DnsRecordType.AAAA, id: 0x2103));
        Assert.Equal(DnsRcode.NoError, v6Reply.Response.Rcode);
        Assert.True(v6Reply.Response.AuthoritativeAnswer);
        Assert.Equal(0x2103, v6Reply.Response.Id);
        IPAddress v6Address = HostReply.Address(v6Reply.Response);
        Assert.Equal(AddressFamily.InterNetworkV6, v6Address.AddressFamily);
        Assert.True(manager.Options.IPv6Prefix!.Contains(v6Address));
        Assert.Equal(30u, Assert.Single(v6Reply.Response.Answers).Ttl);
        Assert.Equal(2, manager.Count);

        var ptr4 = await HostStub.UdpQueryAsync(stub, TestDns.Query(TestDns.ReverseName(v4Address).ToCanonicalString(), DnsRecordType.PTR, id: 0x2104));
        Assert.Equal(DnsRcode.NoError, ptr4.Response.Rcode);
        Assert.True(ptr4.Response.AuthoritativeAnswer);
        Assert.Equal("fake.test.invalid", HostReply.Name(ptr4.Response).ToCanonicalString());
        Assert.Equal(30u, Assert.Single(ptr4.Response.Answers).Ttl);
        var ptr6 = await HostStub.UdpQueryAsync(stub, TestDns.Query(TestDns.ReverseName(v6Address).ToCanonicalString(), DnsRecordType.PTR, id: 0x2105));
        Assert.Equal(DnsRcode.NoError, ptr6.Response.Rcode);
        Assert.True(ptr6.Response.AuthoritativeAnswer);
        Assert.Equal("fake.test.invalid", HostReply.Name(ptr6.Response).ToCanonicalString());
        Assert.Equal(0, upstream.QueryCount);

        IPAddress unmapped = IPAddress.Parse("198.19.255.254");
        Assert.True(manager.IsVirtualAddress(unmapped));
        Assert.Equal(FakeIpLookupStatus.Unmapped, manager.Lookup(unmapped).Status);
        var unmappedPtr = await HostStub.UdpQueryAsync(stub, TestDns.Query(TestDns.ReverseName(unmapped).ToCanonicalString(), DnsRecordType.PTR, id: 0x2106));
        Assert.Equal(DnsRcode.NameError, unmappedPtr.Response.Rcode);
        Assert.Empty(unmappedPtr.Response.Answers);
        Assert.Equal(0, upstream.QueryCount);
        Assert.Equal(2, manager.Count);

        var delegated = await HostStub.UdpQueryAsync(stub, TestDns.Query("unmatched.test.invalid", id: 0x2107));
        Assert.Equal(IPAddress.Parse("203.0.113.150"), HostReply.Address(delegated.Response));
        Assert.Equal(1, upstream.QueryCount);
        Assert.Equal(2, manager.Count);

        clock.Advance(TimeSpan.FromSeconds(10));
        var aged = await HostStub.UdpQueryAsync(stub, TestDns.Query("fake.test.invalid", id: 0x2108));
        Assert.Equal(v4Address, HostReply.Address(aged.Response));
        Assert.Equal(20u, Assert.Single(aged.Response.Answers).Ttl);
        Assert.Equal(1, upstream.QueryCount);
        Assert.Equal(2, manager.Count);

        clock.Advance(TimeSpan.FromSeconds(21));
        var expiredPtr4 = await HostStub.UdpQueryAsync(stub, TestDns.Query(TestDns.ReverseName(v4Address).ToCanonicalString(), DnsRecordType.PTR, id: 0x2109));
        Assert.Equal(DnsRcode.NameError, expiredPtr4.Response.Rcode);
        Assert.Empty(expiredPtr4.Response.Answers);
        Assert.Equal(1, manager.Count);
        var expiredPtr6 = await HostStub.UdpQueryAsync(stub, TestDns.Query(TestDns.ReverseName(v6Address).ToCanonicalString(), DnsRecordType.PTR, id: 0x210A));
        Assert.Equal(DnsRcode.NameError, expiredPtr6.Response.Rcode);
        Assert.Equal(0, manager.Count);
        Assert.Equal(1, upstream.QueryCount);

        var reallocated = await HostStub.UdpQueryAsync(stub, TestDns.Query("fake.test.invalid", id: 0x210B));
        Assert.Equal(DnsRcode.NoError, reallocated.Response.Rcode);
        Assert.True(manager.Options.IPv4Prefix.Contains(HostReply.Address(reallocated.Response)));
        Assert.Equal(30u, Assert.Single(reallocated.Response.Answers).Ttl);
        Assert.Equal(1, manager.Count);
        Assert.True(manager.TryGetForward("session-a", DnsName.Parse("fake.test.invalid"), DnsRecordType.A, out FakeIpLease? freshLease));
        Assert.Equal(clock.GetUtcNow(), freshLease!.CreatedAt);
        Assert.Equal(TimeSpan.FromSeconds(30), freshLease.ExpiresAt - freshLease.CreatedAt);
        Assert.Equal(1, upstream.QueryCount);

        DnsHostStatus status = host.GetStatus();
        Assert.NotNull(status.FakeIp);
        Assert.Equal("198.18.0.0/15", status.FakeIp.Ipv4Prefix);
        Assert.Equal("2001:db8:198::/48", status.FakeIp.Ipv6Prefix);
        Assert.Equal(1, status.FakeIp.RuleCount);
        Assert.Equal(1, status.FakeIp.LeaseCount);
        Assert.Equal(TimeSpan.FromSeconds(30), status.FakeIp.LeaseTtl);
        Assert.Equal(1, Assert.Single(status.Pools).UpstreamQueries);
        string statusJson = JsonSerializer.Serialize(status);
        Assert.DoesNotContain("session-a", statusJson, StringComparison.Ordinal);
        Assert.DoesNotContain("fake.test.invalid", statusJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("unmatched.test.invalid", statusJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("203.0.113.150", statusJson, StringComparison.Ordinal);

        await host.DisposeAsync();
        Assert.Equal(0, manager.Count);
        Assert.False(manager.TryGetForward("session-a", DnsName.Parse("fake.test.invalid"), DnsRecordType.A, out _));
        Assert.Equal(FakeIpLookupStatus.Unmapped, manager.Lookup(freshLease.Address).Status);
        DnsHostStatus stopped = host.GetStatus();
        Assert.Equal(DnsHostState.Stopped, stopped.State);
        Assert.Null(stopped.UdpEndPoint);
        Assert.Null(stopped.TcpEndPoint);
        Assert.Equal(0, stopped.FakeIp!.LeaseCount);
    }

    [Fact]
    public async Task Ipv6DisabledAndBlockRules_WinOverFakeIpAllocation()
    {
        await using var upstream = new LocalUdpDnsServer((_, _) =>
            ValueTask.FromException<DnsMessage?>(new Xunit.Sdk.XunitException("A Fake-IP or blocked name reached the physical upstream.")));
        DnsConfig config = HostConfig.One(
            HostConfig.Udp(upstream.Port),
            fakeIpEnabled: true,
            fakeIpPrefixes: ["198.18.0.0/15", "2001:db8:198::/48"]);
        DnsHostCreateResult created = DnsHost.Create(config, new DnsHostOptions
        {
            Routing = new DnsHostRoutingOptions
            {
                Ipv6Enabled = false,
                Blocks =
                [
                    new DnsBlockRule(DnsDomainMatchKind.ExactDomain, "blocked-fake.test.invalid", DnsRcode.NameError),
                ],
            },
            FakeIp = new DnsHostFakeIpOptions
            {
                SessionId = "session-v6off",
                Rules = [new FakeIpDomainRule(DnsDomainMatchKind.DomainSuffix, "fake.test.invalid")],
                LeaseTtl = TimeSpan.FromSeconds(30),
            },
        });
        Assert.True(created.Succeeded, created.Error?.Message);
        await using DnsHost host = created.Host!;
        DnsHostStartResult started = await host.StartAsync();
        Assert.True(started.Succeeded, started.Error?.Message);
        IPEndPoint stub = started.UdpEndPoint!;
        FakeIpManager manager = host.FakeIpManager!;
        Assert.False(host.GetStatus().Ipv6Enabled);

        var noData = await HostStub.UdpQueryAsync(stub, TestDns.Query("fake.test.invalid", DnsRecordType.AAAA, id: 0x2201));
        Assert.Equal(DnsRcode.NoError, noData.Response.Rcode);
        Assert.True(noData.Response.AuthoritativeAnswer);
        Assert.Empty(noData.Response.Answers);
        Assert.Equal(0, manager.Count);
        Assert.Equal(0, upstream.QueryCount);

        var blockedA = await HostStub.UdpQueryAsync(stub, TestDns.Query("blocked-fake.test.invalid", id: 0x2202));
        Assert.Equal(DnsRcode.NameError, blockedA.Response.Rcode);
        Assert.Empty(blockedA.Response.Answers);
        var blockedAaaa = await HostStub.UdpQueryAsync(stub, TestDns.Query("blocked-fake.test.invalid", DnsRecordType.AAAA, id: 0x2203));
        Assert.Equal(DnsRcode.NameError, blockedAaaa.Response.Rcode);
        Assert.Empty(blockedAaaa.Response.Answers);
        Assert.Equal(0, manager.Count);
        Assert.Equal(0, upstream.QueryCount);

        var v4 = await HostStub.UdpQueryAsync(stub, TestDns.Query("fake.test.invalid", id: 0x2204));
        Assert.Equal(DnsRcode.NoError, v4.Response.Rcode);
        Assert.True(v4.Response.AuthoritativeAnswer);
        Assert.Equal(AddressFamily.InterNetwork, HostReply.Address(v4.Response).AddressFamily);
        Assert.Equal(1, manager.Count);
        var v6 = await HostStub.UdpQueryAsync(stub, TestDns.Query("other.fake.test.invalid", DnsRecordType.AAAA, id: 0x2205));
        Assert.Equal(DnsRcode.NoError, v6.Response.Rcode);
        Assert.True(v6.Response.AuthoritativeAnswer);
        Assert.Empty(v6.Response.Answers);
        Assert.Equal(1, manager.Count);
        Assert.Equal(0, upstream.QueryCount);
        Assert.Equal(0, Assert.Single(host.GetStatus().Pools).UpstreamQueries);
    }

    [Fact]
    public async Task ExhaustedFakeIpSpace_ReturnsServerFailure_WithoutUpstreamFallback()
    {
        await using var upstream = new LocalUdpDnsServer((_, _) =>
            ValueTask.FromException<DnsMessage?>(new Xunit.Sdk.XunitException("A Fake-IP name reached the physical upstream.")));
        DnsConfig config = HostConfig.One(
            HostConfig.Udp(upstream.Port),
            fakeIpEnabled: true,
            fakeIpPrefixes: ["198.18.0.0/30"]);
        DnsHostCreateResult created = DnsHost.Create(config, new DnsHostOptions
        {
            FakeIp = new DnsHostFakeIpOptions
            {
                SessionId = "session-small",
                Rules = [new FakeIpDomainRule(DnsDomainMatchKind.DomainSuffix, "fake.test.invalid")],
                LeaseTtl = TimeSpan.FromSeconds(30),
                MaxLeases = 4,
                MaxLeasesPerSession = 4,
                MaxAllocationAttempts = 4,
            },
        });
        Assert.True(created.Succeeded, created.Error?.Message);
        await using DnsHost host = created.Host!;
        DnsHostStartResult started = await host.StartAsync();
        Assert.True(started.Succeeded, started.Error?.Message);
        IPEndPoint stub = started.UdpEndPoint!;
        FakeIpManager manager = host.FakeIpManager!;
        IpPrefix prefix = IpPrefix.Parse("198.18.0.0/30");

        var first = await HostStub.UdpQueryAsync(stub, TestDns.Query("a.fake.test.invalid", id: 0x2301));
        var second = await HostStub.UdpQueryAsync(stub, TestDns.Query("b.fake.test.invalid", id: 0x2302));
        IPAddress firstAddress = HostReply.Address(first.Response);
        IPAddress secondAddress = HostReply.Address(second.Response);
        Assert.Equal(DnsRcode.NoError, first.Response.Rcode);
        Assert.Equal(DnsRcode.NoError, second.Response.Rcode);
        Assert.True(prefix.Contains(firstAddress));
        Assert.True(prefix.Contains(secondAddress));
        Assert.NotEqual(firstAddress, secondAddress);
        Assert.Equal(2, manager.Count);
        Assert.Equal(0, upstream.QueryCount);

        var exhausted = await HostStub.UdpQueryAsync(stub, TestDns.Query("c.fake.test.invalid", id: 0x2303));
        Assert.Equal(DnsRcode.ServerFailure, exhausted.Response.Rcode);
        Assert.Equal(0x2303, exhausted.Response.Id);
        Assert.Empty(exhausted.Response.Answers);
        Assert.Equal(2, manager.Count);
        Assert.Equal(0, upstream.QueryCount);
        Assert.False(manager.TryGetForward("session-small", DnsName.Parse("c.fake.test.invalid"), DnsRecordType.A, out _));

        var existing = await HostStub.UdpQueryAsync(stub, TestDns.Query("a.fake.test.invalid", id: 0x2304));
        Assert.Equal(DnsRcode.NoError, existing.Response.Rcode);
        Assert.Equal(firstAddress, HostReply.Address(existing.Response));
        Assert.Equal(2, manager.Count);
        Assert.Equal(0, upstream.QueryCount);

        var noV6 = await HostStub.UdpQueryAsync(stub, TestDns.Query("a.fake.test.invalid", DnsRecordType.AAAA, id: 0x2305));
        Assert.Equal(DnsRcode.NoError, noV6.Response.Rcode);
        Assert.Empty(noV6.Response.Answers);
        Assert.Equal(2, manager.Count);
        Assert.Equal(0, upstream.QueryCount);
        Assert.Equal(0, Assert.Single(host.GetStatus().Pools).UpstreamQueries);
        Assert.Equal(2, host.GetStatus().FakeIp!.LeaseCount);
    }
}
