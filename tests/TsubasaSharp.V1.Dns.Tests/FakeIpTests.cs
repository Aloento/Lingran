using System.Net;
using System.Net.Sockets;

// privacy-scan: allow-file ip.private ip.linklocal reason="Synthetic private IPv6 prefixes used only to verify reserved-address classification; no network operations or endpoints"

namespace TsubasaSharp.V1.Dns.Tests;

public sealed class FakeIpTests
{
    [Fact]
    public void FakeIp_DefaultPolicy_UsesReservedIPv4RangeAndDisablesIPv6()
    {
        var manager = new FakeIpManager();
        Assert.Equal(IpPrefix.Parse("198.18.0.0/15"), manager.Options.IPv4Prefix);
        Assert.Null(manager.Options.IPv6Prefix);
        Assert.False(manager.IsIpv6Enabled);
        Assert.Equal(TimeSpan.FromMinutes(5), manager.Options.LeaseTtl);

        DnsName domain = DnsName.Parse("Example.Test.");
        FakeIpLease lease = manager.GetOrCreate("session-a", domain, DnsRecordType.A);
        Assert.Equal("session-a", lease.SessionId);
        Assert.Equal("example.test", lease.Domain.ToCanonicalString());
        Assert.Equal(DnsRecordType.A, lease.RecordType);
        Assert.Equal(AddressFamily.InterNetwork, lease.Address.AddressFamily);
        Assert.True(manager.Options.IPv4Prefix.Contains(lease.Address));
        Assert.True(manager.IsVirtualAddress(lease.Address));
        Assert.Equal(manager.Options.LeaseTtl, lease.ExpiresAt - lease.CreatedAt);
        Assert.Equal(1, manager.Count);

        FakeIpAllocationException disabled = Assert.Throws<FakeIpAllocationException>(() =>
            manager.GetOrCreate("session-a", domain, DnsRecordType.AAAA));
        Assert.Equal(FakeIpAllocationFailure.Ipv6Disabled, disabled.Reason);
        Assert.Equal(1, manager.Count);

        FakeIpLookupResult admin = manager.Lookup(lease.Address);
        Assert.True(admin.IsFound);
        Assert.Same(lease, admin.Lease);
        Assert.True(manager.TryReverse(lease.Address, out FakeIpLease? reverse));
        Assert.Same(lease, reverse);
        Assert.Equal(FakeIpAddressKind.VirtualMapped, manager.Classify(lease.Address, "session-a"));
        Assert.Equal(FakeIpAddressKind.VirtualOtherSession, manager.Classify(lease.Address, "session-b"));
        Assert.False(manager.TryReverse(lease.Address, "session-b", out FakeIpLease? denied));
        Assert.Null(denied);

        IPAddress networkAddress = IPAddress.Parse("198.18.0.0");
        Assert.True(manager.IsVirtualAddress(networkAddress));
        Assert.NotEqual(lease.Address, networkAddress);
        Assert.Equal(FakeIpLookupStatus.Unmapped, manager.Lookup(networkAddress).Status);
        Assert.Equal(FakeIpAddressKind.VirtualUnmapped, manager.Classify(networkAddress, "session-a"));
        Assert.Equal(FakeIpAddressKind.RealAddress, manager.Classify(IPAddress.Parse("203.0.113.1"), "session-a"));
        Assert.False(manager.IsVirtualAddress(IPAddress.Parse("203.0.113.1")));
    }

    [Fact]
    public void FakeIp_CustomPrefixes_AllocateBothFamiliesAndEnforceProtectedRanges()
    {
        IpPrefix v4Prefix = IpPrefix.Parse("203.0.113.0/24");
        IpPrefix v6Prefix = IpPrefix.Parse("2001:db8:abcd::/64");
        var options = new FakeIpOptions { IPv4Prefix = v4Prefix, IPv6Prefix = v6Prefix };
        var manager = new FakeIpManager(options);
        Assert.True(manager.IsIpv6Enabled);

        FakeIpLease v4 = manager.GetOrCreate("session-a", DnsName.Parse("v4.fake.test"), DnsRecordType.A);
        FakeIpLease v6 = manager.GetOrCreate("session-a", DnsName.Parse("v6.fake.test"), DnsRecordType.AAAA);
        Assert.Equal(AddressFamily.InterNetwork, v4.Address.AddressFamily);
        Assert.Equal(AddressFamily.InterNetworkV6, v6.Address.AddressFamily);
        Assert.True(v4Prefix.Contains(v4.Address));
        Assert.True(v6Prefix.Contains(v6.Address));
        Assert.NotEqual(v4.Address, v6.Address);
        Assert.Equal(2, manager.Count);
        Assert.True(manager.Lookup(v6.Address, "session-a").IsFound);
        Assert.Equal(FakeIpAddressKind.VirtualOtherSession, manager.Classify(v6.Address, "session-b"));
        Assert.True(manager.Release(v6.Address, "session-a"));
        Assert.Equal(1, manager.Count);
        Assert.True(manager.IsVirtualAddress(v4.Address.MapToIPv6()));
        Assert.Equal(FakeIpAddressKind.VirtualMapped, manager.Classify(v4.Address.MapToIPv6(), "session-a"));

        string[] protectedV4Prefixes =
        [
            "0.0.0.0/8",
            "10.0.0.0/24",
            "127.0.0.0/24",
            "169.254.0.0/24",
            "172.16.0.0/24",
            "192.168.1.0/24",
            "224.0.0.0/24",
            "240.0.0.0/24",
        ];
        foreach (string cidr in protectedV4Prefixes)
        {
            var invalid = new FakeIpOptions { IPv4Prefix = IpPrefix.Parse(cidr) };
            Assert.Throws<ArgumentException>(() => new FakeIpManager(invalid));
        }

        string[] protectedV6Prefixes = ["fc00::/64", "fe80::/64", "ff02::/64"];
        foreach (string cidr in protectedV6Prefixes)
        {
            var invalid = new FakeIpOptions { IPv6Prefix = IpPrefix.Parse(cidr) };
            Assert.Throws<ArgumentException>(() => new FakeIpManager(invalid));
        }

        Assert.Throws<ArgumentException>(() => new FakeIpManager(new FakeIpOptions { IPv4Prefix = IpPrefix.Parse("203.0.113.0/31") }));
        Assert.Throws<ArgumentException>(() => new FakeIpManager(new FakeIpOptions { IPv4Prefix = IpPrefix.Parse("203.0.113.0/4") }));
        Assert.Throws<ArgumentException>(() => new FakeIpManager(new FakeIpOptions { IPv6Prefix = IpPrefix.Parse("2001:db8::/15") }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new FakeIpManager(new FakeIpOptions { LeaseTtl = TimeSpan.Zero }));
    }

    [Fact]
    public void FakeIp_DefaultTtlIsFixedAndExpiryReplacesLease()
    {
        var clock = new ManualTimeProvider();
        var options = new FakeIpOptions
        {
            IPv4Prefix = IpPrefix.Parse("203.0.113.0/24"),
            LeaseTtl = TimeSpan.FromSeconds(30),
            TimeProvider = clock,
        };
        var manager = new FakeIpManager(options);
        DnsName domain = DnsName.Parse("ttl.fake.test");
        FakeIpLease first = manager.GetOrCreate("s1", domain, DnsRecordType.A);
        Assert.Equal(clock.GetUtcNow(), first.CreatedAt);
        Assert.Equal(clock.GetUtcNow().AddSeconds(30), first.ExpiresAt);

        clock.Advance(TimeSpan.FromSeconds(10));
        FakeIpLease renewed = manager.GetOrCreate("s1", DnsName.Parse("TTL.FAKE.TEST"), DnsRecordType.A);
        Assert.Same(first, renewed);
        Assert.Equal(first.ExpiresAt, renewed.ExpiresAt);
        Assert.Equal(TimeSpan.FromSeconds(20), manager.GetRemainingTtl(renewed));
        Assert.True(manager.TryGetForward("s1", domain, DnsRecordType.A, out FakeIpLease? forward));
        Assert.Same(first, forward);

        clock.Advance(TimeSpan.FromSeconds(20));
        Assert.Equal(TimeSpan.Zero, manager.GetRemainingTtl(first));
        Assert.False(manager.TryGetForward("s1", domain, DnsRecordType.A, out FakeIpLease? expired));
        Assert.Null(expired);
        Assert.Equal(0, manager.Count);
        FakeIpLease second = manager.GetOrCreate("s1", domain, DnsRecordType.A);
        Assert.NotSame(first, second);
        Assert.Equal(clock.GetUtcNow(), second.CreatedAt);
        Assert.Equal(clock.GetUtcNow().AddSeconds(30), second.ExpiresAt);
        Assert.Equal(1, manager.Count);
        Assert.True(manager.Lookup(second.Address, "s1").IsFound);
    }

    [Fact]
    public void FakeIp_LookupAndReleaseHonorSessionBoundariesAndExpiry()
    {
        var clock = new ManualTimeProvider();
        var manager = new FakeIpManager(new FakeIpOptions
        {
            IPv4Prefix = IpPrefix.Parse("203.0.113.0/24"),
            LeaseTtl = TimeSpan.FromSeconds(20),
            TimeProvider = clock,
        });
        FakeIpLease lease = manager.GetOrCreate("owner", DnsName.Parse("owner.fake.test"), DnsRecordType.A);
        manager.GetOrCreate("other", DnsName.Parse("other.fake.test"), DnsRecordType.A);
        Assert.Equal(2, manager.Count);

        FakeIpLookupResult mismatch = manager.Lookup(lease.Address, "other");
        Assert.Equal(FakeIpLookupStatus.SessionMismatch, mismatch.Status);
        Assert.False(mismatch.IsFound);
        Assert.Same(lease, mismatch.Lease);
        Assert.False(manager.Release(lease.Address, "other"));
        Assert.Equal(2, manager.Count);
        Assert.False(manager.Release("other", lease.Domain, DnsRecordType.A));
        Assert.True(manager.Release(lease.Address, "owner"));
        Assert.Equal(1, manager.Count);
        Assert.False(manager.Release(lease.Address, "owner"));
        Assert.Equal(FakeIpLookupStatus.Unmapped, manager.Lookup(lease.Address, "owner").Status);
        Assert.Equal(FakeIpAddressKind.VirtualUnmapped, manager.Classify(lease.Address, "owner"));

        manager.GetOrCreate("other2", DnsName.Parse("other2.fake.test"), DnsRecordType.A);
        Assert.Equal(1, manager.ReleaseSession("other"));
        Assert.Equal(1, manager.Count);
        Assert.Equal(1, manager.ReleaseSession("other2"));
        Assert.Equal(0, manager.Count);

        FakeIpLease expiring = manager.GetOrCreate("expiring", DnsName.Parse("expire.fake.test"), DnsRecordType.A);
        FakeIpLease classified = manager.GetOrCreate("classified", DnsName.Parse("classified.fake.test"), DnsRecordType.A);
        clock.Advance(TimeSpan.FromSeconds(20));
        Assert.Equal(FakeIpAddressKind.VirtualExpired, manager.Classify(classified.Address, "classified"));
        Assert.Equal(FakeIpLookupStatus.Unmapped, manager.Lookup(classified.Address, "classified").Status);
        FakeIpLookupResult expired = manager.Lookup(expiring.Address, "expiring");
        Assert.Equal(FakeIpLookupStatus.Expired, expired.Status);
        Assert.False(expired.IsFound);
        Assert.Same(expiring, expired.Lease);
        Assert.Equal(0, manager.Count);
        Assert.Equal(FakeIpLookupStatus.Unmapped, manager.Lookup(expiring.Address, "expiring").Status);
    }

    [Fact]
    public void FakeIp_CapsAndExhaustionFailClosed()
    {
        var sessionLimited = new FakeIpManager(new FakeIpOptions
        {
            IPv4Prefix = IpPrefix.Parse("203.0.113.0/24"),
            MaxLeases = 10,
            MaxLeasesPerSession = 2,
        });
        sessionLimited.GetOrCreate("s1", DnsName.Parse("one.fake.test"), DnsRecordType.A);
        sessionLimited.GetOrCreate("s1", DnsName.Parse("two.fake.test"), DnsRecordType.A);
        FakeIpAllocationException sessionError = Assert.Throws<FakeIpAllocationException>(() =>
            sessionLimited.GetOrCreate("s1", DnsName.Parse("three.fake.test"), DnsRecordType.A));
        Assert.Equal(FakeIpAllocationFailure.SessionLimitExceeded, sessionError.Reason);
        Assert.Equal(2, sessionLimited.Count);
        sessionLimited.GetOrCreate("s2", DnsName.Parse("three.fake.test"), DnsRecordType.A);
        Assert.Equal(3, sessionLimited.Count);

        var globalLimited = new FakeIpManager(new FakeIpOptions
        {
            IPv4Prefix = IpPrefix.Parse("203.0.113.0/24"),
            MaxLeases = 2,
            MaxLeasesPerSession = 10,
        });
        globalLimited.GetOrCreate("a", DnsName.Parse("a.fake.test"), DnsRecordType.A);
        globalLimited.GetOrCreate("b", DnsName.Parse("b.fake.test"), DnsRecordType.A);
        FakeIpAllocationException globalError = Assert.Throws<FakeIpAllocationException>(() =>
            globalLimited.GetOrCreate("c", DnsName.Parse("c.fake.test"), DnsRecordType.A));
        Assert.Equal(FakeIpAllocationFailure.GlobalLimitExceeded, globalError.Reason);
        Assert.Equal(2, globalLimited.Count);

        IpPrefix tiny = IpPrefix.Parse("203.0.113.0/30");
        var exhausted = new FakeIpManager(new FakeIpOptions
        {
            IPv4Prefix = tiny,
            MaxLeases = 10,
            MaxLeasesPerSession = 10,
            MaxAllocationAttempts = 10,
        });
        FakeIpLease first = exhausted.GetOrCreate("s", DnsName.Parse("one.tiny.test"), DnsRecordType.A);
        FakeIpLease second = exhausted.GetOrCreate("s", DnsName.Parse("two.tiny.test"), DnsRecordType.A);
        Assert.NotEqual(first.Address, second.Address);
        Assert.True(tiny.Contains(first.Address));
        Assert.True(tiny.Contains(second.Address));
        Assert.NotEqual(IPAddress.Parse("203.0.113.0"), first.Address);
        Assert.NotEqual(IPAddress.Parse("203.0.113.0"), second.Address);
        Assert.NotEqual(IPAddress.Parse("203.0.113.3"), first.Address);
        Assert.NotEqual(IPAddress.Parse("203.0.113.3"), second.Address);
        FakeIpAllocationException spaceError = Assert.Throws<FakeIpAllocationException>(() =>
            exhausted.GetOrCreate("other", DnsName.Parse("three.tiny.test"), DnsRecordType.A));
        Assert.Equal(FakeIpAllocationFailure.AddressSpaceExhausted, spaceError.Reason);
        Assert.Equal(2, exhausted.Count);
        Assert.True(exhausted.Lookup(first.Address, "s").IsFound);
        Assert.True(exhausted.Lookup(second.Address, "s").IsFound);
    }

    [Fact]
    public async Task FakeIp_ConcurrentAllocationProducesUniqueLiveLeases()
    {
        IpPrefix v4Prefix = IpPrefix.Parse("203.0.113.0/24");
        IpPrefix v6Prefix = IpPrefix.Parse("2001:db8:1::/64");
        var manager = new FakeIpManager(new FakeIpOptions
        {
            IPv4Prefix = v4Prefix,
            IPv6Prefix = v6Prefix,
            MaxLeases = 1000,
            MaxLeasesPerSession = 1000,
        });
        Task<FakeIpLease>[] tasks = Enumerable.Range(0, 64).Select(i => Task.Run(() =>
            manager.GetOrCreate("session-" + (i % 4).ToString(), DnsName.Parse($"host{i}.fake.test"),
                i % 2 == 0 ? DnsRecordType.A : DnsRecordType.AAAA))).ToArray();
        FakeIpLease[] leases = await Task.WhenAll(tasks);
        Assert.Equal(64, leases.Select(lease => lease.Address.ToString()).Distinct().Count());
        Assert.Equal(64, manager.Count);
        foreach (FakeIpLease lease in leases)
        {
            Assert.True((lease.RecordType == DnsRecordType.A ? v4Prefix : v6Prefix).Contains(lease.Address));
            Assert.True(manager.Lookup(lease.Address, lease.SessionId).IsFound);
        }

        Task<FakeIpLease>[] duplicates = Enumerable.Range(0, 32).Select(_ => Task.Run(() =>
            manager.GetOrCreate("shared", DnsName.Parse("same.fake.test"), DnsRecordType.A))).ToArray();
        FakeIpLease[] same = await Task.WhenAll(duplicates);
        Assert.Single(same.Select(lease => lease.Address.ToString()).Distinct());
        Assert.All(same, lease => Assert.Same(same[0], lease));
        Assert.Equal(65, manager.Count);
    }

    [Fact]
    public void FakeIp_StateIsInstanceLocalAndClearedMappingsStayFailClosed()
    {
        var options = new FakeIpOptions { IPv4Prefix = IpPrefix.Parse("203.0.113.0/24") };
        var first = new FakeIpManager(options);
        DnsName domain = DnsName.Parse("state.fake.test");
        FakeIpLease lease = first.GetOrCreate("s", domain, DnsRecordType.A);
        var restarted = new FakeIpManager(options);
        Assert.True(restarted.IsVirtualAddress(lease.Address));
        Assert.Equal(FakeIpLookupStatus.Unmapped, restarted.Lookup(lease.Address).Status);
        Assert.Equal(FakeIpAddressKind.VirtualUnmapped, restarted.Classify(lease.Address, "s"));
        Assert.False(restarted.TryGetForward("s", domain, DnsRecordType.A, out _));
        Assert.True(first.Lookup(lease.Address).IsFound);

        FakeIpLease fresh = restarted.GetOrCreate("s", domain, DnsRecordType.A);
        Assert.NotSame(lease, fresh);
        Assert.Equal(1, restarted.Count);
        Assert.Equal(1, first.Count);
        first.Clear();
        Assert.Equal(0, first.Count);
        Assert.Equal(FakeIpLookupStatus.Unmapped, first.Lookup(lease.Address).Status);
        Assert.True(restarted.Lookup(fresh.Address).IsFound);
    }

    [Fact]
    public void FakeIpReverseParser_RejectsAmbiguousOrMalformedNames()
    {
        Assert.False(FakeIpDnsResolver.TryParseReverseAddress(DnsName.Parse("1.2.3.in-addr.arpa"), out IPAddress? parsed));
        Assert.Null(parsed);
        Assert.False(FakeIpDnsResolver.TryParseReverseAddress(DnsName.Parse("01.2.0.192.in-addr.arpa"), out parsed));
        Assert.Null(parsed);
        Assert.False(FakeIpDnsResolver.TryParseReverseAddress(DnsName.Parse("256.2.0.192.in-addr.arpa"), out parsed));
        Assert.Null(parsed);
        Assert.False(FakeIpDnsResolver.TryParseReverseAddress(DnsName.Parse("1.2.3.4.5.in-addr.arpa"), out parsed));
        Assert.Null(parsed);
        Assert.False(FakeIpDnsResolver.TryParseReverseAddress(DnsName.Parse("1.2.3.4.in-addr.arpa.example"), out parsed));
        Assert.Null(parsed);
        // privacy-scan: allow-next-line ip.public reason="Reversed RFC 5737 documentation address in a DNS reverse-name fixture; no query or endpoint"
        Assert.True(FakeIpDnsResolver.TryParseReverseAddress(DnsName.Parse("1.2.0.192.in-addr.arpa"), out parsed));
        Assert.Equal(IPAddress.Parse("192.0.2.1"), parsed);

        IPAddress v6 = IPAddress.Parse("2001:db8::1");
        string reverseV6 = TestDns.ReverseName(v6).ToCanonicalString();
        Assert.True(FakeIpDnsResolver.TryParseReverseAddress(DnsName.Parse(reverseV6), out parsed));
        Assert.Equal(v6, parsed);
        string badV6 = "g" + reverseV6[1..];
        Assert.False(FakeIpDnsResolver.TryParseReverseAddress(DnsName.Parse(badV6), out parsed));
        Assert.Null(parsed);
        Assert.False(FakeIpDnsResolver.TryParseReverseAddress(DnsName.Parse("0.0.ip6.arpa"), out parsed));
        Assert.Null(parsed);
    }

    [Fact]
    public async Task FakeIpDnsResolver_SynthesizesOnlyConfiguredFakeDomainsWithoutUpstreamIo()
    {
        var clock = new ManualTimeProvider();
        FakeUpstream upstream = FakeUpstream.AnswerA("203.0.113.1");
        var remote = new DnsPool("remote", upstream);
        var router = new DnsRouter([remote], new DnsRouterOptions("remote"));
        var manager = new FakeIpManager(new FakeIpOptions
        {
            IPv4Prefix = IpPrefix.Parse("203.0.113.0/24"),
            LeaseTtl = TimeSpan.FromSeconds(300),
            TimeProvider = clock,
        });
        var resolver = new FakeIpDnsResolver(router, manager, "session-a",
            [new FakeIpDomainRule(DnsDomainMatchKind.DomainSuffix, "fake.test")]);
        Assert.True(resolver.IsEnabled);
        Assert.Equal("session-a", resolver.SessionId);
        Assert.Same(router, resolver.Router);
        Assert.Same(manager, resolver.Manager);

        DnsMessage? first = await resolver.ResolveAsync(TestDns.Query("api.fake.test", id: 0x7101));
        Assert.NotNull(first);
        Assert.Equal(DnsRcode.NoError, first.Rcode);
        Assert.True(first.AuthoritativeAnswer);
        Assert.Equal(0x7101, first.Id);
        IPAddress synthetic = AnswerAddress(first);
        Assert.True(manager.Options.IPv4Prefix.Contains(synthetic));
        Assert.Equal(300u, Assert.Single(first.Answers).Ttl);
        Assert.Equal(0, upstream.Calls);
        Assert.Equal(1, manager.Count);

        DnsMessage? second = await resolver.ResolveAsync(TestDns.Query("API.FAKE.TEST", id: 0x7102));
        Assert.NotNull(second);
        Assert.Equal(synthetic, AnswerAddress(second));
        Assert.Equal(0x7102, second.Id);
        clock.Advance(TimeSpan.FromSeconds(10));
        DnsMessage? third = await resolver.ResolveAsync(TestDns.Query("api.fake.test", id: 0x7103));
        Assert.NotNull(third);
        Assert.Equal(synthetic, AnswerAddress(third));
        Assert.Equal(290u, Assert.Single(third.Answers).Ttl);
        Assert.Equal(1, manager.Count);
        Assert.Equal(0, upstream.Calls);

        DnsMessage? v6NoData = await resolver.ResolveAsync(TestDns.Query("api.fake.test", DnsRecordType.AAAA, id: 0x7104));
        Assert.NotNull(v6NoData);
        Assert.Equal(DnsRcode.NoError, v6NoData.Rcode);
        Assert.True(v6NoData.AuthoritativeAnswer);
        Assert.Empty(v6NoData.Answers);
        Assert.Equal(0x7104, v6NoData.Id);
        Assert.Equal(1, manager.Count);

        DnsMessage? https = await resolver.ResolveAsync(TestDns.Query("api.fake.test", DnsRecordType.HTTPS, id: 0x7105));
        Assert.NotNull(https);
        Assert.Equal(DnsRcode.NoError, https.Rcode);
        Assert.True(https.AuthoritativeAnswer);
        Assert.Empty(https.Answers);
        Assert.Equal(0x7105, https.Id);
        DnsMessage? any = await resolver.ResolveAsync(TestDns.Query("api.fake.test", DnsRecordType.ANY, id: 0x7106));
        Assert.NotNull(any);
        Assert.Equal(DnsRcode.Refused, any.Rcode);
        Assert.Equal(0, upstream.Calls);
        Assert.Equal(1, manager.Count);

        DnsMessage? delegated = await resolver.ResolveAsync(TestDns.Query("www.example.test", id: 0x7107));
        Assert.NotNull(delegated);
        Assert.Equal(IPAddress.Parse("203.0.113.1"), AnswerAddress(delegated));
        Assert.False(delegated.AuthoritativeAnswer);
        Assert.Equal(1, upstream.Calls);
        Assert.Equal(1, manager.Count);
    }

    [Fact]
    public async Task FakeIpDnsResolver_Ipv6RequiresBothManagerAndRouterPolicies()
    {
        var clock = new ManualTimeProvider();
        FakeUpstream upstream = FakeUpstream.Fail();
        var pool = new DnsPool("remote", upstream);
        IpPrefix v4Prefix = IpPrefix.Parse("203.0.113.0/24");
        IpPrefix v6Prefix = IpPrefix.Parse("2001:db8:beef::/64");
        var manager = new FakeIpManager(new FakeIpOptions
        {
            IPv4Prefix = v4Prefix,
            IPv6Prefix = v6Prefix,
            TimeProvider = clock,
        });
        FakeIpDomainRule[] rules = [new(DnsDomainMatchKind.DomainSuffix, "fake.test")];
        var routerV6Off = new DnsRouter([pool], new DnsRouterOptions("remote") { Ipv6Enabled = false });
        var boundWithRouterOff = new FakeIpDnsResolver(routerV6Off, manager, "s-off", rules);
        DnsMessage? a = await boundWithRouterOff.ResolveAsync(TestDns.Query("v4.fake.test", DnsRecordType.A));
        Assert.NotNull(a);
        Assert.True(v4Prefix.Contains(AnswerAddress(a)));
        DnsMessage? aaaaOff = await boundWithRouterOff.ResolveAsync(TestDns.Query("v6.fake.test", DnsRecordType.AAAA));
        Assert.NotNull(aaaaOff);
        Assert.Equal(DnsRcode.NoError, aaaaOff.Rcode);
        Assert.True(aaaaOff.AuthoritativeAnswer);
        Assert.Empty(aaaaOff.Answers);
        Assert.Equal(1, manager.Count);
        Assert.Equal(0, upstream.Calls);

        var routerOn = new DnsRouter([pool], new DnsRouterOptions("remote"));
        var boundOn = new FakeIpDnsResolver(routerOn, manager, "s-on", rules);
        DnsMessage? aaaaOn = await boundOn.ResolveAsync(TestDns.Query("v6.fake.test", DnsRecordType.AAAA, id: 0x7201));
        Assert.NotNull(aaaaOn);
        Assert.Equal(DnsRcode.NoError, aaaaOn.Rcode);
        Assert.True(aaaaOn.AuthoritativeAnswer);
        IPAddress syntheticV6 = AnswerAddress(aaaaOn);
        Assert.Equal(AddressFamily.InterNetworkV6, syntheticV6.AddressFamily);
        Assert.True(v6Prefix.Contains(syntheticV6));
        Assert.Equal(2, manager.Count);
        Assert.Equal(FakeIpLookupStatus.Found, manager.Lookup(syntheticV6, "s-on").Status);
        Assert.Equal(0, upstream.Calls);

        var managerWithoutV6 = new FakeIpManager(new FakeIpOptions
        {
            IPv4Prefix = v4Prefix,
            TimeProvider = clock,
        });
        var boundWithManagerOff = new FakeIpDnsResolver(routerOn, managerWithoutV6, "s-no-v6", rules);
        DnsMessage? aaaaManagerOff = await boundWithManagerOff.ResolveAsync(
            TestDns.Query("v6.fake.test", DnsRecordType.AAAA, id: 0x7202));
        Assert.NotNull(aaaaManagerOff);
        Assert.Equal(DnsRcode.NoError, aaaaManagerOff.Rcode);
        Assert.True(aaaaManagerOff.AuthoritativeAnswer);
        Assert.Empty(aaaaManagerOff.Answers);
        Assert.Equal(0, managerWithoutV6.Count);
        Assert.Equal(0, upstream.Calls);
    }

    [Fact]
    public async Task FakeIpDnsResolver_BlockAndRecursionRulesWinWithoutAllocation()
    {
        FakeUpstream upstream = FakeUpstream.AnswerA("203.0.113.1");
        var pool = new DnsPool("remote", upstream);
        var router = new DnsRouter([pool], new DnsRouterOptions("remote"), new DnsRoutingConfiguration(blocks:
        [
            new DnsBlockRule(DnsDomainMatchKind.Keyword, "blocked", DnsRcode.Refused),
            new DnsBlockRule(DnsDomainMatchKind.ExactDomain, "stolen.fake.test", DnsRcode.NameError),
        ]));
        var manager = new FakeIpManager(new FakeIpOptions { IPv4Prefix = IpPrefix.Parse("203.0.113.0/24") });
        var resolver = new FakeIpDnsResolver(router, manager, "session-a",
            [new FakeIpDomainRule(DnsDomainMatchKind.DomainSuffix, "fake.test")]);

        DnsMessage? blocked = await resolver.ResolveAsync(TestDns.Query("api.blocked.fake.test", id: 0x7301));
        Assert.NotNull(blocked);
        Assert.Equal(DnsRcode.Refused, blocked.Rcode);
        DnsMessage? exact = await resolver.ResolveAsync(TestDns.Query("stolen.fake.test", id: 0x7302));
        Assert.NotNull(exact);
        Assert.Equal(DnsRcode.NameError, exact.Rcode);
        DnsMessage? rdFalse = await resolver.ResolveAsync(TestDns.Query("api.fake.test", recursionDesired: false, id: 0x7303));
        Assert.NotNull(rdFalse);
        Assert.Equal(DnsRcode.Refused, rdFalse.Rcode);
        Assert.Equal(0, manager.Count);
        Assert.Equal(0, upstream.Calls);

        DnsMessage? allowed = await resolver.ResolveAsync(TestDns.Query("api.fake.test", id: 0x7304));
        Assert.NotNull(allowed);
        Assert.Equal(DnsRcode.NoError, allowed.Rcode);
        Assert.True(allowed.AuthoritativeAnswer);
        Assert.True(manager.Options.IPv4Prefix.Contains(AnswerAddress(allowed)));
        Assert.Equal(1, manager.Count);
        Assert.Equal(0, upstream.Calls);
    }

    [Fact]
    public async Task FakeIpDnsResolver_ReverseQueriesUseSessionBoundLiveLeaseOnly()
    {
        var clock = new ManualTimeProvider();
        FakeUpstream upstream = new((query, _) =>
        {
            if (query.Questions[0].Type == DnsRecordType.PTR)
            {
                DnsMessage response = TestDns.Reply(query);
                response.Answers.Add(DnsRecord.CreatePtr(query.Questions[0].Name, DnsName.Parse("real.example"), 120));
                return ValueTask.FromResult(response);
            }

            return ValueTask.FromResult(TestDns.AnswerA(query, "203.0.113.1"));
        });
        var pool = new DnsPool("remote", upstream);
        var router = new DnsRouter([pool], new DnsRouterOptions("remote"));
        var manager = new FakeIpManager(new FakeIpOptions
        {
            IPv4Prefix = IpPrefix.Parse("203.0.113.0/24"),
            IPv6Prefix = IpPrefix.Parse("2001:db8:abcd::/64"),
            LeaseTtl = TimeSpan.FromSeconds(60),
            TimeProvider = clock,
        });
        FakeIpDomainRule[] rules = [new(DnsDomainMatchKind.DomainSuffix, "fake.test")];
        var resolverA = new FakeIpDnsResolver(router, manager, "session-a", rules);
        var resolverB = new FakeIpDnsResolver(router, manager, "session-b", rules);

        FakeIpLease v4Lease = manager.GetOrCreate("session-a", DnsName.Parse("owner.fake.test"), DnsRecordType.A);
        FakeIpLease v6Lease = manager.GetOrCreate("session-a", DnsName.Parse("owner.fake.test"), DnsRecordType.AAAA);
        string reverseV4 = TestDns.ReverseName(v4Lease.Address).ToCanonicalString();
        string reverseV6 = TestDns.ReverseName(v6Lease.Address).ToCanonicalString();

        DnsMessage? ptrV4 = await resolverA.ResolveAsync(TestDns.Query(reverseV4, DnsRecordType.PTR, id: 0x7401));
        Assert.NotNull(ptrV4);
        Assert.Equal(DnsRcode.NoError, ptrV4.Rcode);
        Assert.True(ptrV4.AuthoritativeAnswer);
        Assert.Equal(0x7401, ptrV4.Id);
        Assert.Equal("owner.fake.test", PointerTarget(ptrV4));
        Assert.Equal(60u, Assert.Single(ptrV4.Answers).Ttl);
        DnsMessage? ptrV6 = await resolverA.ResolveAsync(TestDns.Query(reverseV6, DnsRecordType.PTR, id: 0x7402));
        Assert.NotNull(ptrV6);
        Assert.Equal(DnsRcode.NoError, ptrV6.Rcode);
        Assert.True(ptrV6.AuthoritativeAnswer);
        Assert.Equal("owner.fake.test", PointerTarget(ptrV6));
        Assert.Equal(60u, Assert.Single(ptrV6.Answers).Ttl);
        Assert.Equal(0, upstream.Calls);

        DnsMessage? otherSession = await resolverB.ResolveAsync(TestDns.Query(reverseV4, DnsRecordType.PTR, id: 0x7403));
        Assert.NotNull(otherSession);
        Assert.Equal(DnsRcode.NameError, otherSession.Rcode);
        Assert.Empty(otherSession.Answers);
        Assert.Equal(0, upstream.Calls);
        Assert.True(manager.Lookup(v4Lease.Address, "session-a").IsFound);

        DnsMessage? nonInternet = await resolverA.ResolveAsync(
            TestDns.Query(reverseV4, DnsRecordType.PTR, @class: DnsClass.CH, id: 0x7404));
        Assert.NotNull(nonInternet);
        Assert.Equal(DnsRcode.NoError, nonInternet.Rcode);
        Assert.True(nonInternet.AuthoritativeAnswer);
        Assert.Empty(nonInternet.Answers);
        Assert.Equal(0, upstream.Calls);

        FakeIpLease released = manager.GetOrCreate("session-a", DnsName.Parse("released.fake.test"), DnsRecordType.A);
        string reverseReleased = TestDns.ReverseName(released.Address).ToCanonicalString();
        Assert.True(manager.Release(released.Address, "session-a"));
        DnsMessage? unmapped = await resolverA.ResolveAsync(TestDns.Query(reverseReleased, DnsRecordType.PTR, id: 0x7405));
        Assert.NotNull(unmapped);
        Assert.Equal(DnsRcode.NameError, unmapped.Rcode);
        Assert.Empty(unmapped.Answers);
        Assert.Equal(0, upstream.Calls);

        DnsName realReverse = TestDns.ReverseName(IPAddress.Parse("198.51.100.55"));
        DnsMessage? realPtr = await resolverA.ResolveAsync(TestDns.Query(realReverse.ToCanonicalString(), DnsRecordType.PTR, id: 0x7406));
        Assert.NotNull(realPtr);
        Assert.Equal(DnsRcode.NoError, realPtr.Rcode);
        Assert.False(realPtr.AuthoritativeAnswer);
        Assert.Equal("real.example", PointerTarget(realPtr));
        Assert.Equal(1, upstream.Calls);

        FakeIpLease expiring = manager.GetOrCreate("session-a", DnsName.Parse("expiring.fake.test"), DnsRecordType.A);
        string reverseExpiring = TestDns.ReverseName(expiring.Address).ToCanonicalString();
        clock.Advance(TimeSpan.FromSeconds(61));
        DnsMessage? expired = await resolverA.ResolveAsync(TestDns.Query(reverseExpiring, DnsRecordType.PTR, id: 0x7407));
        Assert.NotNull(expired);
        Assert.Equal(DnsRcode.NameError, expired.Rcode);
        Assert.Empty(expired.Answers);
        Assert.Equal(1, upstream.Calls);
        Assert.Equal(FakeIpLookupStatus.Unmapped, manager.Lookup(expiring.Address, "session-a").Status);
    }

    [Fact]
    public async Task FakeIpDnsResolver_AllocationFailureReturnsExplicitServerFailure()
    {
        FakeUpstream upstream = FakeUpstream.AnswerA("203.0.113.1");
        var pool = new DnsPool("remote", upstream);
        var router = new DnsRouter([pool], new DnsRouterOptions("remote"));
        var manager = new FakeIpManager(new FakeIpOptions
        {
            IPv4Prefix = IpPrefix.Parse("203.0.113.0/30"),
            MaxLeases = 10,
            MaxLeasesPerSession = 10,
            MaxAllocationAttempts = 10,
        });
        var resolver = new FakeIpDnsResolver(router, manager, "session-a",
            [new FakeIpDomainRule(DnsDomainMatchKind.DomainSuffix, "fake.test")]);
        DnsMessage? first = await resolver.ResolveAsync(TestDns.Query("one.fake.test", id: 0x7501));
        DnsMessage? second = await resolver.ResolveAsync(TestDns.Query("two.fake.test", id: 0x7502));
        Assert.NotNull(first);
        Assert.NotNull(second);
        Assert.NotEqual(AnswerAddress(first), AnswerAddress(second));
        Assert.Equal(2, manager.Count);

        DnsMessage query = TestDns.Query("three.fake.test", id: 0x7503);
        DnsMessage? failed = await resolver.ResolveAsync(query);
        Assert.NotNull(failed);
        Assert.Equal(DnsRcode.ServerFailure, failed.Rcode);
        Assert.Equal(query.Id, failed.Id);
        Assert.True(Assert.Single(failed.Questions).Matches(query.Questions[0]));
        Assert.Equal(2, manager.Count);
        Assert.Equal(0, upstream.Calls);

        DnsMessage? repeated = await resolver.ResolveAsync(TestDns.Query("one.fake.test", id: 0x7504));
        Assert.NotNull(repeated);
        Assert.Equal(DnsRcode.NoError, repeated.Rcode);
        Assert.Equal(AnswerAddress(first), AnswerAddress(repeated));
        Assert.Equal(2, manager.Count);
        Assert.Equal(0, upstream.Calls);
    }

    private static IPAddress AnswerAddress(DnsMessage response)
    {
        DnsRecord record = Assert.Single(response.Answers);
        Assert.True(record.TryGetAddress(out IPAddress? address));
        Assert.NotNull(address);
        return address;
    }

    private static string PointerTarget(DnsMessage response)
    {
        DnsRecord record = Assert.Single(response.Answers);
        Assert.Equal(DnsRecordType.PTR, record.Type);
        Assert.True(record.TryGetSingleName(out DnsName? target));
        Assert.NotNull(target);
        return target.ToCanonicalString();
    }
}
