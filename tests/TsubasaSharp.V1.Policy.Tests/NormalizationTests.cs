using System.Net.Sockets;

namespace TsubasaSharp.V1.Policy.Tests;

public sealed class NormalizationTests
{
    [Theory]
    [InlineData("ExAmple.COM.", "example.com")]
    [InlineData("  bücher.example  ", "xn--bcher-kva.example")]
    [InlineData("BÜCHER.example.", "xn--bcher-kva.example")]
    [InlineData("_service.Example.test", "_service.example.test")]
    public void Domain_normalization_trims_lowercases_idn_and_drops_trailing_dot(string input, string expected)
    {
        Assert.True(DomainName.TryNormalize(input, out string normalized));
        Assert.Equal(expected, normalized);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("*.example.com")]
    [InlineData("example.com/path")]
    [InlineData("192.0.2.1")]
    [InlineData("2001:db8::1")]
    [InlineData("example..com")]
    [InlineData("example .com")]
    public void Domain_normalization_rejects_missing_or_unsafe_forms(string? input)
    {
        Assert.False(DomainName.TryNormalize(input, out string normalized));
        Assert.Equal(string.Empty, normalized);
    }

    [Fact]
    public void Domain_normalization_rejects_overlong_label_and_name()
    {
        Assert.False(DomainName.TryNormalize(new string('a', 64) + ".example", out _));
        string name = string.Join('.', Enumerable.Repeat("abcdefghij", 26)) + ".com";
        Assert.True(name.Length > 253);
        Assert.False(DomainName.TryNormalize(name, out _));
    }

    [Fact]
    public void Suffix_normalization_removes_leading_dots_and_normalizes_case()
    {
        Assert.True(DomainName.TryNormalizeSuffix("..Example.COM.", out string normalized));
        Assert.Equal("example.com", normalized);
        Assert.False(DomainName.TryNormalizeSuffix("...", out _));
    }

    [Fact]
    public void Explicit_request_evidence_outranks_all_other_domain_sources()
    {
        FlowFacts facts = new FlowFactsBuilder()
            .SetHistoricalDomainHint("history.example")
            .AddTlsSniDomain("sni.example")
            .AddResolvedL3Domain("resolved.example")
            .SetExplicitRequestDomain("Request.Example.")
            .Build();

        Assert.Equal("request.example", facts.Domain.Value);
        Assert.Equal(DomainSource.ExplicitRequest, facts.Domain.Source);
        Assert.Equal(PolicyFactPriorities.ExplicitRequest, facts.Domain.Priority);
        Assert.False(facts.Domain.IsAmbiguous);
        Assert.Contains(facts.Domain.Candidates, e => e.Source == DomainSource.TlsSni && e.Value == "sni.example");
        Assert.Contains(facts.Domain.Candidates, e => e.Source == DomainSource.HistoryHint && e.Value == "history.example");
    }

    [Fact]
    public void Same_priority_domain_evidence_with_conflicting_values_is_unknown_not_guessed()
    {
        FlowFacts facts = new FlowFactsBuilder()
            .AddResolvedL3Domain("first.example", "sni")
            .AddResolvedL3Domain("second.example", "http-host")
            .Build();

        Assert.True(facts.Domain.IsAmbiguous);
        Assert.Null(facts.Domain.Value);
        Assert.False(facts.Domain.IsKnown);
        Assert.Equal(DomainSource.ResolvedL3, facts.Domain.Source);
        Assert.Contains(facts.Domain.Candidates, e => e.Value == "first.example");
        Assert.Contains(facts.Domain.Candidates, e => e.Value == "second.example");
    }

    [Fact]
    public void History_hint_is_lower_precedence_than_resolved_l3()
    {
        FlowFacts facts = new FlowFactsBuilder()
            .SetHistoricalDomainHint("history.example")
            .AddResolvedL3Domain("resolved.example", "sni")
            .Build();

        Assert.Equal("resolved.example", facts.Domain.Value);
        Assert.True(facts.Domain.Priority > DomainEvidence.HistoryHint("history.example").Priority);
    }

    [Fact]
    public void Missing_facts_and_origins_are_explicit()
    {
        FlowFacts empty = FlowFacts.Empty;
        Assert.Null(empty.Domain.Value);
        Assert.False(empty.DestinationAddress.HasValue);
        Assert.False(empty.DestinationPort.TryGet(out _));
        Assert.Empty(empty.Domain.Candidates);

        FactOrigin origin = FactOrigin.System("route-table");
        FlowFacts facts = new FlowFactsBuilder()
            .SetDestinationPort(443, origin)
            .SetNetworkType(NetworkType.Wifi, FactOrigin.Synthetic("lab"))
            .Build();

        Assert.True(facts.DestinationPort.TryGet(out int port));
        Assert.Equal(443, port);
        Assert.Equal(FactSource.SystemApi, facts.DestinationPort.Origin.Source);
        Assert.Equal(PolicyFactPriorities.SystemApi, facts.DestinationPort.Origin.Priority);
        Assert.Equal("route-table", facts.DestinationPort.Origin.Detail);
        Assert.Equal(FactSource.Synthetic, facts.NetworkType.Origin.Source);
    }

    [Theory]
    [InlineData("::ffff:192.0.2.5", "192.0.2.5")]
    [InlineData("::ffff:c000:0205", "192.0.2.5")]
    [InlineData("2001:0db8:0:0::1", "2001:db8::1")]
    public void Ip_addresses_are_normalized_including_mapped_ipv4(string input, string expected)
    {
        IPAddress normalized = IpAddressNormalizer.Parse(input);
        Assert.Equal(IPAddress.Parse(expected), normalized);
        Assert.Equal(expected, normalized.ToString());
    }

    [Theory]
    [InlineData("192.0.2.1%1")]
    [InlineData("fe80::1%7")]
    [InlineData("192.168.1")]
    [InlineData("192.0.2.256")]
    [InlineData("192.000.2.1")]
    [InlineData("")]
    public void Strict_ip_parser_rejects_zones_shorthand_overflow_and_leading_zero_octets(string input)
    {
        Assert.False(IpAddressNormalizer.TryParse(input, out _));
    }

    [Fact]
    public void Mapped_ipv6_cidr_becomes_an_ipv4_prefix_and_matches_both_representations()
    {
        IpPrefix mapped = IpPrefix.Parse("::ffff:192.0.2.0/120");
        Assert.Equal(AddressFamily.InterNetwork, mapped.AddressFamily);
        Assert.Equal(24, mapped.PrefixLength);
        Assert.Equal("192.0.2.0/24", mapped.ToString());
        Assert.True(mapped.Contains(IPAddress.Parse("192.0.2.99")));
        Assert.True(mapped.Contains(IPAddress.Parse("::ffff:192.0.2.99")));
        Assert.False(mapped.Contains(IPAddress.Parse("198.51.100.1")));
    }

    [Theory]
    [InlineData("192.0.2.0/33")]
    [InlineData("192.0.2.0/-1")]
    [InlineData("192.0.2.0/")]
    [InlineData("192.0.2.0/24/8")]
    [InlineData("2001:db8::/129")]
    [InlineData("2001:db8::/%")]
    [InlineData("example.com/24")]
    [InlineData("")]
    public void Cidr_parser_rejects_overflow_garbage_and_missing_lengths(string input)
    {
        Assert.False(IpPrefix.TryParse(input, out _));
    }

    [Theory]
    [InlineData("0.0.0.0/0", "0.0.0.0", true)]
    [InlineData("0.0.0.0/0", "255.255.255.255", true)]
    [InlineData("192.0.2.128/25", "192.0.2.127", false)]
    [InlineData("192.0.2.128/25", "192.0.2.128", true)]
    [InlineData("192.0.2.128/25", "192.0.2.255", true)]
    [InlineData("192.0.2.128/25", "198.51.100.1", false)]
    [InlineData("2001:db8::/32", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", true)]
    [InlineData("2001:db8::/32", "2001:db9::1", false)]
    [InlineData("2001:db8::/127", "2001:db8::1", true)]
    [InlineData("2001:db8::/127", "2001:db8::2", false)]
    [InlineData("2001:db8::/128", "2001:db8::", true)]
    [InlineData("2001:db8::/128", "2001:db8::1", false)]
    public void Cidr_boundaries_are_inclusive_and_family_safe(string prefix, string address, bool expected)
    {
        Assert.Equal(expected, IpPrefix.Parse(prefix).Contains(IPAddress.Parse(address)));
    }

    [Fact]
    public void Builder_rejects_invalid_port_and_build_freezes_prior_snapshot()
    {
        FlowFactsBuilder builder = new FlowFactsBuilder().SetDestinationPort(443).SetProcessName("browser");
        FlowFacts first = builder.Build();
        builder.SetDestinationPort(8443).SetProcessName("other");
        FlowFacts second = builder.Build();

        Assert.Equal(443, first.DestinationPort.Value);
        Assert.Equal("browser", first.ProcessName.Value);
        Assert.Equal(8443, second.DestinationPort.Value);
        Assert.Equal("other", second.ProcessName.Value);
        Assert.Throws<ArgumentOutOfRangeException>(() => new FlowFactsBuilder().SetDestinationPort(-1));
        Assert.Throws<ArgumentOutOfRangeException>(() => new FlowFactsBuilder().SetDestinationPort(65536));
    }

    [Fact]
    public void Clearing_a_fact_removes_previous_origin_and_value()
    {
        FlowFacts original = new FlowFactsBuilder()
            .SetDestinationAddress("192.0.2.1")
            .SetProcessName("browser")
            .SetExplicitRequestDomain("example.com")
            .Build();
        FlowFacts cleared = original.ToBuilder()
            .SetDestinationAddress((IPAddress?)null)
            .SetProcessName(null)
            .SetExplicitRequestDomain(null)
            .Build();

        Assert.False(cleared.DestinationAddress.HasValue);
        Assert.False(cleared.ProcessName.HasValue);
        Assert.Null(cleared.Domain.Value);
        Assert.True(original.DestinationAddress.HasValue);
    }
}
