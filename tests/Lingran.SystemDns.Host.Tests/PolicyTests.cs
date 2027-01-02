using Lingran.Config;

namespace Lingran.SystemDns.Host.Tests;

public sealed class PolicyTests
{
    [Fact]
    public void Encrypted_ip_literal_upstreams_with_trust_root_are_accepted()
    {
        DnsConfig dns = TestConfig.Custom(TestConfig.Doh("https://1.1.1.1/dns-query"), TestConfig.Dot("9.9.9.9"));
        Assert.Empty(SystemDnsPolicy.Validate(dns, dnsTrustRootSupplied: true));
        DnsConfig ipv6 = TestConfig.Custom(TestConfig.Doh("https://[2606:4700:4700::1111]/dns-query"));
        Assert.Empty(SystemDnsPolicy.Validate(ipv6, dnsTrustRootSupplied: true));
    }

    [Fact]
    public void Loopback_plaintext_upstreams_need_no_trust_root()
    {
        DnsConfig dns = TestConfig.Custom(TestConfig.Udp(5353), TestConfig.Tcp(5353, "::1"));
        Assert.Empty(SystemDnsPolicy.Validate(dns, dnsTrustRootSupplied: false));
    }

    [Fact]
    public void System_mode_is_rejected()
    {
        var issues = SystemDnsPolicy.Validate(new DnsConfig(), dnsTrustRootSupplied: true);
        SystemDnsPolicyIssue issue = Assert.Single(issues);
        Assert.Equal(SystemDnsPolicy.CustomDnsRequiredCode, issue.Code);
        Assert.Equal("$.dns.mode", issue.Path);
    }

    [Fact]
    public void Fake_ip_is_rejected()
    {
        DnsConfig dns = TestConfig.WithFakeIp(TestConfig.Custom(TestConfig.Udp(5353)));
        var issues = SystemDnsPolicy.Validate(dns, dnsTrustRootSupplied: false);
        Assert.Contains(issues, issue => issue.Code == SystemDnsPolicy.FakeIpUnsupportedCode);
    }

    [Fact]
    public void Remote_plaintext_and_hostname_upstreams_are_rejected()
    {
        DnsConfig dns = TestConfig.Custom(
            TestConfig.Udp(53, "8.8.8.8"),
            TestConfig.Tcp(53, "192.0.2.1"),
            TestConfig.Doh("https://dns.example.com/dns-query"),
            TestConfig.Dot("dns.example.com"));
        var issues = SystemDnsPolicy.Validate(dns, dnsTrustRootSupplied: true);
        Assert.Equal(4, issues.Count(issue => issue.Code == SystemDnsPolicy.EncryptedLoopbackUpstreamRequiredCode));
        Assert.All(issues, issue => Assert.NotEqual(SystemDnsPolicy.TrustRootRequiredCode, issue.Code));
    }

    [Fact]
    public void Encrypted_upstream_without_trust_root_is_rejected()
    {
        DnsConfig dns = TestConfig.Custom(TestConfig.Doh("https://1.1.1.1/dns-query"));
        var issues = SystemDnsPolicy.Validate(dns, dnsTrustRootSupplied: false);
        SystemDnsPolicyIssue issue = Assert.Single(issues);
        Assert.Equal(SystemDnsPolicy.TrustRootRequiredCode, issue.Code);
        Assert.Equal("$", issue.Path);
    }

    [Fact]
    public void Http_doh_is_rejected_as_not_an_ip_literal_https_endpoint()
    {
        DnsConfig dns = TestConfig.Custom(TestConfig.Doh("http://1.1.1.1/dns-query"));
        var issues = SystemDnsPolicy.Validate(dns, dnsTrustRootSupplied: true);
        Assert.Contains(issues, issue => issue.Code == SystemDnsPolicy.EncryptedLoopbackUpstreamRequiredCode);
    }
}
