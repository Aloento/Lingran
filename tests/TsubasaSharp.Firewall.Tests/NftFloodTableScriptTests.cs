using System.Text.RegularExpressions;

namespace TsubasaSharp.Firewall.Tests;

public sealed class NftFloodTableScriptTests
{
    [Fact]
    public void CreateScript_IsolatedTableWithDocumentedPerSourceAndGlobalLimits()
    {
        var limits = new FloodProtectionLimits
        {
            PerSourcePacketsPerSecond = 123,
            PerSourceBurst = 456,
            GlobalPacketsPerSecond = 7890,
            GlobalBurst = 111,
            FloodEntryTimeout = TimeSpan.FromSeconds(90),
            TrustedEntryTimeout = TimeSpan.FromSeconds(7200),
            FloodSetSize = 1000,
            TrustedSetSize = 500,
        };
        string script = NftFloodTableScript.BuildCreateScript(45991, limits).Replace("\r\n", "\n", StringComparison.Ordinal);
        Assert.StartsWith("add table inet tsubasa_45991\ndelete table inet tsubasa_45991\ntable inet tsubasa_45991 {", script, StringComparison.Ordinal);
        Assert.Contains("comment \"tsubasa-sharp-flood-v1\"", script, StringComparison.Ordinal);
        Assert.Contains("type filter hook input priority -10; policy accept;", script, StringComparison.Ordinal);
        Assert.Contains("set flood4 {\n        type ipv4_addr\n        flags dynamic,timeout\n        timeout 90s\n        size 1000\n    }", script, StringComparison.Ordinal);
        Assert.Contains("set flood6 {\n        type ipv6_addr\n        flags dynamic,timeout\n        timeout 90s\n        size 1000\n    }", script, StringComparison.Ordinal);
        Assert.Contains("set trusted4 {\n        type ipv4_addr\n        flags timeout\n        timeout 7200s\n        size 500\n    }", script, StringComparison.Ordinal);
        Assert.Contains("set trusted6 {\n        type ipv6_addr\n        flags timeout\n        timeout 7200s\n        size 500\n    }", script, StringComparison.Ordinal);
        string match = "meta l4proto { tcp, udp } th dport 45991";
        Assert.Contains("        " + match + " ct state established,related accept\n", script, StringComparison.Ordinal);
        Assert.Contains("        " + match + " meta nfproto ipv4 ip saddr @trusted4 accept\n", script, StringComparison.Ordinal);
        Assert.Contains("        " + match + " meta nfproto ipv6 ip6 saddr @trusted6 accept\n", script, StringComparison.Ordinal);
        Assert.Contains("        " + match + " meta nfproto ipv4 add @flood4 { ip saddr limit rate over 123/second burst 456 packets } drop\n", script, StringComparison.Ordinal);
        Assert.Contains("        " + match + " meta nfproto ipv6 add @flood6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 123/second burst 456 packets } drop\n", script, StringComparison.Ordinal);
        Assert.Contains("        " + match + " limit rate over 7890/second burst 111 packets drop\n", script, StringComparison.Ordinal);
        Assert.DoesNotContain("flush ", script, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("policy drop", script, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("hook output", script, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("hook forward", script, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("th dport 443", script, StringComparison.Ordinal);
        Assert.Equal(6, Regex.Matches(script, Regex.Escape("th dport 45991")).Count);
    }

    [Fact]
    public void Defaults_AreTheDocumentedRateAndTimeoutValues()
    {
        var limits = new FloodProtectionLimits();
        Assert.Equal(1000, limits.PerSourcePacketsPerSecond);
        Assert.Equal(2000, limits.PerSourceBurst);
        Assert.Equal(10000, limits.GlobalPacketsPerSecond);
        Assert.Equal(10000, limits.GlobalBurst);
        Assert.Equal(TimeSpan.FromMinutes(1), limits.FloodEntryTimeout);
        Assert.Equal(TimeSpan.FromHours(1), limits.TrustedEntryTimeout);
        Assert.Equal(65535, limits.FloodSetSize);
        Assert.Equal(16384, limits.TrustedSetSize);
        string script = NftFloodTableScript.BuildCreateScript(443, limits).Replace("\r\n", "\n", StringComparison.Ordinal);
        Assert.Contains("timeout 60s", script, StringComparison.Ordinal);
        Assert.Contains("timeout 3600s", script, StringComparison.Ordinal);
        Assert.Contains("limit rate over 1000/second burst 2000 packets", script, StringComparison.Ordinal);
        Assert.Contains("limit rate over 10000/second burst 10000 packets", script, StringComparison.Ordinal);
        Assert.Contains("size 65535", script, StringComparison.Ordinal);
        Assert.Contains("size 16384", script, StringComparison.Ordinal);
    }

    [Fact]
    public void TrustedElementScripts_UseCanonicalAddressesSetsAndTimeoutOnlyOnAdd()
    {
        var timeout = TimeSpan.FromSeconds(3600);
        Assert.Equal("add element inet tsubasa_443 trusted4 { 203.0.113.9 timeout 3600s }\n",
            NftFloodTableScript.BuildAddTrustedElementScript(443, IPAddress.Parse("203.0.113.9"), timeout));
        Assert.Equal("delete element inet tsubasa_443 trusted4 { 203.0.113.9 }\n",
            NftFloodTableScript.BuildDeleteTrustedElementScript(443, IPAddress.Parse("203.0.113.9")));
        Assert.Equal("add element inet tsubasa_443 trusted4 { 198.51.100.7 timeout 3600s }\n",
            NftFloodTableScript.BuildAddTrustedElementScript(443, IPAddress.Parse("::ffff:198.51.100.7"), timeout));
        Assert.Equal("add element inet tsubasa_443 trusted6 { 2001:db8::1 timeout 3600s }\n",
            NftFloodTableScript.BuildAddTrustedElementScript(443, IPAddress.Parse("2001:db8::1"), timeout));
        Assert.Equal("delete element inet tsubasa_443 trusted6 { fe80::1 }\n",
            NftFloodTableScript.BuildDeleteTrustedElementScript(443, IPAddress.Parse("fe80::1%7")));
    }

    [Fact]
    public void OwnershipAndMissingObjectDetection_AreNarrow()
    {
        Assert.True(NftFloodTableScript.IsOwnedTableOutput("table inet tsubasa_443 {\n\tcomment \"tsubasa-sharp-flood-v1\"\n}"));
        Assert.False(NftFloodTableScript.IsOwnedTableOutput("table inet tsubasa_443 {\n\tchain input {\n\t}\n}"));
        Assert.False(NftFloodTableScript.IsOwnedTableOutput("table inet tsubasa_443 {\n\tcomment \"someone-else\"\n}"));
        Assert.True(NftFloodTableScript.IsMissingObjectError("Error: Could not process rule: No such file or directory"));
        Assert.True(NftFloodTableScript.IsMissingObjectError("Error: object does not exist"));
        Assert.False(NftFloodTableScript.IsMissingObjectError("Error: Permission denied (you must be root)"));
        Assert.False(NftFloodTableScript.IsMissingObjectError(string.Empty));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(65536)]
    [InlineData(-1)]
    public void InvalidPorts_AreRejected(int port)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => NftFloodTableScript.TableName(port));
        Assert.Throws<ArgumentOutOfRangeException>(() => NftFloodTableScript.BuildCreateScript(port, new FloodProtectionLimits()));
    }

    [Theory]
    [InlineData(0, 2000, 10000, 10000)]
    [InlineData(1000, 0, 10000, 10000)]
    [InlineData(1000, 2000, 0, 10000)]
    [InlineData(1000, 2000, 10000, 0)]
    public void InvalidRates_AreRejected(int perSourceRate, int perSourceBurst, int globalRate, int globalBurst)
    {
        var limits = new FloodProtectionLimits
        {
            PerSourcePacketsPerSecond = perSourceRate,
            PerSourceBurst = perSourceBurst,
            GlobalPacketsPerSecond = globalRate,
            GlobalBurst = globalBurst,
        };
        Assert.Throws<ArgumentOutOfRangeException>(() => NftFloodTableScript.BuildCreateScript(443, limits));
    }

    [Fact]
    public void FractionalAndOutOfRangeTimeoutsAndSizes_AreRejected()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => NftFloodTableScript.BuildCreateScript(443,
            new FloodProtectionLimits { FloodEntryTimeout = TimeSpan.FromMilliseconds(1500) }));
        Assert.Throws<ArgumentOutOfRangeException>(() => NftFloodTableScript.BuildCreateScript(443,
            new FloodProtectionLimits { TrustedEntryTimeout = TimeSpan.Zero }));
        Assert.Throws<ArgumentOutOfRangeException>(() => NftFloodTableScript.BuildCreateScript(443,
            new FloodProtectionLimits { FloodSetSize = 0 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => NftFloodTableScript.BuildCreateScript(443,
            new FloodProtectionLimits { TrustedSetSize = 0 }));
        Assert.Throws<ArgumentNullException>(() => NftFloodTableScript.BuildAddTrustedElementScript(443, null!, TimeSpan.FromSeconds(1)));
    }
}
