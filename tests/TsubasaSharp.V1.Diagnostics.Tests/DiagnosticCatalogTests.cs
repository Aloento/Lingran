namespace TsubasaSharp.V1.Diagnostics.Tests;

public sealed class DiagnosticCatalogTests
{
    [Fact]
    public void Catalog_HasElevenConfigurationAndFourteenNetworkChecks()
    {
        Assert.Equal(11, DiagnosticCatalog.ConfigurationCount);
        Assert.Equal(14, DiagnosticCatalog.NetworkCount);
        Assert.Equal(11, DiagnosticCatalog.Configuration.Count);
        Assert.Equal(14, DiagnosticCatalog.Network.Count);
        Assert.Equal(25, DiagnosticCatalog.All.Count);
        Assert.All(DiagnosticCatalog.Configuration, definition => Assert.Equal(DiagnosticCheckGroup.Configuration, definition.Group));
        Assert.All(DiagnosticCatalog.Network, definition => Assert.Equal(DiagnosticCheckGroup.Network, definition.Group));
        Assert.Equal(
            DiagnosticCatalog.Configuration.Concat(DiagnosticCatalog.Network).Select(static d => d.Id),
            DiagnosticCatalog.All.Select(static d => d.Id));
    }

    [Fact]
    public void Catalog_HasUniqueIdsCoveringTheRequiredFamilies()
    {
        var ids = DiagnosticCatalog.All.Select(static d => d.Id).ToArray();
        Assert.Equal(ids.Length, ids.Distinct(StringComparer.Ordinal).Count());
        Assert.All(DiagnosticCatalog.Configuration, d => Assert.StartsWith("config.", d.Id, StringComparison.Ordinal));
        Assert.All(DiagnosticCatalog.Network, d => Assert.StartsWith("net.", d.Id, StringComparison.Ordinal));

        Assert.Contains("config.dns-fake-ip", ids);
        Assert.Contains("config.encrypted-dns", ids);
        Assert.Contains("config.local-ports-acl", ids);
        Assert.Contains("net.dns-leak", ids);
        Assert.Contains("net.webrtc-stun", ids);
        Assert.Contains("net.ipv6-bypass", ids);
        Assert.Contains("net.mtu-fragment", ids);
        Assert.Contains("net.udp-blocked-t1", ids);
        Assert.Contains("net.lan-sharing", ids);
    }

    [Fact]
    public void EveryCatalogAndSupportMessage_HasBothLanguages()
    {
        var catalog = DiagnosticMessageCatalog.CreateDefault();
        Assert.True(catalog.Keys.Count > 100);

        foreach (var definition in DiagnosticCatalog.All)
        {
            foreach (var key in new[] { definition.TitleKey, definition.ClaimKey, definition.RemediationKey })
            {
                Assert.True(catalog.Contains(key), key);
                Assert.NotEqual(key, catalog.Get("en", key));
                Assert.NotEqual(key, catalog.Get("zh-CN", key));
                Assert.False(string.IsNullOrWhiteSpace(catalog.Get("en", key)));
                Assert.False(string.IsNullOrWhiteSpace(catalog.Get("zh-CN", key)));
            }
        }

        string[] supportKeys =
        [
            "state.measured", "state.cached", "state.unavailable", "state.unsupported",
            "conclusion.supported", "conclusion.not-supported", "conclusion.indeterminate",
            "status.completed", "status.cancelled", "export.redacted",
            "diagnostic.limitation.point-in-time", "diagnostic.cancelled", "diagnostic.cancelled-before-start",
            "diagnostic.timed-out", "diagnostic.probe-unavailable", "diagnostic.probe-failed",
            "diagnostic.evidence-truncated", "diagnostic.no-evidence-retained", "diagnostic.evidence-missing",
            "diagnostic.invalid-state", "diagnostic.invalid-conclusion", "diagnostic.conclusion-discarded",
            "diagnostic.invalid-remediation", "diagnostic.cached-observed-at-missing", "diagnostic.invalid-evidence",
            "remediation.default.title", "remediation.default.affected-connections", "remediation.default.backup",
            "remediation.default.rollback", "export.preview.only", "export.preview.confirm",
            "dns.limitation.fixed-vectors-only", "dns.limitation.single-anomaly", "dns.limitation.insufficient-coverage",
            "dns.limitation.control-conflict", "dns.limitation.no-trusted-control",
            "dns.limitation.incomplete-observations",
            "leak.allow.tunnel", "leak.allow.protected-local", "leak.allow.direct-keep-internet",
            "leak.block.unknown-input", "leak.block.protected-local-mismatch", "leak.block.policy-unverified",
            "leak.block.strict-category", "leak.block.direct-not-allowed", "leak.block.consent-incomplete",
            "leak.block.local-bypass-not-protected", "leak.log.direct-keep-internet",
        ];
        foreach (var key in supportKeys)
        {
            Assert.True(catalog.Contains(key), key);
            Assert.NotEqual(key, catalog.Get("en", key));
            Assert.NotEqual(key, catalog.Get("zh-CN", key));
        }
    }

    [Theory]
    [InlineData("en", "en")]
    [InlineData("en-US", "en")]
    [InlineData("zh", "zh-CN")]
    [InlineData("zh-CN", "zh-CN")]
    [InlineData("zh-Hans", "zh-CN")]
    [InlineData(null, "en")]
    [InlineData("fr-FR", "en")]
    public void NormalizeLocale_ResolvesEnglishAndChinese(string? input, string expected)
    {
        Assert.Equal(expected, DiagnosticMessageCatalog.NormalizeLocale(input));
    }

    [Fact]
    public void UnknownMessageKey_ReturnsKeyAndKnownKeyUsesLocale()
    {
        var catalog = DiagnosticMessageCatalog.CreateDefault();
        Assert.Equal("missing.message.key", catalog.Get("en", "missing.message.key"));
        Assert.Equal("Measured", catalog.Get("en", "state.measured"));
        Assert.Equal("实测", catalog.Get("zh-CN", "state.measured"));
        var custom = new DiagnosticMessageCatalog();
        custom.Add("custom.format", "value {0}", "值 {0}");
        Assert.Equal("值 样本", custom.Get("zh-CN", "custom.format", "样本"));
    }

    [Fact]
    public void MessageCatalog_RejectsDuplicateKeys()
    {
        var catalog = new DiagnosticMessageCatalog();
        catalog.Add("custom.message", "Sample", "示例");
        Assert.True(catalog.Contains("custom.message"));
        Assert.Throws<ArgumentException>(() => catalog.Add("custom.message", "Again", "再次"));
        Assert.ThrowsAny<ArgumentException>(() => catalog.Add(" ", "Sample", "示例"));
    }

    [Fact]
    public void DefaultRegistry_HasAllChecksAndNoProbes()
    {
        var registry = DiagnosticRegistry.CreateDefault();
        Assert.Equal(25, registry.Definitions.Count);
        foreach (var definition in DiagnosticCatalog.All)
        {
            Assert.Equal(definition, registry.GetDefinition(definition.Id));
            Assert.Null(registry.GetProbe(definition.Id));
        }

        Assert.Null(registry.GetDefinition("missing.check"));
        Assert.Null(registry.GetProbe("missing.check"));
    }

    [Fact]
    public void Registry_AcceptsExtensibleDefinitionsAndProbes()
    {
        var registry = DiagnosticRegistry.CreateDefault();
        var custom = DiagnosticCatalog.Configuration[0] with { Id = "config.custom-check" };
        registry.Register(custom);

        var probe = new DelegateProbe((_, _) => Task.FromResult(DiagnosticProbeResult.Unavailable()));
        registry.RegisterProbe(custom.Id, probe);

        Assert.Equal(custom, registry.GetDefinition(custom.Id));
        Assert.Same(probe, registry.GetProbe(custom.Id));
        Assert.Throws<ArgumentException>(() => registry.Register(custom));
        Assert.Throws<ArgumentException>(() => registry.RegisterProbe("missing.check", probe));
        Assert.Throws<ArgumentException>(() => registry.Register(custom with { Id = " " }));
    }
}
