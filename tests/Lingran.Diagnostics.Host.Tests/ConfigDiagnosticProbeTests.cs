using Lingran.Config;
using Lingran.Diagnostics;

namespace Lingran.Diagnostics.Host.Tests;

public sealed class ConfigDiagnosticProbeTests
{
    private const string DnsFakeIpPrefix = "config.dns-fake-ip.";
    private const string EncryptedDnsPrefix = "config.encrypted-dns.";
    private const string LingranAuthPrefix = "config.lingran-auth.";
    private const string LocalPortsAclPrefix = "config.local-ports-acl.";
    private const string SystemProxyPrefix = "config.system-proxy.";

    [Fact]
    public async Task DnsFakeIp_Disabled_IsMeasuredSupported()
    {
        var probes = ConfigDiagnosticProbes.Create(ConfigProbeTestData.Options(ConfigProbeTestData.Client()));
        var result = await RunAsync(probes.DnsFakeIp, ConfigDiagnosticCheckIds.DnsFakeIp);

        Assert.Equal(MeasurementState.Measured, result.State);
        Assert.Equal(EvidenceConclusion.Supported, result.Conclusion);
        Assert.Equal("fake-ip-disabled", Value(result, DnsFakeIpPrefix + "outcome"));
        Assert.Equal("false", Value(result, DnsFakeIpPrefix + "fake-ip-enabled"));
        Assert.Equal("0", Value(result, DnsFakeIpPrefix + "fake-ip-prefix-count"));
        Assert.True(HasLimitation(result, DnsFakeIpPrefix + "config-and-facts-only"));
    }

    [Fact]
    public async Task DnsFakeIp_EnabledWithoutOccupiedRanges_IsIndeterminate()
    {
        var client = ConfigProbeTestData.Client(dns: EnabledFakeIpClientDns());
        var result = await RunAsync(
            ConfigDiagnosticProbes.Create(ConfigProbeTestData.Options(client)).DnsFakeIp,
            ConfigDiagnosticCheckIds.DnsFakeIp);

        Assert.Equal(MeasurementState.Measured, result.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
        Assert.Equal("occupied-ranges-required", Value(result, DnsFakeIpPrefix + "outcome"));
        Assert.Equal("0", Value(result, DnsFakeIpPrefix + "occupied-prefix-count"));
        Assert.True(HasLimitation(result, DnsFakeIpPrefix + "occupied-ranges-required"));
        Assert.True(HasLimitation(result, DnsFakeIpPrefix + "config-and-facts-only"));
    }

    [Fact]
    public async Task DnsFakeIp_NonOverlappingAndOverlappingRanges_AreDistinguished()
    {
        var client = ConfigProbeTestData.Client(dns: EnabledFakeIpClientDns());
        var nonOverlapping = ConfigDiagnosticProbes.Create(ConfigProbeTestData.Options(
            client,
            fakeIp: new FakeIpPlanFacts { OccupiedPrefixes = ["198.51.100.0/24", "2001:db8:2::/48"] }));
        var supported = await RunAsync(nonOverlapping.DnsFakeIp, ConfigDiagnosticCheckIds.DnsFakeIp);

        Assert.Equal(MeasurementState.Measured, supported.State);
        Assert.Equal(EvidenceConclusion.Supported, supported.Conclusion);
        Assert.Equal("no-overlap", Value(supported, DnsFakeIpPrefix + "outcome"));
        Assert.Equal("1", Value(supported, DnsFakeIpPrefix + "fake-ip-prefix-count"));
        Assert.Equal("2", Value(supported, DnsFakeIpPrefix + "occupied-prefix-count"));
        Assert.Equal("0", Value(supported, DnsFakeIpPrefix + "overlap-count"));
        Assert.DoesNotContain(supported.Evidence, e => (e.Value ?? string.Empty).Contains("192.0.2", StringComparison.Ordinal));

        var overlapping = ConfigDiagnosticProbes.Create(ConfigProbeTestData.Options(
            client,
            fakeIp: new FakeIpPlanFacts { OccupiedPrefixes = ["198.51.100.0/24", "192.0.2.128/25"] }));
        var unsupported = await RunAsync(overlapping.DnsFakeIp, ConfigDiagnosticCheckIds.DnsFakeIp);

        Assert.Equal(MeasurementState.Measured, unsupported.State);
        Assert.Equal(EvidenceConclusion.NotSupported, unsupported.Conclusion);
        Assert.Equal("overlap-detected", Value(unsupported, DnsFakeIpPrefix + "outcome"));
        Assert.Equal("1", Value(unsupported, DnsFakeIpPrefix + "overlap-count"));
    }

    [Fact]
    public async Task DnsFakeIp_MalformedOrExcessiveFacts_AreUnavailable()
    {
        var client = ConfigProbeTestData.Client(dns: EnabledFakeIpClientDns());
        var malformed = ConfigDiagnosticProbes.Create(ConfigProbeTestData.Options(
            client,
            fakeIp: new FakeIpPlanFacts { OccupiedPrefixes = ["synthetic-bad-cidr"] }));
        var bad = await RunAsync(malformed.DnsFakeIp, ConfigDiagnosticCheckIds.DnsFakeIp);

        Assert.Equal(MeasurementState.Unavailable, bad.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, bad.Conclusion);
        Assert.Equal("invalid-facts", Value(bad, DnsFakeIpPrefix + "outcome"));
        Assert.True(HasLimitation(bad, DnsFakeIpPrefix + "invalid-facts"));
        Assert.DoesNotContain(bad.Evidence, e => (e.Value ?? string.Empty).Contains("synthetic-bad-cidr", StringComparison.Ordinal));

        var excessive = ConfigDiagnosticProbes.Create(ConfigProbeTestData.Options(
            client,
            fakeIp: new FakeIpPlanFacts { OccupiedPrefixes = [.. Enumerable.Repeat("192.0.2.0/24", 257)] }));
        var capped = await RunAsync(excessive.DnsFakeIp, ConfigDiagnosticCheckIds.DnsFakeIp);

        Assert.Equal(MeasurementState.Unavailable, capped.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, capped.Conclusion);
        Assert.Equal("invalid-facts", Value(capped, DnsFakeIpPrefix + "outcome"));
        Assert.Equal("257", Value(capped, DnsFakeIpPrefix + "occupied-prefix-count"));
        Assert.True(HasLimitation(capped, DnsFakeIpPrefix + "invalid-facts"));
    }

    [Fact]
    public async Task DnsFakeIp_MalformedConfigPrefix_IsUnavailable()
    {
        var client = ConfigProbeTestData.Client(dns: ConfigProbeTestData.DnsWithFakeIp(
            new FakeIpConfig { Enabled = true, Prefixes = ["synthetic-bad-prefix"] }, ConfigProbeTestData.Doh()));
        var probe = new DnsFakeIpDiagnosticProbe(client, new FakeIpPlanFacts());
        var result = await RunAsync(probe, ConfigDiagnosticCheckIds.DnsFakeIp);

        Assert.Equal(MeasurementState.Unavailable, result.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
        Assert.Equal("invalid-config-prefix", Value(result, DnsFakeIpPrefix + "outcome"));
        Assert.True(HasLimitation(result, DnsFakeIpPrefix + "invalid-config"));
    }

    [Fact]
    public async Task EncryptedDns_SystemMode_IsUnsupported()
    {
        var probes = ConfigDiagnosticProbes.Create(ConfigProbeTestData.Options(ConfigProbeTestData.Client()));
        var result = await RunAsync(probes.EncryptedDns, ConfigDiagnosticCheckIds.EncryptedDns);

        Assert.Equal(MeasurementState.Unsupported, result.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
        Assert.Equal("not-configured", Value(result, EncryptedDnsPrefix + "outcome"));
        Assert.Equal("system", Value(result, EncryptedDnsPrefix + "dns-mode"));
        Assert.Equal("0", Value(result, EncryptedDnsPrefix + "encrypted-upstream-count"));
        Assert.Equal("0", Value(result, EncryptedDnsPrefix + "plaintext-upstream-count"));
        Assert.True(HasLimitation(result, EncryptedDnsPrefix + "not-configured"));
        Assert.True(HasLimitation(result, EncryptedDnsPrefix + "config-and-facts-only"));
    }

    [Fact]
    public async Task EncryptedDns_ValidatedEncryptedUpstreams_AreSupported()
    {
        var client = ConfigProbeTestData.Client(dns: ConfigProbeTestData.Dns(
            ConfigProbeTestData.Doh(), ConfigProbeTestData.Dot()));
        var probes = ConfigDiagnosticProbes.Create(ConfigProbeTestData.Options(
            client, encryptedDns: ValidEncryptedFacts()));
        var result = await RunAsync(probes.EncryptedDns, ConfigDiagnosticCheckIds.EncryptedDns);

        Assert.Equal(MeasurementState.Measured, result.State);
        Assert.Equal(EvidenceConclusion.Supported, result.Conclusion);
        Assert.Equal("validated", Value(result, EncryptedDnsPrefix + "outcome"));
        Assert.Equal("2", Value(result, EncryptedDnsPrefix + "encrypted-upstream-count"));
        Assert.Equal("1", Value(result, EncryptedDnsPrefix + "doh-upstream-count"));
        Assert.Equal("1", Value(result, EncryptedDnsPrefix + "dot-upstream-count"));
        Assert.Equal("0", Value(result, EncryptedDnsPrefix + "plaintext-upstream-count"));
        Assert.Equal("passed", Value(result, EncryptedDnsPrefix + "certificate-validation"));
        Assert.Equal("resolved", Value(result, EncryptedDnsPrefix + "bootstrap-resolution"));
        Assert.Equal("not-observed", Value(result, EncryptedDnsPrefix + "plaintext-fallback"));
        Assert.True(HasLimitation(result, EncryptedDnsPrefix + "config-and-facts-only"));
    }

    [Fact]
    public async Task EncryptedDns_MissingObservations_AreIndeterminate()
    {
        var client = ConfigProbeTestData.Client(dns: ConfigProbeTestData.Dns(ConfigProbeTestData.Doh()));
        var probes = ConfigDiagnosticProbes.Create(ConfigProbeTestData.Options(client));
        var result = await RunAsync(probes.EncryptedDns, ConfigDiagnosticCheckIds.EncryptedDns);

        Assert.Equal(MeasurementState.Measured, result.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
        Assert.Equal("observations-missing", Value(result, EncryptedDnsPrefix + "outcome"));
        Assert.Equal("unknown", Value(result, EncryptedDnsPrefix + "certificate-validation"));
        Assert.Equal("unknown", Value(result, EncryptedDnsPrefix + "bootstrap-resolution"));
        Assert.Equal("unknown", Value(result, EncryptedDnsPrefix + "plaintext-fallback"));
        Assert.True(HasLimitation(result, EncryptedDnsPrefix + "observations-missing"));
    }

    [Fact]
    public async Task EncryptedDns_PlaintextOrFailedObservations_AreNotSupported()
    {
        var plaintextOnly = ConfigDiagnosticProbes.Create(ConfigProbeTestData.Options(
            ConfigProbeTestData.Client(dns: ConfigProbeTestData.Dns(ConfigProbeTestData.Udp()))));
        var onlyUdp = await RunAsync(plaintextOnly.EncryptedDns, ConfigDiagnosticCheckIds.EncryptedDns);
        Assert.Equal(EvidenceConclusion.NotSupported, onlyUdp.Conclusion);
        Assert.Equal("plaintext-only", Value(onlyUdp, EncryptedDnsPrefix + "outcome"));
        Assert.Equal("0", Value(onlyUdp, EncryptedDnsPrefix + "encrypted-upstream-count"));

        var mixed = ConfigDiagnosticProbes.Create(ConfigProbeTestData.Options(
            ConfigProbeTestData.Client(dns: ConfigProbeTestData.Dns(
                ConfigProbeTestData.Doh(), ConfigProbeTestData.Udp())),
            encryptedDns: ValidEncryptedFacts()));
        var mixedResult = await RunAsync(mixed.EncryptedDns, ConfigDiagnosticCheckIds.EncryptedDns);
        Assert.Equal(EvidenceConclusion.NotSupported, mixedResult.Conclusion);
        Assert.Equal("plaintext-upstream-configured", Value(mixedResult, EncryptedDnsPrefix + "outcome"));

        var encryptedClient = ConfigProbeTestData.Client(dns: ConfigProbeTestData.Dns(ConfigProbeTestData.Doh()));
        var failures = new (EncryptedDnsFacts Facts, string Outcome)[]
        {
            (ValidEncryptedFacts() with { PlaintextFallbackObserved = true }, "plaintext-fallback-observed"),
            (ValidEncryptedFacts() with { AllCertificatesValidated = false }, "certificate-validation-failed"),
            (ValidEncryptedFacts() with { AllBootstrapsResolved = false }, "bootstrap-resolution-failed"),
        };

        foreach (var (facts, outcome) in failures)
        {
            var probes = ConfigDiagnosticProbes.Create(
                ConfigProbeTestData.Options(encryptedClient, encryptedDns: facts));
            var result = await RunAsync(probes.EncryptedDns, ConfigDiagnosticCheckIds.EncryptedDns);
            Assert.Equal(MeasurementState.Measured, result.State);
            Assert.Equal(EvidenceConclusion.NotSupported, result.Conclusion);
            Assert.Equal(outcome, Value(result, EncryptedDnsPrefix + "outcome"));
        }
    }

    [Fact]
    public async Task LingranAuth_MissingCredentialReference_IsNotSupported()
    {
        var probes = ConfigDiagnosticProbes.Create(ConfigProbeTestData.Options(
            ConfigProbeTestData.Client(), lingranAuth: ValidLingranFacts()));
        var result = await RunAsync(probes.LingranAuth, ConfigDiagnosticCheckIds.LingranAuth);

        Assert.Equal(MeasurementState.Measured, result.State);
        Assert.Equal(EvidenceConclusion.NotSupported, result.Conclusion);
        Assert.Equal("credential-reference-missing", Value(result, LingranAuthPrefix + "outcome"));
        Assert.Equal("1", Value(result, LingranAuthPrefix + "node-count"));
        Assert.Equal("0", Value(result, LingranAuthPrefix + "credential-reference-count"));
        Assert.Equal("1", Value(result, LingranAuthPrefix + "missing-credential-reference-count"));
    }

    [Fact]
    public async Task LingranAuth_AllObservedValid_IsSupported()
    {
        var probes = ConfigDiagnosticProbes.Create(ConfigProbeTestData.Options(
            ConfigProbeTestData.Client(withCredential: true), lingranAuth: ValidLingranFacts()));
        var result = await RunAsync(probes.LingranAuth, ConfigDiagnosticCheckIds.LingranAuth);

        Assert.Equal(MeasurementState.Measured, result.State);
        Assert.Equal(EvidenceConclusion.Supported, result.Conclusion);
        Assert.Equal("validated", Value(result, LingranAuthPrefix + "outcome"));
        Assert.Equal("1", Value(result, LingranAuthPrefix + "node-count"));
        Assert.Equal("1", Value(result, LingranAuthPrefix + "credential-reference-count"));
        Assert.Equal("0", Value(result, LingranAuthPrefix + "missing-credential-reference-count"));
        Assert.Equal("matches", Value(result, LingranAuthPrefix + "certificate-identity"));
        Assert.Equal("valid", Value(result, LingranAuthPrefix + "authentication-material"));
        Assert.Equal("within-validity-window", Value(result, LingranAuthPrefix + "clock"));
        Assert.True(HasLimitation(result, LingranAuthPrefix + "config-and-facts-only"));
    }

    [Fact]
    public async Task LingranAuth_ObservedFailures_AreNotSupported()
    {
        var client = ConfigProbeTestData.Client(withCredential: true);
        var failures = new (LingranAuthFacts Facts, string Outcome)[]
        {
            (ValidLingranFacts() with { CertificateMatchesConfiguredIdentity = false }, "certificate-identity-mismatch"),
            (ValidLingranFacts() with { AuthenticationMaterialValid = false }, "authentication-material-invalid"),
            (ValidLingranFacts() with { ClockWithinValidityWindow = false }, "clock-outside-validity-window"),
        };

        foreach (var (facts, outcome) in failures)
        {
            var probes = ConfigDiagnosticProbes.Create(ConfigProbeTestData.Options(client, lingranAuth: facts));
            var result = await RunAsync(probes.LingranAuth, ConfigDiagnosticCheckIds.LingranAuth);
            Assert.Equal(MeasurementState.Measured, result.State);
            Assert.Equal(EvidenceConclusion.NotSupported, result.Conclusion);
            Assert.Equal(outcome, Value(result, LingranAuthPrefix + "outcome"));
        }
    }

    [Fact]
    public async Task LingranAuth_MissingObservations_AreIndeterminate()
    {
        var probes = ConfigDiagnosticProbes.Create(ConfigProbeTestData.Options(
            ConfigProbeTestData.Client(withCredential: true)));
        var result = await RunAsync(probes.LingranAuth, ConfigDiagnosticCheckIds.LingranAuth);

        Assert.Equal(MeasurementState.Measured, result.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
        Assert.Equal("observations-missing", Value(result, LingranAuthPrefix + "outcome"));
        Assert.Equal("unknown", Value(result, LingranAuthPrefix + "certificate-identity"));
        Assert.Equal("unknown", Value(result, LingranAuthPrefix + "authentication-material"));
        Assert.Equal("unknown", Value(result, LingranAuthPrefix + "clock"));
        Assert.True(HasLimitation(result, LingranAuthPrefix + "observations-missing"));
    }

    [Fact]
    public async Task LingranAuth_UnresolvedDefaultPool_IsUnavailable()
    {
        var options = ConfigProbeTestData.Options(
            ConfigProbeTestData.Client(withCredential: true), lingranAuth: ValidLingranFacts());
        var missingPool = new LingranAuthDiagnosticProbe(options.Client with { Pools = [] }, options.LingranAuth);
        var missingPoolResult = await RunAsync(missingPool, ConfigDiagnosticCheckIds.LingranAuth);
        Assert.Equal(MeasurementState.Unavailable, missingPoolResult.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, missingPoolResult.Conclusion);
        Assert.Equal("default-pool-missing", Value(missingPoolResult, LingranAuthPrefix + "outcome"));
        Assert.True(HasLimitation(missingPoolResult, LingranAuthPrefix + "invalid-config"));

        var missingNode = new LingranAuthDiagnosticProbe(
            options.Client with { Nodes = [ConfigProbeTestData.Node("node-b", withCredential: true)] },
            options.LingranAuth);
        var missingNodeResult = await RunAsync(missingNode, ConfigDiagnosticCheckIds.LingranAuth);
        Assert.Equal(MeasurementState.Unavailable, missingNodeResult.State);
        Assert.Equal("default-pool-invalid", Value(missingNodeResult, LingranAuthPrefix + "outcome"));
    }

    [Fact]
    public async Task LocalPortsAcl_FullLoopbackPlanAndFacts_AreSupported()
    {
        var probes = ConfigDiagnosticProbes.Create(ConfigProbeTestData.Options(
            ConfigProbeTestData.Client(), localPortsAcl: new LocalPortsAclFacts
            {
                LocalProxyBoundToLoopback = true,
                ListenerAccessControlMatchesIntent = true,
            }));
        var result = await RunAsync(probes.LocalPortsAcl, ConfigDiagnosticCheckIds.LocalPortsAcl);

        Assert.Equal(MeasurementState.Measured, result.State);
        Assert.Equal(EvidenceConclusion.Supported, result.Conclusion);
        Assert.Equal("verified", Value(result, LocalPortsAclPrefix + "outcome"));
        Assert.Equal("valid", Value(result, LocalPortsAclPrefix + "config-plan"));
        Assert.Equal("0", Value(result, LocalPortsAclPrefix + "plan-issue-count"));
        Assert.Equal("true", Value(result, LocalPortsAclPrefix + "local-proxy-loopback-config"));
        Assert.Equal("false", Value(result, LocalPortsAclPrefix + "lan-share-enabled"));
        Assert.Equal("required", Value(result, LocalPortsAclPrefix + "lan-share-authentication"));
        Assert.Equal("0", Value(result, LocalPortsAclPrefix + "allowed-source-count"));
        Assert.Equal("loopback-observed", Value(result, LocalPortsAclPrefix + "local-proxy-binding"));
        Assert.Equal("not-enabled", Value(result, LocalPortsAclPrefix + "lan-share-listener"));
        Assert.Equal("matches-intent", Value(result, LocalPortsAclPrefix + "access-control"));
        Assert.True(HasLimitation(result, LocalPortsAclPrefix + "config-and-facts-only"));
    }

    [Fact]
    public async Task LocalPortsAcl_LanShareWithMatchingListener_IsSupported()
    {
        var probes = ConfigDiagnosticProbes.Create(ConfigProbeTestData.Options(
            ConfigProbeTestData.Client(lanShare: ConfigProbeTestData.RequiredLanShare()),
            localPortsAcl: new LocalPortsAclFacts
            {
                LocalProxyBoundToLoopback = true,
                LanShareListenerMatchesPlan = true,
                ListenerAccessControlMatchesIntent = true,
            }));
        var result = await RunAsync(probes.LocalPortsAcl, ConfigDiagnosticCheckIds.LocalPortsAcl);

        Assert.Equal(MeasurementState.Measured, result.State);
        Assert.Equal(EvidenceConclusion.Supported, result.Conclusion);
        Assert.Equal("verified", Value(result, LocalPortsAclPrefix + "outcome"));
        Assert.Equal("true", Value(result, LocalPortsAclPrefix + "lan-share-enabled"));
        Assert.Equal("1", Value(result, LocalPortsAclPrefix + "allowed-source-count"));
        Assert.Equal("matches-plan", Value(result, LocalPortsAclPrefix + "lan-share-listener"));
    }

    [Fact]
    public async Task LocalPortsAcl_ObservedMismatches_AreNotSupported()
    {
        var mismatches = new (LocalPortsAclFacts Facts, string Outcome)[]
        {
            (new LocalPortsAclFacts { LocalProxyBoundToLoopback = false, ListenerAccessControlMatchesIntent = true }, "local-proxy-binding-mismatch"),
            (new LocalPortsAclFacts { LocalProxyBoundToLoopback = true, ListenerAccessControlMatchesIntent = false }, "access-control-mismatch"),
        };

        foreach (var (facts, outcome) in mismatches)
        {
            var probes = ConfigDiagnosticProbes.Create(
                ConfigProbeTestData.Options(ConfigProbeTestData.Client(), localPortsAcl: facts));
            var result = await RunAsync(probes.LocalPortsAcl, ConfigDiagnosticCheckIds.LocalPortsAcl);
            Assert.Equal(MeasurementState.Measured, result.State);
            Assert.Equal(EvidenceConclusion.NotSupported, result.Conclusion);
            Assert.Equal(outcome, Value(result, LocalPortsAclPrefix + "outcome"));
        }

        var lanProbes = ConfigDiagnosticProbes.Create(ConfigProbeTestData.Options(
            ConfigProbeTestData.Client(lanShare: ConfigProbeTestData.RequiredLanShare()),
            localPortsAcl: new LocalPortsAclFacts
            {
                LocalProxyBoundToLoopback = true,
                LanShareListenerMatchesPlan = false,
                ListenerAccessControlMatchesIntent = true,
            }));
        var lanResult = await RunAsync(lanProbes.LocalPortsAcl, ConfigDiagnosticCheckIds.LocalPortsAcl);
        Assert.Equal(EvidenceConclusion.NotSupported, lanResult.Conclusion);
        Assert.Equal("lan-share-listener-mismatch", Value(lanResult, LocalPortsAclPrefix + "outcome"));
    }

    [Fact]
    public async Task LocalPortsAcl_MissingLanShareListenerObservation_IsIndeterminate()
    {
        var probes = ConfigDiagnosticProbes.Create(ConfigProbeTestData.Options(
            ConfigProbeTestData.Client(lanShare: ConfigProbeTestData.RequiredLanShare()),
            localPortsAcl: new LocalPortsAclFacts
            {
                LocalProxyBoundToLoopback = true,
                ListenerAccessControlMatchesIntent = true,
            }));
        var result = await RunAsync(probes.LocalPortsAcl, ConfigDiagnosticCheckIds.LocalPortsAcl);

        Assert.Equal(MeasurementState.Measured, result.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
        Assert.Equal("observations-missing", Value(result, LocalPortsAclPrefix + "outcome"));
        Assert.Equal("unknown", Value(result, LocalPortsAclPrefix + "lan-share-listener"));
        Assert.True(HasLimitation(result, LocalPortsAclPrefix + "observations-missing"));
    }

    [Fact]
    public async Task LocalPortsAcl_InvalidConfigPlan_IsNotSupported()
    {
        var client = ConfigProbeTestData.Client(
            lanShare: ConfigProbeTestData.RequiredLanShare() with
            {
                Authentication = LanShareAuthentication.None,
                AcknowledgeUnauthenticatedRisk = false,
            });
        var probe = new LocalPortsAclDiagnosticProbe(client, new LocalPortsAclFacts
        {
            LocalProxyBoundToLoopback = true,
            LanShareListenerMatchesPlan = true,
            ListenerAccessControlMatchesIntent = true,
        });
        var result = await RunAsync(probe, ConfigDiagnosticCheckIds.LocalPortsAcl);

        Assert.Equal(MeasurementState.Measured, result.State);
        Assert.Equal(EvidenceConclusion.NotSupported, result.Conclusion);
        Assert.Equal("config-plan-unsafe", Value(result, LocalPortsAclPrefix + "outcome"));
        Assert.Equal("invalid", Value(result, LocalPortsAclPrefix + "config-plan"));
        Assert.NotEqual("0", Value(result, LocalPortsAclPrefix + "plan-issue-count"));
        Assert.Equal("none", Value(result, LocalPortsAclPrefix + "lan-share-authentication"));
    }

    [Fact]
    public async Task SystemProxy_EnabledPlanWithVerifiedObservation_IsSupported()
    {
        var client = ConfigProbeTestData.Client(systemProxy: new SystemProxyConfig { Enabled = true });
        var probes = ConfigDiagnosticProbes.Create(ConfigProbeTestData.Options(
            client, systemProxy: ValidSystemProxyFacts()));
        var result = await RunAsync(probes.SystemProxy, ConfigDiagnosticCheckIds.SystemProxy);

        Assert.Equal(MeasurementState.Measured, result.State);
        Assert.Equal(EvidenceConclusion.Supported, result.Conclusion);
        Assert.Equal("verified", Value(result, SystemProxyPrefix + "outcome"));
        Assert.Equal("valid", Value(result, SystemProxyPrefix + "config-plan"));
        Assert.Equal("enabled", Value(result, SystemProxyPrefix + "system-proxy-plan"));
        Assert.Equal("configured-local-proxy", Value(result, SystemProxyPrefix + "applied-state"));
        Assert.Equal("absent", Value(result, SystemProxyPrefix + "bypass-or-stale"));
        Assert.True(HasLimitation(result, SystemProxyPrefix + "plan-and-facts-only"));
    }

    [Fact]
    public async Task SystemProxy_DisabledPlanWithDisabledObservation_IsSupported()
    {
        var probes = ConfigDiagnosticProbes.Create(ConfigProbeTestData.Options(
            ConfigProbeTestData.Client(),
            systemProxy: new SystemProxyFacts
            {
                AppliedState = SystemProxyAppliedState.Disabled,
                BypassOrStaleConfigurationPresent = false,
            }));
        var result = await RunAsync(probes.SystemProxy, ConfigDiagnosticCheckIds.SystemProxy);

        Assert.Equal(MeasurementState.Measured, result.State);
        Assert.Equal(EvidenceConclusion.Supported, result.Conclusion);
        Assert.Equal("verified", Value(result, SystemProxyPrefix + "outcome"));
        Assert.Equal("disabled", Value(result, SystemProxyPrefix + "system-proxy-plan"));
        Assert.Equal("disabled", Value(result, SystemProxyPrefix + "applied-state"));
    }

    [Fact]
    public async Task SystemProxy_MismatchedObservations_AreNotSupported()
    {
        var enabledClient = ConfigProbeTestData.Client(systemProxy: new SystemProxyConfig { Enabled = true });
        var disabledClient = ConfigProbeTestData.Client();
        var cases = new (ClientConfig Client, SystemProxyFacts Facts, string Outcome)[]
        {
            (enabledClient, new SystemProxyFacts { AppliedState = SystemProxyAppliedState.Disabled, BypassOrStaleConfigurationPresent = false }, "proxy-not-applied"),
            (enabledClient, new SystemProxyFacts { AppliedState = SystemProxyAppliedState.PointsElsewhere, BypassOrStaleConfigurationPresent = false }, "points-elsewhere"),
            (disabledClient, new SystemProxyFacts { AppliedState = SystemProxyAppliedState.PointsToConfiguredLocalProxy, BypassOrStaleConfigurationPresent = false }, "proxy-not-disabled"),
            (enabledClient, ValidSystemProxyFacts() with { BypassOrStaleConfigurationPresent = true }, "bypass-or-stale-present"),
        };

        foreach (var (client, facts, outcome) in cases)
        {
            var probes = ConfigDiagnosticProbes.Create(
                ConfigProbeTestData.Options(client, systemProxy: facts));
            var result = await RunAsync(probes.SystemProxy, ConfigDiagnosticCheckIds.SystemProxy);
            Assert.Equal(MeasurementState.Measured, result.State);
            Assert.Equal(EvidenceConclusion.NotSupported, result.Conclusion);
            Assert.Equal(outcome, Value(result, SystemProxyPrefix + "outcome"));
        }
    }

    [Fact]
    public async Task SystemProxy_UnknownOrInvalidObservations_AreIndeterminateOrUnavailable()
    {
        var client = ConfigProbeTestData.Client(systemProxy: new SystemProxyConfig { Enabled = true });
        var unknownState = ConfigDiagnosticProbes.Create(ConfigProbeTestData.Options(
            client,
            systemProxy: new SystemProxyFacts { BypassOrStaleConfigurationPresent = false }));
        var unknownResult = await RunAsync(unknownState.SystemProxy, ConfigDiagnosticCheckIds.SystemProxy);
        Assert.Equal(MeasurementState.Measured, unknownResult.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, unknownResult.Conclusion);
        Assert.Equal("applied-state-unknown", Value(unknownResult, SystemProxyPrefix + "outcome"));

        var unknownBypass = ConfigDiagnosticProbes.Create(ConfigProbeTestData.Options(
            client,
            systemProxy: new SystemProxyFacts
            {
                AppliedState = SystemProxyAppliedState.PointsToConfiguredLocalProxy,
                BypassOrStaleConfigurationPresent = null,
            }));
        var bypassResult = await RunAsync(unknownBypass.SystemProxy, ConfigDiagnosticCheckIds.SystemProxy);
        Assert.Equal(MeasurementState.Measured, bypassResult.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, bypassResult.Conclusion);
        Assert.Equal("bypass-state-unknown", Value(bypassResult, SystemProxyPrefix + "outcome"));

        var invalid = ConfigDiagnosticProbes.Create(ConfigProbeTestData.Options(
            client,
            systemProxy: new SystemProxyFacts
            {
                AppliedState = (SystemProxyAppliedState)999,
                BypassOrStaleConfigurationPresent = false,
            }));
        var invalidResult = await RunAsync(invalid.SystemProxy, ConfigDiagnosticCheckIds.SystemProxy);
        Assert.Equal(MeasurementState.Unavailable, invalidResult.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, invalidResult.Conclusion);
        Assert.Equal("invalid-facts", Value(invalidResult, SystemProxyPrefix + "outcome"));
        Assert.True(HasLimitation(invalidResult, SystemProxyPrefix + "invalid-facts"));
    }

    [Fact]
    public async Task SystemProxy_InvalidLocalProxyPlan_IsNotSupported()
    {
        var client = ConfigProbeTestData.Client(
            localProxy: new LocalProxyConfig { Bind = "192.0.2.10", Port = 1080 },
            systemProxy: new SystemProxyConfig { Enabled = true });
        var probe = new SystemProxyDiagnosticProbe(client, ValidSystemProxyFacts());
        var result = await RunAsync(probe, ConfigDiagnosticCheckIds.SystemProxy);

        Assert.Equal(MeasurementState.Measured, result.State);
        Assert.Equal(EvidenceConclusion.NotSupported, result.Conclusion);
        Assert.Equal("config-plan-unsafe", Value(result, SystemProxyPrefix + "outcome"));
        Assert.Equal("invalid", Value(result, SystemProxyPrefix + "config-plan"));
    }

    [Fact]
    public async Task Probes_RejectWrongDefinitionOrNullContext()
    {
        var probes = ConfigDiagnosticProbes.Create(ConfigProbeTestData.Options(ConfigProbeTestData.Client()));
        await Assert.ThrowsAsync<ArgumentException>(async () => await probes.DnsFakeIp.ProbeAsync(
            HostProbeTestData.CreateProbeContext(ConfigDiagnosticCheckIds.EncryptedDns), default));
        await Assert.ThrowsAsync<ArgumentNullException>(async () => await probes.DnsFakeIp.ProbeAsync(null!, default));
    }

    [Fact]
    public async Task Probes_AlreadyCancelledToken_ThrowsForEveryCheck()
    {
        var probes = ConfigDiagnosticProbes.Create(ConfigProbeTestData.AllSupportedOptions());
        var cases = new (IDiagnosticProbe Probe, string CheckId)[]
        {
            (probes.DnsFakeIp, ConfigDiagnosticCheckIds.DnsFakeIp),
            (probes.EncryptedDns, ConfigDiagnosticCheckIds.EncryptedDns),
            (probes.LingranAuth, ConfigDiagnosticCheckIds.LingranAuth),
            (probes.LocalPortsAcl, ConfigDiagnosticCheckIds.LocalPortsAcl),
            (probes.SystemProxy, ConfigDiagnosticCheckIds.SystemProxy),
        };
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        foreach (var (probe, checkId) in cases)
        {
            var context = HostProbeTestData.CreateProbeContext(checkId);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
                await probe.ProbeAsync(context, cancellation.Token));
        }
    }

    [Fact]
    public async Task Engine_MaxEvidenceItems_CapsEveryConfigProbeAndDowngrades()
    {
        var registry = ConfigRegistry();
        var report = await new DiagnosticEngine(registry).RunAsync(new DiagnosticRunRequest
        {
            CheckIds = ConfigDiagnosticCheckIds.All,
            Context = HostProbeTestData.RunContext,
            Options = new DiagnosticRunOptions { MaxEvidenceItems = 1 },
        });

        Assert.Equal(DiagnosticRunStatus.Completed, report.Status);
        Assert.Equal(ConfigDiagnosticCheckIds.All.Count, report.Results.Count);
        foreach (var result in report.Results)
        {
            Assert.Equal(MeasurementState.Measured, result.State);
            Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
            Assert.Single(result.Evidence);
            Assert.True(HostProbeTestData.HasLimitation(result.Limitations, "diagnostic.evidence-truncated"));
        }
    }

    [Fact]
    public async Task Engine_MaxEvidenceBytes_CapsEveryConfigProbeAndNormalizesEmptyEvidence()
    {
        var registry = ConfigRegistry();
        var report = await new DiagnosticEngine(registry).RunAsync(new DiagnosticRunRequest
        {
            CheckIds = ConfigDiagnosticCheckIds.All,
            Context = HostProbeTestData.RunContext,
            Options = new DiagnosticRunOptions { MaxEvidenceBytes = 1 },
        });

        Assert.Equal(DiagnosticRunStatus.Completed, report.Status);
        foreach (var result in report.Results)
        {
            Assert.Empty(result.Evidence);
            Assert.Equal(MeasurementState.Unavailable, result.State);
            Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
            Assert.True(HostProbeTestData.HasLimitation(result.Limitations, "diagnostic.evidence-truncated"));
            Assert.True(HostProbeTestData.HasLimitation(result.Limitations, "diagnostic.no-evidence-retained"));
        }
    }

    [Fact]
    public async Task Engine_ConfigProbeFailure_IsIsolatedFromSuccessfulChecks()
    {
        var probes = ConfigDiagnosticProbes.Create(ConfigProbeTestData.AllSupportedOptions());
        var registry = DiagnosticRegistry.CreateDefault();
        registry.RegisterProbe(ConfigDiagnosticCheckIds.DnsFakeIp, new ThrowingProbe());
        registry.RegisterProbe(ConfigDiagnosticCheckIds.EncryptedDns, probes.EncryptedDns);
        registry.RegisterProbe(ConfigDiagnosticCheckIds.LingranAuth, probes.LingranAuth);
        registry.RegisterProbe(ConfigDiagnosticCheckIds.LocalPortsAcl, probes.LocalPortsAcl);
        registry.RegisterProbe(ConfigDiagnosticCheckIds.SystemProxy, probes.SystemProxy);

        var report = await new DiagnosticEngine(registry).RunAsync(new DiagnosticRunRequest
        {
            CheckIds = ConfigDiagnosticCheckIds.All,
            Context = HostProbeTestData.RunContext,
        });

        Assert.Equal(DiagnosticRunStatus.Completed, report.Status);
        var failed = Assert.Single(report.Results, r => r.CheckId == ConfigDiagnosticCheckIds.DnsFakeIp);
        Assert.Equal(MeasurementState.Unavailable, failed.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, failed.Conclusion);
        Assert.Empty(failed.Evidence);
        var limitation = Assert.Single(failed.Limitations, l => l.Key == "diagnostic.probe-failed");
        Assert.Equal(nameof(InvalidOperationException), limitation.Detail);

        foreach (var result in report.Results.Where(r => r.CheckId != ConfigDiagnosticCheckIds.DnsFakeIp))
        {
            Assert.Equal(MeasurementState.Measured, result.State);
            Assert.Equal(EvidenceConclusion.Supported, result.Conclusion);
        }
    }

    [Fact]
    public async Task SyntheticCredentialCanary_NeverAppearsInOutputsOrValidationErrors()
    {
        var options = ConfigProbeTestData.AllSupportedOptions();
        Assert.DoesNotContain(ConfigProbeTestData.SyntheticHandle, options.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(ConfigProbeTestData.SyntheticHandle, options.Client.ToString(), StringComparison.Ordinal);
        var probes = ConfigDiagnosticProbes.Create(options);
        var cases = new (IDiagnosticProbe Probe, string CheckId)[]
        {
            (probes.DnsFakeIp, ConfigDiagnosticCheckIds.DnsFakeIp),
            (probes.EncryptedDns, ConfigDiagnosticCheckIds.EncryptedDns),
            (probes.LingranAuth, ConfigDiagnosticCheckIds.LingranAuth),
            (probes.LocalPortsAcl, ConfigDiagnosticCheckIds.LocalPortsAcl),
            (probes.SystemProxy, ConfigDiagnosticCheckIds.SystemProxy),
        };

        foreach (var (probe, checkId) in cases)
        {
            var result = await RunAsync(probe, checkId);
            var rendered = string.Join("\n",
                result.Evidence.Select(e => e.Key + "=" + e.Value)
                    .Concat(result.Limitations.Select(l => l.Key + "=" + l.Detail))
                    .Append(result.State.ToString())
                    .Append(result.Conclusion.ToString())
                    .Append(result.ToString()));
            Assert.DoesNotContain(ConfigProbeTestData.SyntheticHandle, rendered, StringComparison.Ordinal);
        }

        var invalidOptions = new ConfigDiagnosticProbeOptions
        {
            Client = options.Client with
            {
                LocalProxy = options.Client.LocalProxy with { Port = 0 },
            },
        };
        var exception = Assert.Throws<ConfigValidationException>(() => ConfigDiagnosticProbes.Create(invalidOptions));
        var diagnostics = string.Join("|", exception.Diagnostics.Select(d => d.ToString()));
        Assert.DoesNotContain(ConfigProbeTestData.SyntheticHandle, exception.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(ConfigProbeTestData.SyntheticHandle, diagnostics, StringComparison.Ordinal);
    }

    private static DnsConfig EnabledFakeIpClientDns() => ConfigProbeTestData.DnsWithFakeIp(
        new FakeIpConfig { Enabled = true, Prefixes = ["192.0.2.0/24"] },
        ConfigProbeTestData.Doh());

    private static EncryptedDnsFacts ValidEncryptedFacts() => new()
    {
        AllCertificatesValidated = true,
        AllBootstrapsResolved = true,
        PlaintextFallbackObserved = false,
    };

    private static LingranAuthFacts ValidLingranFacts() => new()
    {
        CertificateMatchesConfiguredIdentity = true,
        AuthenticationMaterialValid = true,
        ClockWithinValidityWindow = true,
    };

    private static SystemProxyFacts ValidSystemProxyFacts() => new()
    {
        AppliedState = SystemProxyAppliedState.PointsToConfiguredLocalProxy,
        BypassOrStaleConfigurationPresent = false,
    };

    private static DiagnosticRegistry ConfigRegistry()
    {
        var registry = DiagnosticRegistry.CreateDefault();
        ConfigDiagnosticProbes.Create(ConfigProbeTestData.AllSupportedOptions()).Register(registry);
        return registry;
    }

    private static async Task<DiagnosticProbeResult> RunAsync(
        IDiagnosticProbe probe,
        string checkId,
        CancellationToken cancellationToken = default) =>
        await probe.ProbeAsync(HostProbeTestData.CreateProbeContext(checkId), cancellationToken);

    private static string? Value(DiagnosticProbeResult result, string key) =>
        HostProbeTestData.EvidenceValue(result.Evidence, key);

    private static bool HasLimitation(DiagnosticProbeResult result, string key) =>
        HostProbeTestData.HasLimitation(result.Limitations, key);

    private sealed class ThrowingProbe : IDiagnosticProbe
    {
        public ValueTask<DiagnosticProbeResult> ProbeAsync(
            DiagnosticProbeContext context,
            CancellationToken cancellationToken) =>
            throw new InvalidOperationException("synthetic-probe-failure");
    }
}
