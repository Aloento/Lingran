using System.Globalization;
using System.Net;
using Lingran.Config;

namespace Lingran.Diagnostics.Host;

/// <summary>Check identifiers owned by <see cref="ConfigDiagnosticProbes"/>.</summary>
public static class ConfigDiagnosticCheckIds
{
    public const string DnsFakeIp = "config.dns-fake-ip";
    public const string EncryptedDns = "config.encrypted-dns";
    public const string LingranAuth = "config.lingran-auth";
    public const string LocalPortsAcl = "config.local-ports-acl";
    public const string SystemProxy = "config.system-proxy";

    /// <summary>All five check ids in registration order.</summary>
    public static IReadOnlyList<string> All { get; } =
    [
        DnsFakeIp,
        EncryptedDns,
        LingranAuth,
        LocalPortsAcl,
        SystemProxy,
    ];
}

/// <summary>
/// An opt-in set of five config-derived probes. Each check evaluates only the validated
/// client configuration plus the caller-supplied facts in <see cref="ConfigDiagnosticProbeOptions"/>;
/// none performs any operating-system or network observation. Register or call only the probes
/// you want. Probes are stateless beyond their immutable inputs and never share mutable state.
/// </summary>
public sealed class ConfigDiagnosticProbes
{
    private ConfigDiagnosticProbes(ConfigDiagnosticProbeOptions options)
    {
        Options = options;
        DnsFakeIp = new DnsFakeIpDiagnosticProbe(options.Client, options.FakeIp);
        EncryptedDns = new EncryptedDnsDiagnosticProbe(options.Client, options.EncryptedDns);
        LingranAuth = new LingranAuthDiagnosticProbe(options.Client, options.LingranAuth);
        LocalPortsAcl = new LocalPortsAclDiagnosticProbe(options.Client, options.LocalPortsAcl);
        SystemProxy = new SystemProxyDiagnosticProbe(options.Client, options.SystemProxy);
    }

    /// <summary>The validated options this set was created from.</summary>
    public ConfigDiagnosticProbeOptions Options { get; }

    public IDiagnosticProbe DnsFakeIp { get; }
    public IDiagnosticProbe EncryptedDns { get; }
    public IDiagnosticProbe LingranAuth { get; }
    public IDiagnosticProbe LocalPortsAcl { get; }
    public IDiagnosticProbe SystemProxy { get; }

    /// <summary>Validates the client configuration and creates the five config-derived probes.</summary>
    /// <exception cref="ConfigValidationException">The client configuration is not valid.</exception>
    public static ConfigDiagnosticProbes Create(ConfigDiagnosticProbeOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.Client is null)
        {
            throw new ArgumentException("A validated client configuration is required.", nameof(options));
        }

        var diagnostics = ConfigValidator.Validate(options.Client);
        if (diagnostics.Count != 0) throw new ConfigValidationException(diagnostics);

        var normalized = options with
        {
            FakeIp = options.FakeIp ?? new FakeIpPlanFacts(),
            EncryptedDns = options.EncryptedDns ?? new EncryptedDnsFacts(),
            LingranAuth = options.LingranAuth ?? new LingranAuthFacts(),
            LocalPortsAcl = options.LocalPortsAcl ?? new LocalPortsAclFacts(),
            SystemProxy = options.SystemProxy ?? new SystemProxyFacts(),
        };
        return new ConfigDiagnosticProbes(normalized);
    }

    /// <summary>Registers exactly these five probes under their config.* check ids.</summary>
    public void Register(DiagnosticRegistry registry)
    {
        ArgumentNullException.ThrowIfNull(registry);
        registry.RegisterProbe(ConfigDiagnosticCheckIds.DnsFakeIp, DnsFakeIp);
        registry.RegisterProbe(ConfigDiagnosticCheckIds.EncryptedDns, EncryptedDns);
        registry.RegisterProbe(ConfigDiagnosticCheckIds.LingranAuth, LingranAuth);
        registry.RegisterProbe(ConfigDiagnosticCheckIds.LocalPortsAcl, LocalPortsAcl);
        registry.RegisterProbe(ConfigDiagnosticCheckIds.SystemProxy, SystemProxy);
    }
}

internal abstract class ConfigDiagnosticProbe : IDiagnosticProbe
{
    protected abstract string CheckId { get; }

    protected abstract string EvidencePrefix { get; }

    public ValueTask<DiagnosticProbeResult> ProbeAsync(DiagnosticProbeContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (!string.Equals(context.Definition.Id, CheckId, StringComparison.Ordinal))
        {
            throw new ArgumentException($"This probe handles only {CheckId}.", nameof(context));
        }

        cancellationToken.ThrowIfCancellationRequested();
        return new ValueTask<DiagnosticProbeResult>(Evaluate(cancellationToken));
    }

    protected abstract DiagnosticProbeResult Evaluate(CancellationToken cancellationToken);

    protected DiagnosticEvidence Ev(string suffix, string value) => new()
    {
        Key = EvidencePrefix + suffix,
        Value = value,
        Classification = EvidenceClassification.Public,
    };

    protected DiagnosticEvidence Ev(string suffix, int value) =>
        Ev(suffix, value.ToString(CultureInfo.InvariantCulture));

    protected DiagnosticEvidence Ev(string suffix, bool value) =>
        Ev(suffix, value ? "true" : "false");

    protected static string FactText(bool? value, string whenTrue, string whenFalse) =>
        value switch
        {
            true => whenTrue,
            false => whenFalse,
            _ => "unknown",
        };
}

internal sealed class DnsFakeIpDiagnosticProbe : ConfigDiagnosticProbe
{
    private const string Prefix = "config.dns-fake-ip.";
    private const int MaxOccupiedPrefixes = 256;

    private static readonly DiagnosticLimitation ConfigOnlyLimitation = new(
        Prefix + "config-and-facts-only",
        "Evaluates the validated client fake-IP settings and caller-supplied occupied CIDRs only; it does not inspect DNS listeners, OS routes, interfaces or live queries.");

    private static readonly DiagnosticLimitation OccupiedRequiredLimitation = new(
        Prefix + "occupied-ranges-required",
        "Fake-IP is enabled but no occupied CIDR ranges were supplied, so overlap with local resolvers, loopback services or reserved ranges cannot be assessed.");

    private static readonly DiagnosticLimitation InvalidFactsLimitation = new(
        Prefix + "invalid-facts",
        "The caller-supplied occupied prefixes are malformed or exceed the fixed limit; only counts are reported.");

    private static readonly DiagnosticLimitation InvalidConfigLimitation = new(
        Prefix + "invalid-config",
        "The client configuration carried a malformed fake-IP prefix.");

    private readonly ClientConfig _client;
    private readonly FakeIpPlanFacts _facts;

    internal DnsFakeIpDiagnosticProbe(ClientConfig client, FakeIpPlanFacts facts)
    {
        _client = client;
        _facts = facts;
    }

    protected override string CheckId => ConfigDiagnosticCheckIds.DnsFakeIp;
    protected override string EvidencePrefix => Prefix;

    protected override DiagnosticProbeResult Evaluate(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var fakeIp = _client.Dns.FakeIp;
        if (!fakeIp.Enabled)
        {
            return Build(MeasurementState.Measured, EvidenceConclusion.Supported, "fake-ip-disabled",
                [Ev("fake-ip-enabled", false), Ev("fake-ip-prefix-count", 0)], ConfigOnlyLimitation);
        }

        if (fakeIp.Prefixes.IsDefaultOrEmpty)
        {
            return Build(MeasurementState.Unavailable, EvidenceConclusion.Indeterminate, "invalid-config-prefix",
                [Ev("fake-ip-enabled", true), Ev("fake-ip-prefix-count", 0)],
                ConfigOnlyLimitation, InvalidConfigLimitation);
        }

        var fakePrefixes = new List<(IPAddress Address, int Length)>();
        foreach (var prefix in fakeIp.Prefixes)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!ConfigFactAddressRules.TryParseCidr(prefix, out var address, out var length))
            {
                return Build(MeasurementState.Unavailable, EvidenceConclusion.Indeterminate, "invalid-config-prefix",
                    [Ev("fake-ip-enabled", true), Ev("fake-ip-prefix-count", fakeIp.Prefixes.Length)],
                    ConfigOnlyLimitation, InvalidConfigLimitation);
            }

            fakePrefixes.Add((address, length));
        }

        var suppliedOccupied = _facts.OccupiedPrefixes.IsDefault ? 0 : _facts.OccupiedPrefixes.Length;
        var occupied = new List<(IPAddress Address, int Length)>();
        if (!_facts.OccupiedPrefixes.IsDefaultOrEmpty)
        {
            if (suppliedOccupied > MaxOccupiedPrefixes)
            {
                return InvalidFacts(fakePrefixes.Count, suppliedOccupied);
            }

            foreach (var prefix in _facts.OccupiedPrefixes)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (!ConfigFactAddressRules.TryParseCidr(prefix, out var address, out var length))
                {
                    return InvalidFacts(fakePrefixes.Count, suppliedOccupied);
                }

                occupied.Add((address, length));
            }
        }

        if (occupied.Count == 0)
        {
            return Build(MeasurementState.Measured, EvidenceConclusion.Indeterminate, "occupied-ranges-required",
                [Ev("fake-ip-enabled", true), Ev("fake-ip-prefix-count", fakePrefixes.Count), Ev("occupied-prefix-count", 0)],
                ConfigOnlyLimitation, OccupiedRequiredLimitation);
        }

        var overlaps = 0;
        foreach (var fake in fakePrefixes)
        {
            cancellationToken.ThrowIfCancellationRequested();
            foreach (var other in occupied)
            {
                if (ConfigFactAddressRules.CidrsOverlap(fake.Address, fake.Length, other.Address, other.Length))
                {
                    overlaps++;
                    break;
                }
            }
        }

        var conclusion = overlaps == 0 ? EvidenceConclusion.Supported : EvidenceConclusion.NotSupported;
        var outcome = overlaps == 0 ? "no-overlap" : "overlap-detected";
        return Build(MeasurementState.Measured, conclusion, outcome,
            [
                Ev("fake-ip-enabled", true),
                Ev("fake-ip-prefix-count", fakePrefixes.Count),
                Ev("occupied-prefix-count", occupied.Count),
                Ev("overlap-count", overlaps),
            ],
            ConfigOnlyLimitation);
    }

    private DiagnosticProbeResult InvalidFacts(int fakeCount, int occupiedCount) =>
        Build(MeasurementState.Unavailable, EvidenceConclusion.Indeterminate, "invalid-facts",
            [
                Ev("fake-ip-enabled", true),
                Ev("fake-ip-prefix-count", fakeCount),
                Ev("occupied-prefix-count", occupiedCount),
            ],
            ConfigOnlyLimitation, InvalidFactsLimitation);

    private DiagnosticProbeResult Build(
        MeasurementState state,
        EvidenceConclusion conclusion,
        string outcome,
        IReadOnlyList<DiagnosticEvidence> evidence,
        params DiagnosticLimitation[] limitations)
    {
        var all = new List<DiagnosticEvidence>(evidence.Count + 1) { Ev("outcome", outcome) };
        all.AddRange(evidence);
        return new DiagnosticProbeResult
        {
            State = state,
            Conclusion = conclusion,
            Evidence = all,
            Limitations = limitations,
        };
    }
}

internal sealed class EncryptedDnsDiagnosticProbe : ConfigDiagnosticProbe
{
    private const string Prefix = "config.encrypted-dns.";

    private static readonly DiagnosticLimitation ConfigOnlyLimitation = new(
        Prefix + "config-and-facts-only",
        "Combines validated client DNS settings with caller-supplied observations only; it performs no DNS resolution, TLS handshake, trust-store access or live fallback check.");

    private static readonly DiagnosticLimitation NotConfiguredLimitation = new(
        Prefix + "not-configured",
        "The client uses system DNS, so there is no encrypted upstream configuration for this check to evaluate.");

    private static readonly DiagnosticLimitation ObservationsMissingLimitation = new(
        Prefix + "observations-missing",
        "Encrypted upstream configuration is present but caller observations for certificate validation, bootstrap resolution or plaintext fallback are incomplete.");

    private readonly DnsConfig _dns;
    private readonly EncryptedDnsFacts _facts;

    internal EncryptedDnsDiagnosticProbe(ClientConfig client, EncryptedDnsFacts facts)
    {
        _dns = client.Dns;
        _facts = facts;
    }

    protected override string CheckId => ConfigDiagnosticCheckIds.EncryptedDns;
    protected override string EvidencePrefix => Prefix;

    protected override DiagnosticProbeResult Evaluate(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (_dns.Mode != DnsMode.Custom)
        {
            return new DiagnosticProbeResult
            {
                State = MeasurementState.Unsupported,
                Conclusion = EvidenceConclusion.Indeterminate,
                Evidence =
                [
                    Ev("outcome", "not-configured"),
                    Ev("dns-mode", "system"),
                    Ev("encrypted-upstream-count", 0),
                    Ev("plaintext-upstream-count", 0),
                ],
                Limitations = [ConfigOnlyLimitation, NotConfiguredLimitation],
            };
        }

        var doh = 0;
        var dot = 0;
        var udp = 0;
        var tcp = 0;
        foreach (var pool in _dns.Pools)
        {
            cancellationToken.ThrowIfCancellationRequested();
            foreach (var upstream in pool.Upstreams)
            {
                switch (upstream.Type)
                {
                    case DnsUpstreamKind.Doh: doh++; break;
                    case DnsUpstreamKind.Dot: dot++; break;
                    case DnsUpstreamKind.Udp: udp++; break;
                    case DnsUpstreamKind.Tcp: tcp++; break;
                    default: break;
                }
            }
        }

        var encrypted = doh + dot;
        var plaintext = udp + tcp;
        var evidence = new List<DiagnosticEvidence>
        {
            Ev("dns-mode", "custom"),
            Ev("encrypted-upstream-count", encrypted),
            Ev("doh-upstream-count", doh),
            Ev("dot-upstream-count", dot),
            Ev("plaintext-upstream-count", plaintext),
            Ev("certificate-validation", FactText(_facts.AllCertificatesValidated, "passed", "failed")),
            Ev("bootstrap-resolution", FactText(_facts.AllBootstrapsResolved, "resolved", "failed")),
            Ev("plaintext-fallback", FactText(_facts.PlaintextFallbackObserved, "observed", "not-observed")),
        };

        if (encrypted == 0)
        {
            return plaintext > 0
                ? Build(EvidenceConclusion.NotSupported, "plaintext-only", evidence)
                : Build(EvidenceConclusion.Indeterminate, "no-upstreams", evidence, ObservationsMissingLimitation);
        }

        if (plaintext > 0) return Build(EvidenceConclusion.NotSupported, "plaintext-upstream-configured", evidence);
        if (_facts.PlaintextFallbackObserved == true)
        {
            return Build(EvidenceConclusion.NotSupported, "plaintext-fallback-observed", evidence);
        }

        if (_facts.AllCertificatesValidated == false)
        {
            return Build(EvidenceConclusion.NotSupported, "certificate-validation-failed", evidence);
        }

        if (_facts.AllBootstrapsResolved == false)
        {
            return Build(EvidenceConclusion.NotSupported, "bootstrap-resolution-failed", evidence);
        }

        if (_facts.AllCertificatesValidated != true || _facts.AllBootstrapsResolved != true
            || _facts.PlaintextFallbackObserved != false)
        {
            return Build(EvidenceConclusion.Indeterminate, "observations-missing", evidence,
                ObservationsMissingLimitation);
        }

        return Build(EvidenceConclusion.Supported, "validated", evidence);
    }

    private DiagnosticProbeResult Build(
        EvidenceConclusion conclusion,
        string outcome,
        IReadOnlyList<DiagnosticEvidence> evidence,
        params DiagnosticLimitation[] additionalLimitations)
    {
        var all = new List<DiagnosticEvidence>(evidence.Count + 1) { Ev("outcome", outcome) };
        all.AddRange(evidence);
        var limitations = new List<DiagnosticLimitation> { ConfigOnlyLimitation };
        limitations.AddRange(additionalLimitations);
        return new DiagnosticProbeResult
        {
            State = MeasurementState.Measured,
            Conclusion = conclusion,
            Evidence = all,
            Limitations = limitations,
        };
    }
}
