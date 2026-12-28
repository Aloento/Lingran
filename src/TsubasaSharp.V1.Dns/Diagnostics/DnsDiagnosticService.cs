using System.Collections.ObjectModel;

namespace TsubasaSharp.V1.Dns;

/// <summary>Evidence categories for leak, pollution, and bypass checks.</summary>
public enum DiagnosticCheckKind
{
    /// <summary>Hypothesis: DNS queries observe an unexpected resolver or egress path.</summary>
    DnsLeak,
    /// <summary>Hypothesis: candidate DNS answers differ from a trusted control in a way consistent with tampering.</summary>
    DnsPollution,
    /// <summary>Hypothesis: observed egress IPs are outside the intended egress policy.</summary>
    EgressIp,
    /// <summary>Hypothesis: IPv6 egress is usable when policy requires it blocked.</summary>
    Ipv6Egress,
    /// <summary>Hypothesis: a route/TUN observation shows traffic escaping the selected path.</summary>
    RouteTun,
    /// <summary>Hypothesis: a WebRTC/STUN observation shows a viable reflexive/relay path outside policy.</summary>
    WebRtcStun,
}

/// <summary>Whether the evidence supports the check's bypass/leak hypothesis.</summary>
public enum DiagnosticVerdict
{
    NotSupported,
    Inconclusive,
    Supported,
}

/// <summary>
/// One raw probe result. The caller supplies observations from actual probes; this type never invents
/// network outcomes. Failed or unknown observations remain in the report as inconclusive evidence.
/// </summary>
public sealed class DiagnosticObservation
{
    public static IReadOnlyDictionary<string, string> EmptyMetadata { get; } = new ReadOnlyDictionary<string, string>(new Dictionary<string, string>());

    public required string ObservationId { get; init; }

    public required DiagnosticCheckKind Kind { get; init; }

    public string VectorId { get; init; } = string.Empty;

    public DateTimeOffset ObservedAt { get; init; }

    public bool Succeeded { get; init; }

    /// <summary>Marks an observation from a trusted encrypted/local control.</summary>
    public bool IsTrustedControl { get; init; }

    /// <summary>True supports the bypass hypothesis, false refutes it, null is unknown.</summary>
    public bool? BypassObserved { get; init; }

    public string? PoolId { get; init; }

    public string? Resolver { get; init; }

    public string? NetworkPath { get; init; }

    public string? Expected { get; init; }

    public string? Observed { get; init; }

    public string? Difference { get; init; }

    public IReadOnlyDictionary<string, string> RawMetadata { get; init; } = EmptyMetadata;
}

/// <summary>An evidence-backed verdict for one check category. Evidence ids refer to observations in the same report.</summary>
public sealed record DiagnosticFinding(
    DiagnosticCheckKind Kind,
    DiagnosticVerdict Verdict,
    string Reason,
    IReadOnlyList<string> EvidenceObservationIds);

/// <summary>Evidence pack from diagnostics. Diagnostics are observational and never alter DNS or egress policy.</summary>
public sealed record DnsDiagnosticReport(
    DateTimeOffset GeneratedAt,
    IReadOnlyList<DiagnosticObservation> Observations,
    IReadOnlyList<DiagnosticFinding> Findings)
{
    public bool PolicyChanged => false;

    public DiagnosticFinding GetFinding(DiagnosticCheckKind kind)
    {
        return Findings.FirstOrDefault(finding => finding.Kind == kind)
            ?? throw new KeyNotFoundException($"No diagnostic finding was produced for {kind}.");
    }
}

/// <summary>A probe that gathers actual observations. Implementations own all network or local checks.</summary>
public interface IDiagnosticProbe
{
    DiagnosticCheckKind Kind { get; }

    ValueTask<IReadOnlyList<DiagnosticObservation>> ProbeAsync(CancellationToken cancellationToken = default);
}

/// <summary>Run the configured probes and aggregate their raw evidence into verdicts.</summary>
public interface IDnsDiagnosticService
{
    ValueTask<DnsDiagnosticReport> RunAsync(CancellationToken cancellationToken = default);
}

/// <summary>Thresholds for conservative evidence evaluation.</summary>
public sealed class DnsDiagnosticOptions
{
    public int MinimumSamplesPerCheck { get; init; } = 2;

    /// <summary>DNS checks need at least one successful observation from a trusted control in addition to repeated samples.</summary>
    public bool RequireTrustedControlForDnsChecks { get; init; } = true;

    public IReadOnlyList<DiagnosticCheckKind> RequiredChecks { get; init; } =
    [
        DiagnosticCheckKind.DnsLeak,
        DiagnosticCheckKind.DnsPollution,
        DiagnosticCheckKind.EgressIp,
        DiagnosticCheckKind.Ipv6Egress,
        DiagnosticCheckKind.RouteTun,
        DiagnosticCheckKind.WebRtcStun,
    ];

    internal void Validate()
    {
        if (MinimumSamplesPerCheck < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(MinimumSamplesPerCheck));
        }
        if (RequiredChecks is null || RequiredChecks.Any(static kind => !Enum.IsDefined(kind)))
        {
            throw new ArgumentException("RequiredChecks cannot be null or contain unknown check kinds.");
        }
    }
}

/// <summary>
/// Evidence-only diagnostics aggregator. It performs no probing itself and cannot fabricate results.
/// Missing observations, probe failures, insufficient repeated samples, missing trusted DNS controls,
/// or conflicting samples produce Inconclusive. Only unanimous, sufficient observed evidence reaches
/// Supported or NotSupported. Running diagnostics never mutates DNS policy or networking state.
/// </summary>
public sealed class DnsDiagnosticService : IDnsDiagnosticService
{
    private readonly Dictionary<DiagnosticCheckKind, IDiagnosticProbe> _probes;
    private readonly DnsDiagnosticOptions _options;
    private readonly TimeProvider _timeProvider;

    public DnsDiagnosticService(
        IEnumerable<IDiagnosticProbe> probes,
        DnsDiagnosticOptions? options = null,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(probes);
        options ??= new DnsDiagnosticOptions();
        options.Validate();
        _options = options;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _probes = new Dictionary<DiagnosticCheckKind, IDiagnosticProbe>();
        foreach (IDiagnosticProbe probe in probes)
        {
            ArgumentNullException.ThrowIfNull(probe);
            if (!Enum.IsDefined(probe.Kind))
            {
                throw new ArgumentException($"Unknown diagnostic probe kind {probe.Kind}.", nameof(probes));
            }
            if (!_probes.TryAdd(probe.Kind, probe))
            {
                throw new ArgumentException($"Duplicate diagnostic probe for {probe.Kind}.", nameof(probes));
            }
        }
    }

    public async ValueTask<DnsDiagnosticReport> RunAsync(CancellationToken cancellationToken = default)
    {
        List<DiagnosticObservation> observations = [];
        foreach (DiagnosticCheckKind kind in Enum.GetValues<DiagnosticCheckKind>())
        {
            if (!_probes.TryGetValue(kind, out IDiagnosticProbe? probe))
            {
                continue;
            }

            cancellationToken.ThrowIfCancellationRequested();
            IReadOnlyList<DiagnosticObservation>? samples;
            try
            {
                samples = await probe.ProbeAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                observations.Add(CreateProbeFailure(kind, ex));
                continue;
            }

            if (samples is null)
            {
                observations.Add(CreateProbeFailure(kind, new InvalidOperationException("The probe returned a null observation list.")));
                continue;
            }

            foreach (DiagnosticObservation? sample in samples)
            {
                if (sample is null || sample.Kind != kind || string.IsNullOrWhiteSpace(sample.ObservationId))
                {
                    observations.Add(CreateProbeFailure(kind, new InvalidOperationException("The probe returned a null, unnamed, or misclassified observation.")));
                    continue;
                }
                observations.Add(sample);
            }
        }

        DiagnosticCheckKind[] evaluatedKinds = _options.RequiredChecks
            .Concat(_probes.Keys)
            .Distinct()
            .OrderBy(static kind => kind)
            .ToArray();
        List<DiagnosticFinding> findings = new(evaluatedKinds.Length);
        foreach (DiagnosticCheckKind kind in evaluatedKinds)
        {
            DiagnosticObservation[] forKind = observations.Where(observation => observation.Kind == kind).ToArray();
            findings.Add(Evaluate(kind, forKind));
        }

        return new DnsDiagnosticReport(
            _timeProvider.GetUtcNow(),
            observations.AsReadOnly(),
            findings.AsReadOnly());
    }

    private DiagnosticFinding Evaluate(DiagnosticCheckKind kind, DiagnosticObservation[] observations)
    {
        if (observations.Length == 0)
        {
            return new DiagnosticFinding(kind, DiagnosticVerdict.Inconclusive, "No observations were collected for this check.", []);
        }

        DiagnosticObservation[] valid = observations
            .Where(static observation => observation.Succeeded && observation.BypassObserved.HasValue)
            .ToArray();
        string[] evidenceIds = observations.Select(static observation => observation.ObservationId).ToArray();
        bool requiresControl = kind is DiagnosticCheckKind.DnsLeak or DiagnosticCheckKind.DnsPollution;
        DiagnosticObservation[] candidateEvidence;
        if (requiresControl)
        {
            candidateEvidence = valid.Where(static observation => !observation.IsTrustedControl).ToArray();
            DiagnosticObservation[] controls = valid.Where(static observation => observation.IsTrustedControl).ToArray();
            if (_options.RequireTrustedControlForDnsChecks
                && !controls.Any(static observation => observation.BypassObserved == false))
            {
                return new DiagnosticFinding(
                    kind, DiagnosticVerdict.Inconclusive,
                    "No successful trusted-control observation that refutes the bypass hypothesis is available for this DNS check.",
                    evidenceIds);
            }
            if (controls.Any(static observation => observation.BypassObserved == true))
            {
                return new DiagnosticFinding(
                    kind, DiagnosticVerdict.Inconclusive,
                    "A trusted-control observation supports the bypass hypothesis, so the control baseline is not valid.",
                    evidenceIds);
            }
        }
        else
        {
            candidateEvidence = valid;
        }

        if (candidateEvidence.Length < _options.MinimumSamplesPerCheck)
        {
            return new DiagnosticFinding(
                kind, DiagnosticVerdict.Inconclusive,
                $"Only {candidateEvidence.Length} successful candidate observations with a definite outcome are available; {_options.MinimumSamplesPerCheck} are required.",
                evidenceIds);
        }

        int supported = candidateEvidence.Count(static observation => observation.BypassObserved == true);
        int refuted = candidateEvidence.Count(static observation => observation.BypassObserved == false);
        if (supported > 0 && refuted > 0)
        {
            return new DiagnosticFinding(
                kind, DiagnosticVerdict.Inconclusive,
                $"Observations conflict: {supported} support the bypass hypothesis and {refuted} refute it.",
                evidenceIds);
        }

        if (supported >= _options.MinimumSamplesPerCheck)
        {
            return new DiagnosticFinding(
                kind, DiagnosticVerdict.Supported,
                $"{supported} successful observations support the bypass hypothesis and none refute it.",
                evidenceIds);
        }

        if (refuted >= _options.MinimumSamplesPerCheck)
        {
            return new DiagnosticFinding(
                kind, DiagnosticVerdict.NotSupported,
                $"{refuted} successful observations refute the bypass hypothesis and none support it.",
                evidenceIds);
        }

        return new DiagnosticFinding(kind, DiagnosticVerdict.Inconclusive, "The observations are not sufficient for a definite verdict.", evidenceIds);
    }

    private DiagnosticObservation CreateProbeFailure(DiagnosticCheckKind kind, Exception exception)
    {
        return new DiagnosticObservation
        {
            ObservationId = $"{kind}:probe-error:{Guid.NewGuid():N}",
            Kind = kind,
            VectorId = "probe-execution",
            ObservedAt = _timeProvider.GetUtcNow(),
            Succeeded = false,
            IsTrustedControl = false,
            BypassObserved = null,
            Expected = "Probe returns observations for its declared kind.",
            Observed = exception.GetType().FullName ?? exception.GetType().Name,
            Difference = exception.Message,
            RawMetadata = new ReadOnlyDictionary<string, string>(new Dictionary<string, string>
            {
                ["exception"] = exception.GetType().FullName ?? exception.GetType().Name,
                ["message"] = exception.Message,
            }),
        };
    }
}
