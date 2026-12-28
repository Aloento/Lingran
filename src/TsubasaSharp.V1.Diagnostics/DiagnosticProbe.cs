namespace TsubasaSharp.V1.Diagnostics;

/// <summary>Everything a probe may know before it starts. The engine owns the limits and clock.</summary>
public sealed record DiagnosticProbeContext
{
    public required DiagnosticCheckDefinition Definition { get; init; }
    public required DiagnosticRunContext RunContext { get; init; }
    public required DateTimeOffset StartedAt { get; init; }
    public int MaxEvidenceBytes { get; init; }
    public int MaxEvidenceItems { get; init; }
}

/// <summary>
/// An injected probe seam. Implementations must honor cancellation and its timeout, must not access the
/// network or the system unless an explicit finite target is configured, and must never change policy.
/// The default registry has no probe implementations and performs no I/O.
/// </summary>
public interface IDiagnosticProbe
{
    ValueTask<DiagnosticProbeResult> ProbeAsync(DiagnosticProbeContext context, CancellationToken cancellationToken);
}

/// <summary>Raw probe output. The engine re-validates it before it can appear in a report.</summary>
public sealed record DiagnosticProbeResult
{
    public MeasurementState State { get; init; } = MeasurementState.Unavailable;
    public EvidenceConclusion Conclusion { get; init; } = EvidenceConclusion.Indeterminate;
    public DateTimeOffset? ObservedAt { get; init; }
    public IReadOnlyList<DiagnosticEvidence> Evidence { get; init; } = [];
    public IReadOnlyList<DiagnosticLimitation> Limitations { get; init; } = [];
    public IReadOnlyList<RemediationProposal> Remediations { get; init; } = [];

    public static DiagnosticProbeResult Unavailable() => new();

    public static DiagnosticProbeResult NotSupported() => new() { State = MeasurementState.Unsupported };
}
