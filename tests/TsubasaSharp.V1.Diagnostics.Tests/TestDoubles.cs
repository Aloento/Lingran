namespace TsubasaSharp.V1.Diagnostics.Tests;

internal sealed class DelegateProbe : IDiagnosticProbe
{
    private readonly Func<DiagnosticProbeContext, CancellationToken, Task<DiagnosticProbeResult>> _handler;

    public DelegateProbe(Func<DiagnosticProbeContext, CancellationToken, Task<DiagnosticProbeResult>> handler)
    {
        _handler = handler;
    }

    public ValueTask<DiagnosticProbeResult> ProbeAsync(DiagnosticProbeContext context, CancellationToken cancellationToken)
    {
        return new ValueTask<DiagnosticProbeResult>(_handler(context, cancellationToken));
    }
}

internal sealed class ManualTimeProvider : TimeProvider
{
    private DateTimeOffset _now;

    public ManualTimeProvider(DateTimeOffset now)
    {
        _now = now;
    }

    public override DateTimeOffset GetUtcNow() => _now;

    public void Advance(TimeSpan delta)
    {
        _now = _now.Add(delta);
    }
}

internal static class TestData
{
    public static readonly DateTimeOffset Start = new(2026, 1, 2, 3, 4, 5, TimeSpan.Zero);
    public static readonly DiagnosticRunContext Context = new("probe-a.example", "sample network");

    public static DiagnosticCheckResult SampleResult(string checkId = "config.tun-driver")
    {
        return new DiagnosticCheckResult
        {
            CheckId = checkId,
            Group = checkId.StartsWith("net.", StringComparison.Ordinal)
                ? DiagnosticCheckGroup.Network
                : DiagnosticCheckGroup.Configuration,
            TitleKey = $"check.{checkId}.title",
            ClaimKey = $"check.{checkId}.claim",
            State = MeasurementState.Cached,
            Conclusion = EvidenceConclusion.Supported,
            StartedAt = Start,
            CompletedAt = Start.AddSeconds(2),
            ObservedAt = Start.AddSeconds(1),
            Context = Context,
            Evidence =
            [
                new DiagnosticEvidence
                {
                    Key = "evidence.probe.finding",
                    Value = "sample observation",
                },
            ],
            Limitations = [new DiagnosticLimitation("diagnostic.limitation.point-in-time")],
            Remediations =
            [
                new RemediationProposal
                {
                    Id = $"default:{checkId}",
                    TitleKey = "remediation.default.title",
                    PreviewKey = $"check.{checkId}.remediation",
                },
            ],
        };
    }

    public static DiagnosticReport SampleReport(string reportId = "sample-report")
    {
        return new DiagnosticReport
        {
            ReportId = reportId,
            StartedAt = Start,
            CompletedAt = Start.AddSeconds(5),
            Status = DiagnosticRunStatus.Completed,
            Context = Context,
            Results = [SampleResult()],
        };
    }
}
