namespace TsubasaSharp.V1.Diagnostics;

/// <summary>The two independently extensible families of built-in checks.</summary>
public enum DiagnosticCheckGroup
{
    Configuration,
    Network,
}

/// <summary>How the value reported by one check was obtained.</summary>
public enum MeasurementState
{
    Measured,
    Cached,
    Unavailable,
    Unsupported,
}

/// <summary>The strength of the evidence for the check's claim.</summary>
public enum EvidenceConclusion
{
    Supported,
    NotSupported,
    Indeterminate,
}

/// <summary>The handling required for an evidence value before it leaves the process.</summary>
public enum EvidenceClassification
{
    Public,
    Personal,
    Secret,
}

public enum DiagnosticRunStatus
{
    Completed,
    Cancelled,
}

/// <summary>The explicit, finite diagnostic target and the network it was observed on.</summary>
public sealed record DiagnosticRunContext(string Target, string Network);

/// <summary>One labelled observation with a classification and optional raw metadata.</summary>
public sealed record DiagnosticEvidence
{
    public required string Key { get; init; }
    public string? Value { get; init; }
    public EvidenceClassification Classification { get; init; } = EvidenceClassification.Public;
    public IReadOnlyDictionary<string, string>? Metadata { get; init; }
}

/// <summary>A reason the evidence or its coverage is limited.</summary>
public sealed record DiagnosticLimitation(string Key, string? Detail = null);

/// <summary>A preview-only remediation; carrying one never applies or schedules a change.</summary>
public sealed record RemediationProposal
{
    public required string Id { get; init; }
    public required string TitleKey { get; init; }
    public required string PreviewKey { get; init; }
    public string AffectedConnectionsKey { get; init; } = "remediation.default.affected-connections";
    public string BackupKey { get; init; } = "remediation.default.backup";
    public string RollbackKey { get; init; } = "remediation.default.rollback";

    public bool RequiresConfirmation => true;
    public bool IsPreviewOnly => true;
    public bool CanRollback => !string.IsNullOrWhiteSpace(RollbackKey);
}

/// <summary>A normalized check result. A result without evidence never claims support.</summary>
public sealed record DiagnosticCheckResult
{
    public required string CheckId { get; init; }
    public required DiagnosticCheckGroup Group { get; init; }
    public required string TitleKey { get; init; }
    public required string ClaimKey { get; init; }
    public required MeasurementState State { get; init; }
    public required EvidenceConclusion Conclusion { get; init; }
    public required DateTimeOffset StartedAt { get; init; }
    public required DateTimeOffset CompletedAt { get; init; }
    public required DiagnosticRunContext Context { get; init; }
    public IReadOnlyList<DiagnosticEvidence> Evidence { get; init; } = [];
    public IReadOnlyList<DiagnosticLimitation> Limitations { get; init; } = [];
    public IReadOnlyList<RemediationProposal> Remediations { get; init; } = [];
    public DateTimeOffset? ObservedAt { get; init; }
}

/// <summary>A point-in-time report. It is never persisted unless the caller opts in.</summary>
public sealed record DiagnosticReport
{
    public const string CurrentSchemaVersion = "1";

    public string SchemaVersion { get; init; } = CurrentSchemaVersion;
    public required string ReportId { get; init; }
    public required DateTimeOffset StartedAt { get; init; }
    public required DateTimeOffset CompletedAt { get; init; }
    public required DiagnosticRunStatus Status { get; init; }
    public required DiagnosticRunContext Context { get; init; }
    public required IReadOnlyList<DiagnosticCheckResult> Results { get; init; }

    public bool IsCancelled => Status == DiagnosticRunStatus.Cancelled;
}
