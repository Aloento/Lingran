using System.Text.Json;
using System.Text.Json.Serialization;

namespace TsubasaSharp.V1.Diagnostics;

/// <summary>Caller-provided export preferences. UserConfirmed must be set only after explicit consent.</summary>
public sealed record DiagnosticExportOptions
{
    public string Locale { get; init; } = "en";
    public bool UserConfirmed { get; init; }
}

/// <summary>Raised when an export is attempted without the caller recording the user's confirmation.</summary>
public sealed class DiagnosticExportNotConfirmedException : InvalidOperationException
{
    public DiagnosticExportNotConfirmedException()
        : base("Diagnostic export requires explicit user confirmation.")
    {
    }
}

/// <summary>A localized, redacted projection of a report. Never contains raw private evidence.</summary>
public sealed record DiagnosticExportEnvelope
{
    public required string SchemaVersion { get; init; }
    public required DateTimeOffset GeneratedAt { get; init; }
    public required string Locale { get; init; }
    public required string StatusKey { get; init; }
    public required string StatusLabel { get; init; }
    public required DateTimeOffset StartedAt { get; init; }
    public required DateTimeOffset CompletedAt { get; init; }
    public required string Target { get; init; }
    public required string Network { get; init; }
    public required IReadOnlyList<DiagnosticExportResult> Results { get; init; }
}

public sealed record DiagnosticExportResult
{
    public required string CheckId { get; init; }
    public required string Group { get; init; }
    public required string GroupKey { get; init; }
    public required string GroupLabel { get; init; }
    public required string TitleKey { get; init; }
    public required string Title { get; init; }
    public required string ClaimKey { get; init; }
    public required string Claim { get; init; }
    public required string StateKey { get; init; }
    public required string StateLabel { get; init; }
    public required string ConclusionKey { get; init; }
    public required string ConclusionLabel { get; init; }
    public required DateTimeOffset StartedAt { get; init; }
    public required DateTimeOffset CompletedAt { get; init; }
    public DateTimeOffset? ObservedAt { get; init; }
    public required IReadOnlyList<DiagnosticExportEvidence> Evidence { get; init; }
    public required IReadOnlyList<DiagnosticExportLimitation> Limitations { get; init; }
    public required IReadOnlyList<DiagnosticExportRemediation> Remediations { get; init; }
}

public sealed record DiagnosticExportEvidence
{
    public required string Key { get; init; }
    public required string Label { get; init; }
    public string? Value { get; init; }
    public required string Classification { get; init; }
    public required IReadOnlyList<DiagnosticExportMetadata> Metadata { get; init; }
}

public sealed record DiagnosticExportMetadata
{
    public required string Key { get; init; }
    public required string Value { get; init; }
}

public sealed record DiagnosticExportLimitation
{
    public required string Key { get; init; }
    public required string Message { get; init; }
    public string? Detail { get; init; }
}

public sealed record DiagnosticExportRemediation
{
    public required string Id { get; init; }
    public required string TitleKey { get; init; }
    public required string Title { get; init; }
    public required string PreviewKey { get; init; }
    public required string Preview { get; init; }
    public required string AffectedConnectionsKey { get; init; }
    public required string AffectedConnections { get; init; }
    public required string BackupKey { get; init; }
    public required string Backup { get; init; }
    public required string RollbackKey { get; init; }
    public required string Rollback { get; init; }
    public required bool RequiresConfirmation { get; init; }
    public required bool IsPreviewOnly { get; init; }
    public required bool CanRollback { get; init; }
}
