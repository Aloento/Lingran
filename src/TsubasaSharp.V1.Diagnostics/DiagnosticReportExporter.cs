using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace TsubasaSharp.V1.Diagnostics;

/// <summary>
/// Localizes and redacts a report for explicit sharing. Building an envelope never touches the original
/// report; JSON and text exports require opting in through <see cref="DiagnosticExportOptions.UserConfirmed"/>.
/// </summary>
public static class DiagnosticReportExporter
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    /// <summary>Builds a redacted, localized preview without requiring confirmation. It is safe to show in-app.</summary>
    public static DiagnosticExportEnvelope CreatePreviewEnvelope(
        DiagnosticReport report,
        string? locale = "en",
        DiagnosticMessageCatalog? messages = null)
    {
        ArgumentNullException.ThrowIfNull(report);
        var catalog = messages ?? DiagnosticMessageCatalog.CreateDefault();
        var normalizedLocale = DiagnosticMessageCatalog.NormalizeLocale(locale);
        return BuildEnvelope(report, normalizedLocale, catalog);
    }

    /// <summary>Serializes a redacted report after explicit confirmation was recorded.</summary>
    public static string ExportJson(
        DiagnosticReport report,
        DiagnosticExportOptions options,
        DiagnosticMessageCatalog? messages = null)
    {
        ArgumentNullException.ThrowIfNull(report);
        EnsureConfirmed(options);
        var envelope = CreatePreviewEnvelope(report, options.Locale, messages);
        return JsonSerializer.Serialize(envelope, JsonOptions);
    }

    /// <summary>Renders a redacted, localized text report after explicit confirmation was recorded.</summary>
    public static string ExportText(
        DiagnosticReport report,
        DiagnosticExportOptions options,
        DiagnosticMessageCatalog? messages = null)
    {
        ArgumentNullException.ThrowIfNull(report);
        EnsureConfirmed(options);
        var catalog = messages ?? DiagnosticMessageCatalog.CreateDefault();
        var locale = DiagnosticMessageCatalog.NormalizeLocale(options.Locale);
        var envelope = BuildEnvelope(report, locale, catalog);
        return RenderText(envelope, locale, catalog);
    }

    private static void EnsureConfirmed(DiagnosticExportOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!options.UserConfirmed)
        {
            throw new DiagnosticExportNotConfirmedException();
        }
    }

    private static DiagnosticExportEnvelope BuildEnvelope(
        DiagnosticReport report,
        string locale,
        DiagnosticMessageCatalog messages)
    {
        var placeholder = Placeholder(messages, locale);
        string Label(string? key)
        {
            if (string.IsNullOrEmpty(key))
            {
                return string.Empty;
            }

            return messages.Contains(key)
                ? messages.Get(locale, key)
                : DiagnosticRedactor.Scrub(key, placeholder) ?? placeholder;
        }

        string Scrub(string? text) => DiagnosticRedactor.Scrub(text, placeholder) ?? string.Empty;

        var results = new DiagnosticExportResult[report.Results.Count];
        for (var i = 0; i < report.Results.Count; i++)
        {
            var result = report.Results[i];
            var stateKey = StateKey(result.State);
            var conclusionKey = ConclusionKey(result.Conclusion);

            var evidence = new DiagnosticExportEvidence[result.Evidence.Count];
            for (var j = 0; j < result.Evidence.Count; j++)
            {
                var item = result.Evidence[j];
                var publicEvidence = item.Classification == EvidenceClassification.Public;
                var metadata = new DiagnosticExportMetadata[item.Metadata?.Count ?? 0];
                var metadataIndex = 0;
                if (item.Metadata is not null)
                {
                    foreach (var pair in item.Metadata)
                    {
                        metadata[metadataIndex++] = new DiagnosticExportMetadata
                        {
                            Key = Scrub(pair.Key),
                            Value = publicEvidence ? Scrub(pair.Value) : placeholder,
                        };
                    }
                }

                evidence[j] = new DiagnosticExportEvidence
                {
                    Key = item.Key,
                    Label = Label(item.Key),
                    Value = publicEvidence ? DiagnosticRedactor.Scrub(item.Value, placeholder) : placeholder,
                    Classification = ClassificationKey(item.Classification),
                    Metadata = metadata,
                };
            }

            var limitations = new DiagnosticExportLimitation[result.Limitations.Count];
            for (var j = 0; j < result.Limitations.Count; j++)
            {
                var limitation = result.Limitations[j];
                limitations[j] = new DiagnosticExportLimitation
                {
                    Key = limitation.Key,
                    Message = Label(limitation.Key),
                    Detail = DiagnosticRedactor.Scrub(limitation.Detail, placeholder),
                };
            }

            var remediations = new DiagnosticExportRemediation[result.Remediations.Count];
            for (var j = 0; j < result.Remediations.Count; j++)
            {
                var remediation = result.Remediations[j];
                remediations[j] = new DiagnosticExportRemediation
                {
                    Id = Scrub(remediation.Id),
                    TitleKey = remediation.TitleKey,
                    Title = Label(remediation.TitleKey),
                    PreviewKey = remediation.PreviewKey,
                    Preview = Label(remediation.PreviewKey),
                    AffectedConnectionsKey = remediation.AffectedConnectionsKey,
                    AffectedConnections = Label(remediation.AffectedConnectionsKey),
                    BackupKey = remediation.BackupKey,
                    Backup = Label(remediation.BackupKey),
                    RollbackKey = remediation.RollbackKey,
                    Rollback = Label(remediation.RollbackKey),
                    RequiresConfirmation = remediation.RequiresConfirmation,
                    IsPreviewOnly = remediation.IsPreviewOnly,
                    CanRollback = remediation.CanRollback,
                };
            }

            results[i] = new DiagnosticExportResult
            {
                CheckId = result.CheckId,
                Group = result.Group.ToString(),
                GroupKey = result.Group == DiagnosticCheckGroup.Network ? "group.network" : "group.configuration",
                GroupLabel = Label(result.Group == DiagnosticCheckGroup.Network ? "group.network" : "group.configuration"),
                TitleKey = result.TitleKey,
                Title = Label(result.TitleKey),
                ClaimKey = result.ClaimKey,
                Claim = Label(result.ClaimKey),
                StateKey = stateKey,
                StateLabel = Label(stateKey),
                ConclusionKey = conclusionKey,
                ConclusionLabel = Label(conclusionKey),
                StartedAt = result.StartedAt,
                CompletedAt = result.CompletedAt,
                ObservedAt = result.ObservedAt,
                Evidence = evidence,
                Limitations = limitations,
                Remediations = remediations,
            };
        }

        var statusKey = report.Status == DiagnosticRunStatus.Cancelled ? "status.cancelled" : "status.completed";
        return new DiagnosticExportEnvelope
        {
            SchemaVersion = report.SchemaVersion,
            GeneratedAt = DateTimeOffset.UtcNow,
            Locale = locale,
            StatusKey = statusKey,
            StatusLabel = Label(statusKey),
            StartedAt = report.StartedAt,
            CompletedAt = report.CompletedAt,
            Target = Scrub(report.Context.Target),
            Network = Scrub(report.Context.Network),
            Results = results,
        };
    }

    private static string RenderText(DiagnosticExportEnvelope envelope, string locale, DiagnosticMessageCatalog messages)
    {
        var placeholder = Placeholder(messages, locale);
        string L(string key) => messages.Contains(key) ? messages.Get(locale, key) : DiagnosticRedactor.Scrub(key, placeholder) ?? placeholder;
        string Timestamp(DateTimeOffset value) => value.ToString("O", CultureInfo.InvariantCulture);

        var text = new StringBuilder();
        void Line(string value = "") => text.Append(value).Append('\n');

        Line(L("export.title"));
        Line($"{L("export.field.status")}: {envelope.StatusLabel}");
        Line($"{L("export.field.generated")}: {Timestamp(envelope.GeneratedAt)}");
        Line($"{L("export.field.started")}: {Timestamp(envelope.StartedAt)}");
        Line($"{L("export.field.completed")}: {Timestamp(envelope.CompletedAt)}");
        Line($"{L("export.field.target")}: {envelope.Target}");
        Line($"{L("export.field.network")}: {envelope.Network}");

        foreach (var result in envelope.Results)
        {
            Line();
            Line($"[{result.CheckId}] {result.Title}");
            Line($"{L("export.field.group")}: {result.GroupLabel} ({result.Group})");
            Line($"{L("export.field.claim")}: {result.Claim}");
            Line($"{L("export.field.started")}: {Timestamp(result.StartedAt)}");
            Line($"{L("export.field.completed")}: {Timestamp(result.CompletedAt)}");
            Line($"{L("export.field.observed")}: {(result.ObservedAt is null ? L("export.none") : Timestamp(result.ObservedAt.Value))}");
            Line($"{L("export.field.state")}: {result.StateLabel}");
            Line($"{L("export.field.conclusion")}: {result.ConclusionLabel}");

            if (result.Evidence.Count == 0)
            {
                Line($"{L("export.field.evidence")}: {L("export.none")}");
            }
            else
            {
                Line($"{L("export.field.evidence")}:");
                foreach (var evidence in result.Evidence)
                {
                    Line($"  - {evidence.Label}{(string.IsNullOrEmpty(evidence.Value) ? string.Empty : ": " + evidence.Value)}");
                    Line($"      {L("export.field.classification")}: {evidence.Classification}");
                    if (evidence.Metadata.Count > 0)
                    {
                        Line($"      {L("export.field.metadata")}:");
                        foreach (var pair in evidence.Metadata)
                        {
                            Line($"        {pair.Key} = {pair.Value}");
                        }
                    }
                }
            }

            if (result.Limitations.Count == 0)
            {
                Line($"{L("export.field.limitations")}: {L("export.none")}");
            }
            else
            {
                Line($"{L("export.field.limitations")}:");
                foreach (var limitation in result.Limitations)
                {
                    Line($"  - {limitation.Message}{(string.IsNullOrEmpty(limitation.Detail) ? string.Empty : ": " + limitation.Detail)} [{limitation.Key}]");
                }
            }

            Line($"{L("export.field.remediations")}:");
            if (result.Remediations.Count == 0)
            {
                Line($"  {L("export.none")}");
            }
            else
            {
                foreach (var remediation in result.Remediations)
                {
                    Line($"  - {remediation.Title}");
                    Line($"      {remediation.Preview}");
                    Line($"      {L("export.label.affected-connections")}: {remediation.AffectedConnections}");
                    Line($"      {L("export.label.backup")}: {remediation.Backup}");
                    Line($"      {L("export.label.rollback")}: {(remediation.CanRollback ? remediation.Rollback : L("export.preview.no-rollback"))}");
                    if (remediation.IsPreviewOnly)
                    {
                        Line($"      {L("export.preview.only")}");
                    }

                    if (remediation.RequiresConfirmation)
                    {
                        Line($"      {L("export.preview.confirm")}");
                    }

                    if (remediation.CanRollback)
                    {
                        Line($"      {L("export.preview.rollback")}");
                    }
                }
            }
        }

        return text.ToString();
    }

    private static string Placeholder(DiagnosticMessageCatalog messages, string locale)
    {
        return messages.Contains("export.redacted")
            ? messages.Get(locale, "export.redacted")
            : DiagnosticRedactor.DefaultPlaceholder;
    }

    private static string StateKey(MeasurementState state)
    {
        return state switch
        {
            MeasurementState.Measured => "state.measured",
            MeasurementState.Cached => "state.cached",
            MeasurementState.Unavailable => "state.unavailable",
            MeasurementState.Unsupported => "state.unsupported",
            _ => $"state.{state}",
        };
    }

    private static string ConclusionKey(EvidenceConclusion conclusion)
    {
        return conclusion switch
        {
            EvidenceConclusion.Supported => "conclusion.supported",
            EvidenceConclusion.NotSupported => "conclusion.not-supported",
            EvidenceConclusion.Indeterminate => "conclusion.indeterminate",
            _ => $"conclusion.{conclusion}",
        };
    }

    private static string ClassificationKey(EvidenceClassification classification)
    {
        return classification switch
        {
            EvidenceClassification.Public => "public",
            EvidenceClassification.Personal => "personal",
            EvidenceClassification.Secret => "secret",
            _ => "unknown",
        };
    }
}
