using System.Globalization;
using TsubasaSharp.V1.RuleSets;
using TsubasaSharp.V1.RuleSets.Builtin;

namespace TsubasaSharp.V1.Diagnostics.Host;

/// <summary>
/// Validates the embedded built-in v20261227 catalog through its public all-or-nothing loader.
/// Evidence contains only public catalog metadata; it does not read an active on-disk snapshot.
/// </summary>
public sealed class RuleSetSnapshotDiagnosticProbe : IDiagnosticProbe
{
    private const string Prefix = "config.rules-snapshot.";
    private const int ExpectedSetCount = 16;
    private static readonly DiagnosticLimitation BuiltinOnlyLimitation = new(
        "config.rules-snapshot.builtin-only",
        "Validates only the embedded built-in catalog (all-or-nothing hash, shape and load checks). It does not inspect an active, modified or downloaded snapshot and makes no signature-trust or legal-review claim.");

    private readonly Func<BuiltinRuleSetCatalog> _openCatalog;

    public RuleSetSnapshotDiagnosticProbe() : this(BuiltinRuleSets.OpenDefault)
    {
    }

    internal RuleSetSnapshotDiagnosticProbe(Func<BuiltinRuleSetCatalog> openCatalog)
    {
        _openCatalog = openCatalog ?? throw new ArgumentNullException(nameof(openCatalog));
    }

    public ValueTask<DiagnosticProbeResult> ProbeAsync(DiagnosticProbeContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        cancellationToken.ThrowIfCancellationRequested();
        return new ValueTask<DiagnosticProbeResult>(Probe(cancellationToken));
    }

    private DiagnosticProbeResult Probe(CancellationToken cancellationToken)
    {
        try
        {
            var catalog = _openCatalog();
            if (catalog is null) return Failure("null-catalog");
            if (!string.Equals(catalog.ReleaseId, BuiltinRuleSets.ReleaseId, StringComparison.Ordinal)
                || !string.Equals(catalog.ReleaseId, BuiltinRuleSetCatalog.DefaultReleaseId, StringComparison.Ordinal))
            {
                return Failure("release-mismatch");
            }

            if (catalog.Count != ExpectedSetCount || catalog.Sets.Count != ExpectedSetCount) return Failure("set-count-mismatch");

            var seen = new HashSet<string>(StringComparer.Ordinal);
            var profiles = new HashSet<string>(StringComparer.Ordinal);
            long totalRules = 0;
            long totalConditions = 0;
            long totalEntries = 0;
            foreach (var info in catalog.Sets)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (!IsPlausibleInfo(info)) return Failure("malformed-info");
                if (!seen.Add(info.Id)) return Failure("duplicate-set-id");
                if (!catalog.TryGet(info.Id, out var compiled) || compiled is null) return Failure("set-not-loadable");
                if (compiled.Rules.Count != info.RuleCount) return Failure("rule-count-mismatch");
                totalRules += info.RuleCount;
                totalConditions += info.ConditionCount;
                totalEntries += info.EntryCount;
                profiles.Add(info.EncodingProfile);
            }

            if (seen.Count != ExpectedSetCount || seen.Count != catalog.Count) return Failure("set-count-mismatch");
            cancellationToken.ThrowIfCancellationRequested();
            return new DiagnosticProbeResult
            {
                State = MeasurementState.Measured,
                Conclusion = EvidenceConclusion.Supported,
                Evidence =
                [
                    Ev("validation", "verified"),
                    Ev("release", catalog.ReleaseId),
                    Ev("rule-format", "srs-v5"),
                    Ev("set-count", catalog.Count),
                    Ev("loaded-set-count", seen.Count),
                    Ev("rule-count", totalRules),
                    Ev("condition-count", totalConditions),
                    Ev("entry-count", totalEntries),
                    Ev("encoding-profile", string.Join(",", profiles.Order(StringComparer.Ordinal))),
                ],
                Limitations = [BuiltinOnlyLimitation],
            };
        }
        catch (BuiltinRuleSetLoadException ex)
        {
            // ex.Message, ex.Field and inner exception text can contain internal paths or resource detail.
            return Failure(ex.Code.ToString());
        }
    }

    private static bool IsPlausibleInfo(BuiltinRuleSetInfo info)
    {
        if (string.IsNullOrWhiteSpace(info.Id) || info.ByteCount <= 0 || info.RuleCount <= 0
            || info.ConditionCount < 0 || info.EntryCount <= 0 || string.IsNullOrWhiteSpace(info.EncodingProfile))
        {
            return false;
        }

        if (info.Sha256 is not { Length: 64 } sha) return false;
        foreach (var ch in sha)
        {
            if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return false;
        }

        return true;
    }

    private static DiagnosticProbeResult Failure(string code) => new()
    {
        State = MeasurementState.Unsupported,
        Conclusion = EvidenceConclusion.Indeterminate,
        Evidence = [Ev("validation", "failed"), Ev("error-code", code), Ev("release", BuiltinRuleSets.ReleaseId)],
        Limitations =
        [
            new("config.rules-snapshot.validation-failed", "The embedded built-in catalog did not pass all validation checks; only a stable error code is reported."),
            BuiltinOnlyLimitation,
        ],
    };

    private static DiagnosticEvidence Ev(string suffix, string value) => new() { Key = Prefix + suffix, Value = value };
    private static DiagnosticEvidence Ev(string suffix, long value) => Ev(suffix, value.ToString(CultureInfo.InvariantCulture));
}
