using System.Globalization;
using System.Reflection;
using TsubasaSharp.V1.RuleSets.Builtin;

namespace TsubasaSharp.V1.Diagnostics.Host.Tests;

public sealed class RuleSetSnapshotProbeTests
{
    private const string Prefix = "config.rules-snapshot.";

    [Fact]
    public async Task DefaultProbe_RealCatalogValidation_ReportsVerifiedPublicMetadata()
    {
        var context = HostProbeTestData.CreateProbeContext(HostProbeRegistration.RuleSetSnapshotCheckId);
        var result = await new RuleSetSnapshotDiagnosticProbe().ProbeAsync(context, CancellationToken.None);

        var catalog = BuiltinRuleSets.OpenDefault();
        Assert.Equal(16, catalog.Count);
        Assert.Equal(BuiltinRuleSets.ReleaseId, catalog.ReleaseId);
        Assert.Equal(MeasurementState.Measured, result.State);
        Assert.Equal(EvidenceConclusion.Supported, result.Conclusion);
        Assert.Equal("verified", HostProbeTestData.EvidenceValue(result.Evidence, Prefix + "validation"));
        Assert.Equal(BuiltinRuleSets.ReleaseId, HostProbeTestData.EvidenceValue(result.Evidence, Prefix + "release"));
        Assert.Equal("srs-v5", HostProbeTestData.EvidenceValue(result.Evidence, Prefix + "rule-format"));
        Assert.Equal(catalog.Count.ToString(CultureInfo.InvariantCulture),
            HostProbeTestData.EvidenceValue(result.Evidence, Prefix + "set-count"));
        Assert.Equal(catalog.Count.ToString(CultureInfo.InvariantCulture),
            HostProbeTestData.EvidenceValue(result.Evidence, Prefix + "loaded-set-count"));
        Assert.True(long.Parse(
            HostProbeTestData.EvidenceValue(result.Evidence, Prefix + "rule-count")!, CultureInfo.InvariantCulture) > 0);
        Assert.NotNull(HostProbeTestData.EvidenceValue(result.Evidence, Prefix + "condition-count"));
        Assert.True(long.Parse(
            HostProbeTestData.EvidenceValue(result.Evidence, Prefix + "entry-count")!, CultureInfo.InvariantCulture) > 0);
        Assert.False(string.IsNullOrWhiteSpace(
            HostProbeTestData.EvidenceValue(result.Evidence, Prefix + "encoding-profile")));
        Assert.True(HostProbeTestData.HasLimitation(result.Limitations, Prefix + "builtin-only"));
        Assert.All(result.Evidence, e => Assert.StartsWith(Prefix, e.Key, StringComparison.Ordinal));
        Assert.All(result.Evidence, e => Assert.Equal(EvidenceClassification.Public, e.Classification));

        var observedValues = string.Join("|", result.Evidence.Select(e => e.Value));
        Assert.DoesNotContain("C:\\", observedValues, StringComparison.Ordinal);
        Assert.DoesNotContain("/tmp/", observedValues, StringComparison.Ordinal);
        Assert.DoesNotContain("/home/", observedValues, StringComparison.Ordinal);
        Assert.DoesNotContain("file://", observedValues, StringComparison.Ordinal);
        Assert.DoesNotContain("signature", observedValues, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("legal", observedValues, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task LoadFailure_ExposesOnlyStableCode_NotExceptionTextFieldOrPaths()
    {
        const string opaqueMessage = "opaque-message C:\\private\\node\\ruleset-dump.srs";
        const string opaqueField = "opaque-field C:\\private\\node\\manifest.json";
        const string opaqueId = "opaque-id-node-name";
        var constructor = Assert.Single(typeof(BuiltinRuleSetLoadException)
            .GetConstructors(BindingFlags.Instance | BindingFlags.NonPublic));
        var exception = (BuiltinRuleSetLoadException)constructor.Invoke(new object?[]
        {
            BuiltinRuleSetErrorCode.ResourceHashMismatch,
            opaqueMessage,
            opaqueId,
            opaqueField,
            new InvalidOperationException("opaque-inner-node-detail"),
        });
        var probe = new RuleSetSnapshotDiagnosticProbe(() => throw exception);
        var context = HostProbeTestData.CreateProbeContext(HostProbeRegistration.RuleSetSnapshotCheckId);

        var result = await probe.ProbeAsync(context, CancellationToken.None);

        Assert.Equal(MeasurementState.Unsupported, result.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
        Assert.Equal("failed", HostProbeTestData.EvidenceValue(result.Evidence, Prefix + "validation"));
        Assert.Equal(nameof(BuiltinRuleSetErrorCode.ResourceHashMismatch),
            HostProbeTestData.EvidenceValue(result.Evidence, Prefix + "error-code"));
        Assert.Equal(BuiltinRuleSets.ReleaseId, HostProbeTestData.EvidenceValue(result.Evidence, Prefix + "release"));
        Assert.True(HostProbeTestData.HasLimitation(result.Limitations, Prefix + "validation-failed"));
        Assert.True(HostProbeTestData.HasLimitation(result.Limitations, Prefix + "builtin-only"));

        var rendered = string.Join("|", result.Evidence.Select(e => e.Key + "=" + e.Value))
            + "|" + string.Join("|", result.Limitations.Select(l => l.Key + "=" + l.Detail));
        Assert.DoesNotContain("opaque", rendered, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("C:\\", rendered, StringComparison.Ordinal);
        Assert.DoesNotContain("private", rendered, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task NullCatalog_IsReportedAsValidationFailure()
    {
        var probe = new RuleSetSnapshotDiagnosticProbe(() => null!);
        var context = HostProbeTestData.CreateProbeContext(HostProbeRegistration.RuleSetSnapshotCheckId);

        var result = await probe.ProbeAsync(context, CancellationToken.None);

        Assert.Equal(MeasurementState.Unsupported, result.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
        Assert.Equal("null-catalog", HostProbeTestData.EvidenceValue(result.Evidence, Prefix + "error-code"));
    }

    [Fact]
    public async Task PreCancelledProbe_ThrowsOperationCancelled()
    {
        var context = HostProbeTestData.CreateProbeContext(HostProbeRegistration.RuleSetSnapshotCheckId);
        using var source = new CancellationTokenSource();
        source.Cancel();
        var probe = new RuleSetSnapshotDiagnosticProbe();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await probe.ProbeAsync(context, source.Token));
    }
}
