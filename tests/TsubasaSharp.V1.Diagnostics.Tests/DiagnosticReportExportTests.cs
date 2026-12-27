using System.Text.Json;

namespace TsubasaSharp.V1.Diagnostics.Tests;

public sealed class DiagnosticReportExportTests
{
    private static string SampleEmail => string.Concat("alice", "@", "probe-a.example");
    private static string RemediationId => "remediation" + "@" + "probe-a.example";

    private static DiagnosticReport CreateSensitiveReport()
    {
        const string checkId = "config.tun-driver";
        var context = new DiagnosticRunContext(
            "https://probe-a.example/path",
            "office wifi probe-b.example 198.51.100.7");
        var result = new DiagnosticCheckResult
        {
            CheckId = checkId,
            Group = DiagnosticCheckGroup.Configuration,
            TitleKey = $"check.{checkId}.title",
            ClaimKey = $"check.{checkId}.claim",
            State = MeasurementState.Measured,
            Conclusion = EvidenceConclusion.Supported,
            StartedAt = TestData.Start,
            CompletedAt = TestData.Start.AddSeconds(2),
            ObservedAt = TestData.Start.AddSeconds(1),
            Context = context,
            Evidence =
            [
                new DiagnosticEvidence
                {
                    Key = "evidence.probe.finding",
                    Value = "public observation at 192.0.2.80 from probe-a.example",
                    Classification = EvidenceClassification.Public,
                    Metadata = new Dictionary<string, string>
                    {
                        ["resolver"] = "192.0.2.53",
                        ["contact"] = SampleEmail,
                        [SampleEmail] = SampleEmail,
                    },
                },
                new DiagnosticEvidence
                {
                    Key = "evidence.probe.finding",
                    Value = "alice-private-home",
                    Classification = EvidenceClassification.Personal,
                    Metadata = new Dictionary<string, string> { ["who"] = SampleEmail },
                },
                new DiagnosticEvidence
                {
                    Key = "evidence.probe.finding",
                    Value = "sample-credential-value",
                    Classification = EvidenceClassification.Secret,
                },
            ],
            Limitations =
            [
                new DiagnosticLimitation("diagnostic.limitation.point-in-time", "detail at probe-b.example"),
                new DiagnosticLimitation("unknown.limitation", "leaked email " + SampleEmail),
            ],
            Remediations =
            [
                new RemediationProposal
                {
                    Id = RemediationId,
                    TitleKey = "remediation.default.title",
                    PreviewKey = $"check.{checkId}.remediation",
                },
            ],
        };

        return new DiagnosticReport
        {
            ReportId = "report-export-test",
            StartedAt = TestData.Start,
            CompletedAt = TestData.Start.AddSeconds(5),
            Status = DiagnosticRunStatus.Completed,
            Context = context,
            Results = [result],
        };
    }

    private static void AssertNoSensitiveValues(string export)
    {
        foreach (var fragment in new[]
                 {
                     "probe-a.example", "probe-b.example", "192.0.2.80", "192.0.2.53", "198.51.100.7",
                     "alice-private-home", "sample-credential-value", SampleEmail, "detail at probe-b.example", "alice",
                 })
        {
            Assert.DoesNotContain(fragment, export, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Exports_RequireExplicitConfirmation()
    {
        var report = CreateSensitiveReport();

        Assert.False(new DiagnosticExportOptions().UserConfirmed);
        Assert.Throws<DiagnosticExportNotConfirmedException>(() =>
            DiagnosticReportExporter.ExportJson(report, new DiagnosticExportOptions()));
        Assert.Throws<DiagnosticExportNotConfirmedException>(() =>
            DiagnosticReportExporter.ExportText(report, new DiagnosticExportOptions { Locale = "zh-CN" }));
        Assert.Throws<DiagnosticExportNotConfirmedException>(() =>
            DiagnosticReportExporter.ExportJson(report, new DiagnosticExportOptions { UserConfirmed = false }));
    }

    [Fact]
    public void PreviewEnvelope_IsAlwaysRedactedAndLeavesReportUnchanged()
    {
        var report = CreateSensitiveReport();
        var catalog = DiagnosticMessageCatalog.CreateDefault();

        var preview = DiagnosticReportExporter.CreatePreviewEnvelope(report, "zh-CN");

        Assert.Equal("zh-CN", preview.Locale);
        Assert.Equal("[已脱敏]", preview.Target);
        Assert.DoesNotContain("probe-b.example", preview.Network, StringComparison.Ordinal);
        Assert.DoesNotContain("198.51.100.7", preview.Network, StringComparison.Ordinal);
        Assert.Equal("zh-CN", DiagnosticMessageCatalog.NormalizeLocale(preview.Locale));
        Assert.NotEqual(default, preview.GeneratedAt);
        Assert.Equal("status.completed", preview.StatusKey);
        Assert.Equal(catalog.Get("zh-CN", "status.completed"), preview.StatusLabel);

        var result = Assert.Single(preview.Results);
        Assert.Equal(catalog.Get("zh-CN", "check.config.tun-driver.title"), result.Title);
        Assert.Equal("state.measured", result.StateKey);
        Assert.Equal(catalog.Get("zh-CN", "state.measured"), result.StateLabel);
        Assert.Equal("conclusion.supported", result.ConclusionKey);
        Assert.Equal(catalog.Get("zh-CN", "conclusion.supported"), result.ConclusionLabel);
        Assert.Equal("Configuration", result.Group);
        Assert.Equal("group.configuration", result.GroupKey);

        Assert.Equal(3, result.Evidence.Count);
        Assert.Equal("public", result.Evidence[0].Classification);
        Assert.Equal("[已脱敏]", result.Evidence[1].Value);
        Assert.Equal("personal", result.Evidence[1].Classification);
        Assert.Equal("[已脱敏]", result.Evidence[2].Value);
        Assert.Equal("secret", result.Evidence[2].Classification);
        Assert.All(result.Evidence[1].Metadata, m => Assert.Equal("[已脱敏]", m.Value));
        Assert.Equal("[已脱敏]", result.Evidence[0].Metadata.Single(m => m.Key == "resolver").Value);
        Assert.Equal("[已脱敏]", result.Evidence[0].Metadata.Single(m => m.Key == "contact").Value);

        var limitation = result.Limitations.Single(l => l.Key == "diagnostic.limitation.point-in-time");
        Assert.Equal("detail at [已脱敏]", limitation.Detail);
        Assert.Equal("leaked email [已脱敏]", result.Limitations.Single(l => l.Key == "unknown.limitation").Detail);

        var remediation = Assert.Single(result.Remediations);
        Assert.Equal("[已脱敏]", remediation.Id);
        Assert.Equal(catalog.Get("zh-CN", "check.config.tun-driver.remediation"), remediation.Preview);
        Assert.True(remediation.RequiresConfirmation);
        Assert.True(remediation.IsPreviewOnly);
        Assert.True(remediation.CanRollback);

        Assert.Equal("alice-private-home", report.Results[0].Evidence[1].Value);
        Assert.Equal("https://probe-a.example/path", report.Context.Target);
    }

    [Fact]
    public void ExportJson_English_IsRedactedCamelCaseAndCarriesLabels()
    {
        var report = CreateSensitiveReport();
        var catalog = DiagnosticMessageCatalog.CreateDefault();

        var json = DiagnosticReportExporter.ExportJson(report, new DiagnosticExportOptions
        {
            Locale = "en",
            UserConfirmed = true,
        });

        AssertNoSensitiveValues(json);
        Assert.Contains(catalog.Get("en", "check.config.tun-driver.title"), json, StringComparison.Ordinal);
        Assert.Contains(catalog.Get("en", "check.config.tun-driver.claim"), json, StringComparison.Ordinal);

        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        Assert.Equal("1", root.GetProperty("schemaVersion").GetString());
        Assert.Equal("en", root.GetProperty("locale").GetString());
        Assert.Equal("status.completed", root.GetProperty("statusKey").GetString());
        Assert.Equal(catalog.Get("en", "status.completed"), root.GetProperty("statusLabel").GetString());
        Assert.Equal("[redacted]", root.GetProperty("target").GetString());
        Assert.True(root.TryGetProperty("generatedAt", out _));
        Assert.True(root.GetProperty("results").GetArrayLength() == 1);

        var result = root.GetProperty("results")[0];
        Assert.Equal("config.tun-driver", result.GetProperty("checkId").GetString());
        Assert.Equal("Configuration", result.GetProperty("group").GetString());
        Assert.Equal("group.configuration", result.GetProperty("groupKey").GetString());
        Assert.Equal("state.measured", result.GetProperty("stateKey").GetString());
        Assert.Equal("Measured", result.GetProperty("stateLabel").GetString());
        Assert.Equal("conclusion.supported", result.GetProperty("conclusionKey").GetString());
        Assert.Equal("Supported by evidence", result.GetProperty("conclusionLabel").GetString());
        Assert.True(result.TryGetProperty("startedAt", out _));
        Assert.True(result.TryGetProperty("observedAt", out _));

        var evidence = result.GetProperty("evidence");
        Assert.Equal(3, evidence.GetArrayLength());
        Assert.Equal("public observation at [redacted] from [redacted]", evidence[0].GetProperty("value").GetString());
        Assert.Equal("public", evidence[0].GetProperty("classification").GetString());
        Assert.All(evidence[0].GetProperty("metadata").EnumerateArray(),
            m => Assert.Equal("[redacted]", m.GetProperty("value").GetString()));
        Assert.Equal("[redacted]", evidence[1].GetProperty("value").GetString());
        Assert.Equal("personal", evidence[1].GetProperty("classification").GetString());
        Assert.Equal("[redacted]", evidence[2].GetProperty("value").GetString());
        Assert.Equal("secret", evidence[2].GetProperty("classification").GetString());

        var limitation = result.GetProperty("limitations").EnumerateArray()
            .Single(l => l.GetProperty("key").GetString() == "diagnostic.limitation.point-in-time");
        Assert.Equal("detail at [redacted]", limitation.GetProperty("detail").GetString());
        Assert.Equal(catalog.Get("en", "diagnostic.limitation.point-in-time"), limitation.GetProperty("message").GetString());

        var remediation = result.GetProperty("remediations")[0];
        Assert.Equal("[redacted]", remediation.GetProperty("id").GetString());
        Assert.True(remediation.GetProperty("requiresConfirmation").GetBoolean());
        Assert.True(remediation.GetProperty("isPreviewOnly").GetBoolean());
        Assert.True(remediation.GetProperty("canRollback").GetBoolean());
        Assert.Equal(catalog.Get("en", "check.config.tun-driver.remediation"), remediation.GetProperty("preview").GetString());
        Assert.False(string.IsNullOrWhiteSpace(remediation.GetProperty("affectedConnections").GetString()));
    }

    [Fact]
    public void ExportJson_Chinese_UsesLocalizedLabelsAndPlaceholder()
    {
        var report = CreateSensitiveReport();
        var catalog = DiagnosticMessageCatalog.CreateDefault();

        var json = DiagnosticReportExporter.ExportJson(report, new DiagnosticExportOptions
        {
            Locale = "zh-CN",
            UserConfirmed = true,
        });

        AssertNoSensitiveValues(json);
        Assert.Contains("[已脱敏]", json, StringComparison.Ordinal);
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        Assert.Equal("zh-CN", root.GetProperty("locale").GetString());
        Assert.Equal("[已脱敏]", root.GetProperty("target").GetString());
        Assert.Equal("已完成", root.GetProperty("statusLabel").GetString());

        var result = root.GetProperty("results")[0];
        Assert.Equal(catalog.Get("zh-CN", "check.config.tun-driver.title"), result.GetProperty("title").GetString());
        Assert.Equal("实测", result.GetProperty("stateLabel").GetString());
        Assert.Equal("证据支持", result.GetProperty("conclusionLabel").GetString());
        Assert.Equal("配置检查", result.GetProperty("groupLabel").GetString());
        Assert.Equal("[已脱敏]", result.GetProperty("evidence")[1].GetProperty("value").GetString());
        Assert.True(result.GetProperty("remediations")[0].GetProperty("requiresConfirmation").GetBoolean());
    }

    [Fact]
    public void ExportText_EnglishAndChinese_AreRedactedAndExplainPreviewOnlyRemediation()
    {
        var report = CreateSensitiveReport();
        var catalog = DiagnosticMessageCatalog.CreateDefault();

        var english = DiagnosticReportExporter.ExportText(report, new DiagnosticExportOptions
        {
            Locale = "en",
            UserConfirmed = true,
        });
        AssertNoSensitiveValues(english);
        Assert.Contains(catalog.Get("en", "export.title"), english, StringComparison.Ordinal);
        Assert.Contains(catalog.Get("en", "check.config.tun-driver.title"), english, StringComparison.Ordinal);
        Assert.Contains("Measured", english, StringComparison.Ordinal);
        Assert.Contains("Supported by evidence", english, StringComparison.Ordinal);
        Assert.Contains(catalog.Get("en", "export.preview.only"), english, StringComparison.Ordinal);
        Assert.Contains(catalog.Get("en", "export.preview.confirm"), english, StringComparison.Ordinal);
        Assert.Contains(catalog.Get("en", "export.preview.rollback"), english, StringComparison.Ordinal);
        Assert.Contains("[redacted]", english, StringComparison.Ordinal);

        var chinese = DiagnosticReportExporter.ExportText(report, new DiagnosticExportOptions
        {
            Locale = "zh-CN",
            UserConfirmed = true,
        });
        AssertNoSensitiveValues(chinese);
        Assert.Contains(catalog.Get("zh-CN", "export.title"), chinese, StringComparison.Ordinal);
        Assert.Contains(catalog.Get("zh-CN", "check.config.tun-driver.title"), chinese, StringComparison.Ordinal);
        Assert.Contains(catalog.Get("zh-CN", "state.measured"), chinese, StringComparison.Ordinal);
        Assert.Contains(catalog.Get("zh-CN", "conclusion.supported"), chinese, StringComparison.Ordinal);
        Assert.Contains(catalog.Get("zh-CN", "export.preview.only"), chinese, StringComparison.Ordinal);
        Assert.Contains(catalog.Get("zh-CN", "export.preview.confirm"), chinese, StringComparison.Ordinal);
        Assert.Contains(catalog.Get("zh-CN", "export.preview.rollback"), chinese, StringComparison.Ordinal);
        Assert.Contains("[已脱敏]", chinese, StringComparison.Ordinal);

        Assert.Equal("alice-private-home", report.Results[0].Evidence[1].Value);
        Assert.Equal("sample-credential-value", report.Results[0].Evidence[2].Value);
    }
}
