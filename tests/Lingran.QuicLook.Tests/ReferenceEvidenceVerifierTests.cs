using Lingran.QuicLook.Probe;

namespace Lingran.QuicLook.Tests;

public sealed class ReferenceEvidenceVerifierTests
{
    private static string DefaultRoot
    {
        get
        {
            for (DirectoryInfo? dir = new(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
            {
                if (File.Exists(Path.Combine(dir.FullName, "Lingran.slnx")))
                {
                    return Path.Combine(dir.FullName, "tmp", "v1.0.0-run");
                }
            }

            return Path.Combine(Directory.GetCurrentDirectory(), "tmp", "v1.0.0-run");
        }
    }

    [Fact]
    public void Verify_MissingInputs_FailsClosed()
    {
        string root = Path.Combine(Path.GetTempPath(), "lingran-missing-" + Guid.NewGuid().ToString("n"));
        ReferenceEvidenceReport report = ReferenceEvidenceVerifier.Verify(root, root);
        Assert.False(report.Passed);
        Assert.NotEmpty(report.Violations);
        Assert.Contains(report.Violations, v => v.Contains("missing", StringComparison.Ordinal));
    }

    [Fact]
    public void ApprovedU2Reference_WhenPresentOnHost_PassesPinnedVerification()
    {
        string root = Environment.GetEnvironmentVariable("TSUBASA_U2_EVAL_ROOT") ?? DefaultRoot;
        string reports = Path.Combine(root, "reports");
        string evidence = Path.Combine(root, "prototypes", "anti-detect-eval", "runs", "u2-invariants-20261230");
        if (!Directory.Exists(reports) || !Directory.Exists(evidence)) return;
        ReferenceEvidenceReport report = ReferenceEvidenceVerifier.Verify(reports, evidence);
        Assert.True(report.Passed, string.Join(Environment.NewLine, report.Violations));
        Assert.Equal(6, report.Samples.Count);
        Assert.NotNull(report.LookEvaluation);
        Assert.True(report.LookEvaluation!.H3Pass);
        Assert.True(report.LookEvaluation.H4Pass);
        Assert.Equal(ApprovedEvaluationPins.ApprovedPlanSha256, report.VerifiedHashes["approvedPlan"]);
        Assert.Equal(ApprovedEvaluationPins.ApprovedAmendmentSha256, report.VerifiedHashes["approvedAmendment"]);
        Assert.Equal(ApprovedEvaluationPins.SummarySha256, report.VerifiedHashes["summary"]);
        Assert.Equal(ApprovedEvaluationPins.CombinedInvariantsSha256, report.VerifiedHashes["combinedInvariants"]);
        Assert.All(report.Samples, sample =>
        {
            Assert.Equal(1250, sample.FirstDatagramLength);
            Assert.Equal(0, sample.MissingCryptoBytes);
            Assert.Equal(U2LookSpec.DecoyCa34Sha256Hex, sample.DecoyCa34Sha256);
        });
        Assert.True(report.LookEvaluation.DistinctExtensionOrders >= 2);
        Assert.True(report.LookEvaluation.DistinctEchPayloads >= 2);
        Assert.True(report.LookEvaluation.DistinctTransportParameterOrders >= 2);
        Assert.True(report.LookEvaluation.DistinctUnknownTransportParameterIds >= 2);
        Assert.True(report.LookEvaluation.DistinctUnknownTransportParameterValues >= 2);
        Assert.True(report.LookEvaluation.DistinctVersionInformationGreaseValues >= 2);
    }

    [Fact]
    public void ApprovedU2Reference_WithTamperedSummary_FailsPinCheck()
    {
        string root = Environment.GetEnvironmentVariable("TSUBASA_U2_EVAL_ROOT") ?? DefaultRoot;
        string reportsSource = Path.Combine(root, "reports");
        string evidenceSource = Path.Combine(root, "prototypes", "anti-detect-eval", "runs", "u2-invariants-20261230");
        if (!Directory.Exists(reportsSource) || !Directory.Exists(evidenceSource)) return;
        string temp = Path.Combine(Path.GetTempPath(), "lingran-tamper-" + Guid.NewGuid().ToString("n"));
        try
        {
            string reports = Path.Combine(temp, "reports");
            string evidence = Path.Combine(temp, "evidence");
            Directory.CreateDirectory(reports);
            Directory.CreateDirectory(Path.Combine(evidence, "raw"));
            foreach (string name in new[] { ApprovedEvaluationPins.ApprovedPlanFileName, ApprovedEvaluationPins.ApprovedAmendmentFileName, ApprovedEvaluationPins.AmendmentMetaFileName })
                File.Copy(Path.Combine(reportsSource, name), Path.Combine(reports, name));
            File.Copy(Path.Combine(evidenceSource, ApprovedEvaluationPins.SummaryFileName), Path.Combine(evidence, ApprovedEvaluationPins.SummaryFileName));
            File.Copy(Path.Combine(evidenceSource, ApprovedEvaluationPins.CombinedInvariantsFileName), Path.Combine(evidence, ApprovedEvaluationPins.CombinedInvariantsFileName));
            for (int i = 0; i < ApprovedEvaluationPins.FreshSampleCount; i++)
            {
                string rawName = Path.GetFileName(ApprovedEvaluationPins.RawSampleFileName(i));
                File.Copy(Path.Combine(evidenceSource, "raw", rawName), Path.Combine(evidence, "raw", rawName));
            }
            string summaryPath = Path.Combine(evidence, ApprovedEvaluationPins.SummaryFileName);
            File.AppendAllText(summaryPath, " ");
            ReferenceEvidenceReport report = ReferenceEvidenceVerifier.Verify(reports, evidence);
            Assert.False(report.Passed);
            Assert.Contains(report.Violations, v => v.Contains("summary SHA-256 mismatch", StringComparison.Ordinal));
        }
        finally
        {
            if (Directory.Exists(temp)) Directory.Delete(temp, recursive: true);
        }
    }
}