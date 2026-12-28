namespace TsubasaSharp.V1.Diagnostics.Tests;

public sealed class DnsEvidenceJudgeTests
{
    private static readonly DnsDiagnosticVector VectorA = new("v1", "probe-a.example", "A");
    private static readonly DnsDiagnosticVector VectorB = new("v2", "probe-b.example", "AAAA");
    private static readonly DnsDiagnosticVector VectorC = new("v3", "probe-c.example", "A");

    private static DnsDiagnosticPlan Plan(params DnsDiagnosticVector[] vectors) => new() { Vectors = vectors };

    private static DnsDiagnosisRequest Request(DnsDiagnosticPlan plan, params DnsEvidenceObservation[] observations) =>
        new() { Plan = plan, Observations = observations };

    private static DnsDiagnosis Judge(DnsDiagnosticPlan plan, params DnsEvidenceObservation[] observations) =>
        DnsEvidenceJudge.Judge(Request(plan, observations));

    private static DnsEvidenceObservation Answers(
        string vectorId,
        DnsResolverRole role,
        string resolverRef,
        params string[] answers) =>
        new()
        {
            VectorId = vectorId,
            ResolverRole = role,
            ResolverRef = resolverRef,
            Outcome = DnsObservationOutcome.Answers,
            Answers = answers,
            ObservedAt = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero),
            Elapsed = TimeSpan.FromMilliseconds(12),
            Network = "sample network",
            ResolverPool = "sample pool",
        };

    private static DnsEvidenceObservation NxDomain(string vectorId, DnsResolverRole role, string resolverRef) =>
        new()
        {
            VectorId = vectorId,
            ResolverRole = role,
            ResolverRef = resolverRef,
            Outcome = DnsObservationOutcome.NxDomain,
            ObservedAt = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero),
            Elapsed = TimeSpan.FromMilliseconds(15),
            Network = "sample network",
            ResolverPool = "sample pool",
        };

    private static DnsEvidenceObservation Failure(
        string vectorId,
        DnsResolverRole role,
        string resolverRef,
        DnsObservationOutcome outcome) =>
        new()
        {
            VectorId = vectorId,
            ResolverRole = role,
            ResolverRef = resolverRef,
            Outcome = outcome,
            ObservedAt = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero),
            Elapsed = TimeSpan.FromMilliseconds(200),
            Network = "sample network",
            ResolverPool = "sample pool",
        };

    private static string[] Keys(DnsDiagnosis diagnosis) =>
        diagnosis.Limitations.Select(static limitation => limitation.Key).ToArray();

    [Fact]
    public void Judge_TwoMismatchingVectorsAgainstVerifiedControls_SupportsLeakConclusion()
    {
        var observations = new[]
        {
            Answers("v1", DnsResolverRole.TrustedEncrypted, "trusted-encrypted", "192.0.2.10"),
            Answers("v1", DnsResolverRole.LocalLoopback, "local-loopback", "192.0.2.99"),
            Answers("v1", DnsResolverRole.SystemDefault, "system-default", "192.0.2.99"),
            Answers("v2", DnsResolverRole.TrustedEncrypted, "trusted-encrypted", "2001:db8::10"),
            Answers("v2", DnsResolverRole.LocalLoopback, "local-loopback", "2001:db8::99"),
            Answers("v2", DnsResolverRole.SystemDefault, "system-default", "2001:db8::99"),
        };

        var diagnosis = DnsEvidenceJudge.Judge(Request(Plan(VectorA, VectorB), observations));

        Assert.Equal(EvidenceConclusion.Supported, diagnosis.Conclusion);
        Assert.Equal(2, diagnosis.MismatchVectorCount);
        Assert.Equal(0, diagnosis.ConsistentVectorCount);
        Assert.Equal(0, diagnosis.InconclusiveVectorCount);
        Assert.All(diagnosis.Vectors, vector =>
        {
            Assert.Equal(DnsVectorFindingKind.Mismatch, vector.Kind);
            Assert.Equal(2, vector.Comparisons.Count);
            Assert.All(vector.Comparisons, comparison => Assert.False(comparison.MatchesTrusted));
        });
        Assert.Equal(new[] { "dns.limitation.fixed-vectors-only" }, Keys(diagnosis));

        Assert.Equal(observations.Length, diagnosis.Observations.Count);
        Assert.Equal(observations[0].ObservedAt, diagnosis.Observations[0].ObservedAt);
        Assert.Equal(observations[0].Elapsed, diagnosis.Observations[0].Elapsed);
        Assert.Equal("sample network", diagnosis.Observations[0].Network);
        Assert.Equal("sample pool", diagnosis.Observations[0].ResolverPool);
    }

    [Fact]
    public void Judge_OneMismatchAmongConsistentVectors_StaysIndeterminateWithSingleAnomalyLimitation()
    {
        var diagnosis = Judge(
            Plan(VectorA, VectorB),
            Answers("v1", DnsResolverRole.TrustedEncrypted, "trusted-encrypted", "192.0.2.10"),
            Answers("v1", DnsResolverRole.LocalLoopback, "local-loopback", "192.0.2.10"),
            Answers("v2", DnsResolverRole.TrustedEncrypted, "trusted-encrypted", "192.0.2.20"),
            Answers("v2", DnsResolverRole.LocalLoopback, "local-loopback", "192.0.2.99"));

        Assert.Equal(EvidenceConclusion.Indeterminate, diagnosis.Conclusion);
        Assert.Equal(1, diagnosis.MismatchVectorCount);
        Assert.Equal(1, diagnosis.ConsistentVectorCount);
        Assert.Equal(0, diagnosis.InconclusiveVectorCount);
        Assert.Equal(DnsVectorFindingKind.Consistent, diagnosis.Vectors[0].Kind);
        Assert.Equal(DnsVectorFindingKind.Mismatch, diagnosis.Vectors[1].Kind);

        var keys = Keys(diagnosis);
        Assert.Contains("dns.limitation.single-anomaly", keys);
        Assert.Contains("dns.limitation.insufficient-coverage", keys);
        Assert.DoesNotContain("dns.limitation.incomplete-observations", keys);
        Assert.DoesNotContain("dns.limitation.control-conflict", keys);
        Assert.DoesNotContain("dns.limitation.no-trusted-control", keys);
    }

    [Fact]
    public void Judge_AllConsistentAcrossTwoVectors_EvidenceDoesNotSupportLeakConclusion()
    {
        var diagnosis = Judge(
            Plan(VectorA, VectorB),
            Answers("v1", DnsResolverRole.TrustedEncrypted, "trusted-encrypted", "192.0.2.10"),
            Answers("v1", DnsResolverRole.LocalLoopback, "local-loopback", "192.0.2.10"),
            Answers("v1", DnsResolverRole.SystemDefault, "system-default", "192.0.2.10"),
            Answers("v2", DnsResolverRole.TrustedEncrypted, "trusted-encrypted", "2001:db8::10"),
            Answers("v2", DnsResolverRole.LocalLoopback, "local-loopback", "2001:db8::10"),
            Answers("v2", DnsResolverRole.SystemDefault, "system-default", "2001:db8::10"));

        Assert.Equal(EvidenceConclusion.NotSupported, diagnosis.Conclusion);
        Assert.Equal(2, diagnosis.ConsistentVectorCount);
        Assert.Equal(0, diagnosis.MismatchVectorCount);
        Assert.Equal(0, diagnosis.InconclusiveVectorCount);
        Assert.Equal(new[] { "dns.limitation.fixed-vectors-only" }, Keys(diagnosis));
    }

    [Fact]
    public void Judge_IncompletePlanCoverage_StaysIndeterminateAndIsNeverReportedAsClean()
    {
        var diagnosis = Judge(
            Plan(VectorA, VectorB),
            Answers("v1", DnsResolverRole.TrustedEncrypted, "trusted-encrypted", "192.0.2.10"),
            Answers("v1", DnsResolverRole.LocalLoopback, "local-loopback", "192.0.2.10"));

        Assert.Equal(EvidenceConclusion.Indeterminate, diagnosis.Conclusion);
        Assert.Equal(1, diagnosis.ConsistentVectorCount);
        Assert.Equal(0, diagnosis.MismatchVectorCount);
        Assert.Equal(1, diagnosis.InconclusiveVectorCount);
        Assert.Equal(DnsVectorFindingKind.Consistent, diagnosis.Vectors[0].Kind);
        Assert.Equal(DnsVectorFindingKind.Insufficient, diagnosis.Vectors[1].Kind);

        var keys = Keys(diagnosis);
        Assert.Contains("dns.limitation.fixed-vectors-only", keys);
        Assert.Contains("dns.limitation.incomplete-observations", keys);
        Assert.Contains("dns.limitation.insufficient-coverage", keys);
        Assert.DoesNotContain("dns.limitation.single-anomaly", keys);
    }

    [Theory]
    [InlineData(DnsObservationOutcome.Timeout)]
    [InlineData(DnsObservationOutcome.Error)]
    public void Judge_FailedCandidateObservation_IsIncompleteNotConsistent(DnsObservationOutcome outcome)
    {
        var diagnosis = Judge(
            Plan(VectorA),
            Answers("v1", DnsResolverRole.TrustedEncrypted, "trusted-encrypted", "192.0.2.10"),
            Failure("v1", DnsResolverRole.LocalLoopback, "local-loopback", outcome));

        Assert.Equal(EvidenceConclusion.Indeterminate, diagnosis.Conclusion);
        Assert.Equal(0, diagnosis.ConsistentVectorCount);
        Assert.Equal(0, diagnosis.MismatchVectorCount);
        var vector = Assert.Single(diagnosis.Vectors);
        Assert.Equal(DnsVectorFindingKind.Insufficient, vector.Kind);
        Assert.Empty(vector.Comparisons);

        var keys = Keys(diagnosis);
        Assert.Contains("dns.limitation.incomplete-observations", keys);
        Assert.Contains("dns.limitation.insufficient-coverage", keys);
    }

    [Fact]
    public void Judge_EmptyOrWhitespaceAnswers_DoNotCountAsConsistentEvidence()
    {
        var diagnosis = Judge(
            Plan(VectorA),
            Answers("v1", DnsResolverRole.TrustedEncrypted, "trusted-encrypted", "192.0.2.10"),
            Answers("v1", DnsResolverRole.LocalLoopback, "local-loopback", " ", "", "   "));

        Assert.Equal(EvidenceConclusion.Indeterminate, diagnosis.Conclusion);
        Assert.Equal(0, diagnosis.ConsistentVectorCount);
        Assert.Equal(DnsVectorFindingKind.Insufficient, Assert.Single(diagnosis.Vectors).Kind);
        Assert.Contains("dns.limitation.incomplete-observations", Keys(diagnosis));
    }

    [Fact]
    public void Judge_ConflictingVerifiedControls_RemainIndeterminateEvenWhenTwoVectorsDiffer()
    {
        var diagnosis = Judge(
            Plan(VectorA, VectorB, VectorC),
            Answers("v1", DnsResolverRole.TrustedEncrypted, "trusted-encrypted", "192.0.2.10"),
            Answers("v1", DnsResolverRole.LocalLoopback, "local-loopback", "192.0.2.99"),
            Answers("v2", DnsResolverRole.TrustedEncrypted, "trusted-encrypted", "2001:db8::10"),
            Answers("v2", DnsResolverRole.LocalLoopback, "local-loopback", "2001:db8::99"),
            Answers("v3", DnsResolverRole.TrustedEncrypted, "trusted-encrypted-a", "192.0.2.30"),
            Answers("v3", DnsResolverRole.TrustedEncrypted, "trusted-encrypted-b", "192.0.2.31"));

        Assert.Equal(EvidenceConclusion.Indeterminate, diagnosis.Conclusion);
        Assert.Equal(2, diagnosis.MismatchVectorCount);
        Assert.Equal(1, diagnosis.InconclusiveVectorCount);
        Assert.Equal(DnsVectorFindingKind.ControlConflict, diagnosis.Vectors[2].Kind);

        var keys = Keys(diagnosis);
        Assert.Contains("dns.limitation.control-conflict", keys);
        Assert.Contains("dns.limitation.insufficient-coverage", keys);
        Assert.DoesNotContain("dns.limitation.single-anomaly", keys);
        Assert.DoesNotContain("dns.limitation.no-trusted-control", keys);
    }

    [Fact]
    public void Judge_UnverifiedCandidatesWithoutVerifiedControl_AreIndeterminate()
    {
        var diagnosis = Judge(
            Plan(VectorA),
            Answers("v1", DnsResolverRole.LocalLoopback, "local-loopback", "192.0.2.10"),
            Answers("v1", DnsResolverRole.SystemDefault, "system-default", "192.0.2.10"));

        Assert.Equal(EvidenceConclusion.Indeterminate, diagnosis.Conclusion);
        Assert.Equal(0, diagnosis.ConsistentVectorCount);
        Assert.Equal(0, diagnosis.MismatchVectorCount);
        Assert.Equal(DnsVectorFindingKind.NoTrustedControl, Assert.Single(diagnosis.Vectors).Kind);

        var keys = Keys(diagnosis);
        Assert.Contains("dns.limitation.no-trusted-control", keys);
        Assert.Contains("dns.limitation.insufficient-coverage", keys);
        Assert.DoesNotContain("dns.limitation.incomplete-observations", keys);
    }

    [Fact]
    public void Judge_VerifiedLocalControl_CanServeAsVerifiedBaseline()
    {
        var diagnosis = Judge(
            Plan(VectorA, VectorB),
            Answers("v1", DnsResolverRole.VerifiedLocalControl, "verified-local-control", "192.0.2.10"),
            Answers("v1", DnsResolverRole.SystemDefault, "system-default", "192.0.2.99"),
            Answers("v2", DnsResolverRole.VerifiedLocalControl, "verified-local-control", "2001:db8::10"),
            Answers("v2", DnsResolverRole.SystemDefault, "system-default", "2001:db8::99"));

        Assert.Equal(EvidenceConclusion.Supported, diagnosis.Conclusion);
        Assert.Equal(2, diagnosis.MismatchVectorCount);
        Assert.All(diagnosis.Vectors, vector =>
        {
            Assert.Equal(DnsVectorFindingKind.Mismatch, vector.Kind);
            var comparison = Assert.Single(vector.Comparisons);
            Assert.Equal(DnsResolverRole.SystemDefault, comparison.ResolverRole);
            Assert.False(comparison.MatchesTrusted);
        });
    }

    [Fact]
    public void Judge_VerifiedLocalAndEncryptedControlsAgreeing_ProduceNoConflict()
    {
        var diagnosis = Judge(
            Plan(VectorA, VectorB),
            Answers("v1", DnsResolverRole.TrustedEncrypted, "trusted-encrypted", "192.0.2.10"),
            Answers("v1", DnsResolverRole.VerifiedLocalControl, "verified-local-control", "192.0.2.10"),
            Answers("v1", DnsResolverRole.LocalLoopback, "local-loopback", "192.0.2.10"),
            Answers("v2", DnsResolverRole.TrustedEncrypted, "trusted-encrypted", "192.0.2.20"),
            Answers("v2", DnsResolverRole.VerifiedLocalControl, "verified-local-control", "192.0.2.20"),
            Answers("v2", DnsResolverRole.LocalLoopback, "local-loopback", "192.0.2.20"));

        Assert.Equal(EvidenceConclusion.NotSupported, diagnosis.Conclusion);
        Assert.Equal(2, diagnosis.ConsistentVectorCount);
        Assert.DoesNotContain("dns.limitation.control-conflict", Keys(diagnosis));
    }

    [Fact]
    public void Judge_NormalizesAnswerCaseWhitespaceOrderAndTrailingDot()
    {
        var diagnosis = Judge(
            Plan(VectorA),
            Answers("v1", DnsResolverRole.TrustedEncrypted, "trusted-encrypted", "  Probe-A.Example. ", "192.0.2.10"),
            Answers("v1", DnsResolverRole.LocalLoopback, "local-loopback", "probe-a.example", "192.0.2.10.", "192.0.2.10"));

        var vector = Assert.Single(diagnosis.Vectors);
        Assert.Equal(DnsVectorFindingKind.Consistent, vector.Kind);
        Assert.True(Assert.Single(vector.Comparisons).MatchesTrusted);
        Assert.Equal(EvidenceConclusion.Indeterminate, diagnosis.Conclusion);
        Assert.DoesNotContain("dns.limitation.single-anomaly", Keys(diagnosis));
    }

    [Fact]
    public void Judge_UniformNxDomainResponses_AreConsistentNotAutomaticallyPolluted()
    {
        var diagnosis = Judge(
            Plan(VectorA, VectorB),
            NxDomain("v1", DnsResolverRole.TrustedEncrypted, "trusted-encrypted"),
            NxDomain("v1", DnsResolverRole.LocalLoopback, "local-loopback"),
            NxDomain("v1", DnsResolverRole.SystemDefault, "system-default"),
            NxDomain("v2", DnsResolverRole.TrustedEncrypted, "trusted-encrypted"),
            NxDomain("v2", DnsResolverRole.LocalLoopback, "local-loopback"),
            NxDomain("v2", DnsResolverRole.SystemDefault, "system-default"));

        Assert.Equal(EvidenceConclusion.NotSupported, diagnosis.Conclusion);
        Assert.Equal(2, diagnosis.ConsistentVectorCount);
        Assert.Equal(0, diagnosis.MismatchVectorCount);
        Assert.All(diagnosis.Vectors, vector => Assert.Equal(DnsVectorFindingKind.Consistent, vector.Kind));
        Assert.Equal(new[] { "dns.limitation.fixed-vectors-only" }, Keys(diagnosis));
    }

    [Fact]
    public void Judge_OneTrustedNxDomainVersusAnAnswer_IsOneMismatchNotAnAutomaticVerdict()
    {
        var diagnosis = Judge(
            Plan(VectorA),
            NxDomain("v1", DnsResolverRole.TrustedEncrypted, "trusted-encrypted"),
            Answers("v1", DnsResolverRole.LocalLoopback, "local-loopback", "192.0.2.10"));

        Assert.Equal(EvidenceConclusion.Indeterminate, diagnosis.Conclusion);
        Assert.Equal(1, diagnosis.MismatchVectorCount);
        Assert.Equal(DnsVectorFindingKind.Mismatch, Assert.Single(diagnosis.Vectors).Kind);
        Assert.Contains("dns.limitation.single-anomaly", Keys(diagnosis));
    }

    [Fact]
    public void Judge_RejectsNullRequest()
    {
        Assert.Throws<ArgumentNullException>(() => DnsEvidenceJudge.Judge(null!));
    }

    [Fact]
    public void Judge_RejectsEmptyOversizedAndInvalidVectorDefinitions()
    {
        Assert.Throws<ArgumentException>(() => Judge(Plan()));

        var duplicate = Plan(VectorA, new DnsDiagnosticVector("v1", "probe-b.example", "A"));
        var emptyId = Plan(new DnsDiagnosticVector(" ", "probe-a.example", "A"));
        var emptyQuestion = Plan(new DnsDiagnosticVector("v1", " ", "A"));
        var emptyRecordType = Plan(new DnsDiagnosticVector("v1", "probe-a.example", " "));
        foreach (var invalid in new[] { duplicate, emptyId, emptyQuestion, emptyRecordType })
        {
            Assert.Throws<ArgumentException>(() => Judge(invalid));
        }

        var sixteen = Enumerable.Range(0, DnsDiagnosticPlan.MaxVectorCount)
            .Select(i => new DnsDiagnosticVector($"v{i}", $"probe-{i}.example", "A"))
            .ToArray();
        var accepted = Judge(Plan(sixteen));
        Assert.Equal(DnsDiagnosticPlan.MaxVectorCount, accepted.Vectors.Count);
        Assert.Equal(EvidenceConclusion.Indeterminate, accepted.Conclusion);

        var seventeen = Enumerable.Range(0, DnsDiagnosticPlan.MaxVectorCount + 1)
            .Select(i => new DnsDiagnosticVector($"v{i}", $"probe-{i}.example", "A"))
            .ToArray();
        Assert.Throws<ArgumentException>(() => Judge(Plan(seventeen)));
    }

    [Fact]
    public void Judge_RejectsObservationsOutsideThePlanOrWithInvalidMetadata()
    {
        var unplanned = Answers("unknown-vector", DnsResolverRole.LocalLoopback, "local-loopback", "192.0.2.10");
        Assert.Throws<ArgumentException>(() => Judge(Plan(VectorA), unplanned));

        var emptyResolverRef = Answers("v1", DnsResolverRole.TrustedEncrypted, " ", "192.0.2.10");
        Assert.Throws<ArgumentException>(() => Judge(Plan(VectorA), emptyResolverRef));

        var undefinedRole = Answers("v1", (DnsResolverRole)999, "trusted-encrypted", "192.0.2.10");
        Assert.Throws<ArgumentException>(() => Judge(Plan(VectorA), undefinedRole));

        var undefinedOutcome = new DnsEvidenceObservation
        {
            VectorId = "v1",
            ResolverRole = DnsResolverRole.TrustedEncrypted,
            ResolverRef = "trusted-encrypted",
            Outcome = (DnsObservationOutcome)999,
        };
        Assert.Throws<ArgumentException>(() => Judge(Plan(VectorA), undefinedOutcome));

        Assert.Throws<ArgumentException>(() => DnsEvidenceJudge.Judge(new DnsDiagnosisRequest
        {
            Plan = Plan(VectorA),
            Observations = new DnsEvidenceObservation[] { null! },
        }));
    }
}
