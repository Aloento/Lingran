namespace TsubasaSharp.V1.Dns.Tests;

public sealed class DiagnosticTests
{
    [Theory]
    [InlineData(DiagnosticCheckKind.DnsLeak)]
    [InlineData(DiagnosticCheckKind.DnsPollution)]
    public async Task Diagnostics_DnsChecksRequireRepeatedCandidatesAndTrustedControl(DiagnosticCheckKind kind)
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 2, 3, 4, 5, 6, TimeSpan.Zero));
        DiagnosticObservation control = Obs("control", kind, false, control: true);
        DiagnosticObservation[] supporting =
        [
            Obs("candidate-a", kind, true),
            Obs("candidate-b", kind, true),
            control,
        ];
        DnsDiagnosticReport report = await RunSingleAsync(kind, supporting, timeProvider: clock);
        Assert.Equal(clock.GetUtcNow(), report.GeneratedAt);
        DiagnosticFinding finding = Assert.Single(report.Findings);
        Assert.Equal(kind, finding.Kind);
        Assert.Equal(DiagnosticVerdict.Supported, finding.Verdict);
        Assert.Equal(["candidate-a", "candidate-b", "control"], finding.EvidenceObservationIds);
        Assert.False(report.PolicyChanged);
        Assert.Equal(3, report.Observations.Count);
        Assert.Same(supporting[0], report.Observations[0]);
        Assert.Same(control, report.Observations[2]);
        Assert.Same(supporting[0].RawMetadata, report.Observations[0].RawMetadata);
        Assert.Equal("unit-test-probe", report.Observations[0].RawMetadata["source"]);
        Assert.Equal("fixed-vector-1", report.Observations[0].RawMetadata["vector"]);
        Assert.Equal("unit-test-probe", report.Observations[0].Resolver);
        Assert.Equal("pool-primary", report.Observations[0].PoolId);

        DiagnosticObservation[] refuting =
        [
            Obs("candidate-a", kind, false),
            Obs("candidate-b", kind, false),
            Obs("control", kind, false, control: true),
        ];
        DnsDiagnosticReport negativeReport = await RunSingleAsync(kind, refuting, timeProvider: clock);
        DiagnosticFinding negative = negativeReport.GetFinding(kind);
        Assert.Equal(DiagnosticVerdict.NotSupported, negative.Verdict);
        Assert.Equal(3, negative.EvidenceObservationIds.Count);
        Assert.False(negativeReport.PolicyChanged);
    }

    [Fact]
    public async Task Diagnostics_DnsChecksFailClosedForMissingControlsInsufficientDataAndConflicts()
    {
        const DiagnosticCheckKind kind = DiagnosticCheckKind.DnsLeak;
        DiagnosticObservation controlFalse = Obs("control", kind, false, control: true);

        DiagnosticFinding empty = (await RunSingleAsync(kind, [])).GetFinding(kind);
        Assert.Equal(DiagnosticVerdict.Inconclusive, empty.Verdict);
        Assert.Empty(empty.EvidenceObservationIds);

        DiagnosticFinding noControl = (await RunSingleAsync(kind, [Obs("a", kind, true), Obs("b", kind, true)])).GetFinding(kind);
        Assert.Equal(DiagnosticVerdict.Inconclusive, noControl.Verdict);
        Assert.Equal(2, noControl.EvidenceObservationIds.Count);

        DiagnosticFinding failedControl = (await RunSingleAsync(kind,
            [Obs("a", kind, true), Obs("b", kind, true), Obs("control", kind, false, control: true, succeeded: false)])).GetFinding(kind);
        Assert.Equal(DiagnosticVerdict.Inconclusive, failedControl.Verdict);

        DiagnosticFinding unknownControl = (await RunSingleAsync(kind,
            [Obs("a", kind, true), Obs("b", kind, true), Obs("control", kind, null, control: true)])).GetFinding(kind);
        Assert.Equal(DiagnosticVerdict.Inconclusive, unknownControl.Verdict);

        DiagnosticFinding positiveControl = (await RunSingleAsync(kind,
            [Obs("a", kind, true), Obs("b", kind, true), Obs("control", kind, true, control: true)])).GetFinding(kind);
        Assert.Equal(DiagnosticVerdict.Inconclusive, positiveControl.Verdict);

        DiagnosticFinding mixedControls = (await RunSingleAsync(kind,
            [Obs("a", kind, true), Obs("b", kind, true), controlFalse, Obs("control-two", kind, true, control: true)])).GetFinding(kind);
        Assert.Equal(DiagnosticVerdict.Inconclusive, mixedControls.Verdict);
        Assert.Contains("control baseline", mixedControls.Reason, StringComparison.OrdinalIgnoreCase);

        DiagnosticFinding oneCandidate = (await RunSingleAsync(kind,
            [Obs("a", kind, true), Obs("failed", kind, true, succeeded: false), controlFalse])).GetFinding(kind);
        Assert.Equal(DiagnosticVerdict.Inconclusive, oneCandidate.Verdict);

        DiagnosticFinding conflict = (await RunSingleAsync(kind,
            [Obs("a", kind, true), Obs("b", kind, false), controlFalse])).GetFinding(kind);
        Assert.Equal(DiagnosticVerdict.Inconclusive, conflict.Verdict);
        Assert.Contains("conflict", conflict.Reason, StringComparison.OrdinalIgnoreCase);

        DiagnosticFinding onlyControl = (await RunSingleAsync(kind, [controlFalse])).GetFinding(kind);
        Assert.Equal(DiagnosticVerdict.Inconclusive, onlyControl.Verdict);

        DiagnosticFinding singleRefutation = (await RunSingleAsync(kind,
            [Obs("a", kind, false), controlFalse])).GetFinding(kind);
        Assert.Equal(DiagnosticVerdict.Inconclusive, singleRefutation.Verdict);
    }

    [Fact]
    public async Task Diagnostics_CanOptOutOfTrustedControlsButStillRejectsContradictoryOnes()
    {
        const DiagnosticCheckKind kind = DiagnosticCheckKind.DnsPollution;
        var options = new DnsDiagnosticOptions
        {
            RequiredChecks = [kind],
            RequireTrustedControlForDnsChecks = false,
        };
        DnsDiagnosticReport supported = await RunSingleAsync(kind,
            [Obs("a", kind, true), Obs("b", kind, true)], options);
        Assert.Equal(DiagnosticVerdict.Supported, supported.GetFinding(kind).Verdict);

        DnsDiagnosticReport contradictory = await RunSingleAsync(kind,
            [Obs("a", kind, true), Obs("b", kind, true), Obs("control", kind, true, control: true)], options);
        Assert.Equal(DiagnosticVerdict.Inconclusive, contradictory.GetFinding(kind).Verdict);
    }

    [Fact]
    public async Task Diagnostics_NonDnsChecksUseRepeatedUnanimousSamplesWithoutControls()
    {
        DiagnosticCheckKind[] kinds =
        [
            DiagnosticCheckKind.EgressIp,
            DiagnosticCheckKind.Ipv6Egress,
            DiagnosticCheckKind.RouteTun,
            DiagnosticCheckKind.WebRtcStun,
        ];
        foreach (DiagnosticCheckKind kind in kinds)
        {
            DnsDiagnosticReport supported = await RunSingleAsync(kind, [Obs("a", kind, true), Obs("b", kind, true)]);
            Assert.Equal(DiagnosticVerdict.Supported, supported.GetFinding(kind).Verdict);
            Assert.False(supported.PolicyChanged);

            DnsDiagnosticReport refuted = await RunSingleAsync(kind, [Obs("a", kind, false), Obs("b", kind, false, control: true)]);
            Assert.Equal(DiagnosticVerdict.NotSupported, refuted.GetFinding(kind).Verdict);

            DnsDiagnosticReport conflict = await RunSingleAsync(kind, [Obs("a", kind, true), Obs("b", kind, false)]);
            Assert.Equal(DiagnosticVerdict.Inconclusive, conflict.GetFinding(kind).Verdict);

            DnsDiagnosticReport shortReport = await RunSingleAsync(kind, [Obs("a", kind, true)]);
            Assert.Equal(DiagnosticVerdict.Inconclusive, shortReport.GetFinding(kind).Verdict);

            DnsDiagnosticReport failedSample = await RunSingleAsync(kind,
                [Obs("a", kind, true), Obs("b", kind, true, succeeded: false)]);
            Assert.Equal(DiagnosticVerdict.Inconclusive, failedSample.GetFinding(kind).Verdict);

            DnsDiagnosticReport unknownSample = await RunSingleAsync(kind,
                [Obs("a", kind, true), Obs("b", kind, null)]);
            Assert.Equal(DiagnosticVerdict.Inconclusive, unknownSample.GetFinding(kind).Verdict);

            var relaxed = new DnsDiagnosticOptions { RequiredChecks = [kind], MinimumSamplesPerCheck = 1 };
            DnsDiagnosticReport single = await RunSingleAsync(kind, [Obs("a", kind, false)], relaxed);
            Assert.Equal(DiagnosticVerdict.NotSupported, single.GetFinding(kind).Verdict);
        }
    }

    [Fact]
    public async Task Diagnostics_RunsAvailableProbesInEnumOrderAndReportsMissingChecksAsInconclusive()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 3, 4, 5, 6, 7, TimeSpan.Zero));
        var callOrder = new List<DiagnosticCheckKind>();
        var leakProbe = new DelegateProbe(DiagnosticCheckKind.DnsLeak, _ =>
        {
            callOrder.Add(DiagnosticCheckKind.DnsLeak);
            return ValueTask.FromResult<IReadOnlyList<DiagnosticObservation>>(
            [
                Obs("a", DiagnosticCheckKind.DnsLeak, true),
                Obs("b", DiagnosticCheckKind.DnsLeak, true),
                Obs("control", DiagnosticCheckKind.DnsLeak, false, control: true),
            ]);
        });
        var egressProbe = new DelegateProbe(DiagnosticCheckKind.EgressIp, _ =>
        {
            callOrder.Add(DiagnosticCheckKind.EgressIp);
            return ValueTask.FromResult<IReadOnlyList<DiagnosticObservation>>(
            [
                Obs("egress-a", DiagnosticCheckKind.EgressIp, false),
                Obs("egress-b", DiagnosticCheckKind.EgressIp, false),
            ]);
        });
        var options = new DnsDiagnosticOptions
        {
            RequiredChecks = [DiagnosticCheckKind.RouteTun, DiagnosticCheckKind.EgressIp, DiagnosticCheckKind.DnsLeak],
        };
        var service = new DnsDiagnosticService([egressProbe, leakProbe], options, clock);
        DnsDiagnosticReport report = await service.RunAsync();
        Assert.Equal([DiagnosticCheckKind.DnsLeak, DiagnosticCheckKind.EgressIp], callOrder);
        Assert.Equal([DiagnosticCheckKind.DnsLeak, DiagnosticCheckKind.EgressIp, DiagnosticCheckKind.RouteTun],
            report.Findings.Select(static finding => finding.Kind));
        Assert.Equal(DiagnosticVerdict.Supported, report.GetFinding(DiagnosticCheckKind.DnsLeak).Verdict);
        Assert.Equal(DiagnosticVerdict.NotSupported, report.GetFinding(DiagnosticCheckKind.EgressIp).Verdict);
        DiagnosticFinding missing = report.GetFinding(DiagnosticCheckKind.RouteTun);
        Assert.Equal(DiagnosticVerdict.Inconclusive, missing.Verdict);
        Assert.Empty(missing.EvidenceObservationIds);
        Assert.Equal(clock.GetUtcNow(), report.GeneratedAt);
        Assert.False(report.PolicyChanged);
        Assert.Throws<KeyNotFoundException>(() => report.GetFinding(DiagnosticCheckKind.Ipv6Egress));
    }

    [Fact]
    public async Task Diagnostics_InvalidProbeResultsAndExceptionsBecomeInconclusiveFailedEvidence()
    {
        const DiagnosticCheckKind leak = DiagnosticCheckKind.DnsLeak;
        DiagnosticObservation[] supplied =
        [
            null!,
            Obs("wrong-kind", DiagnosticCheckKind.EgressIp, true),
            new DiagnosticObservation { ObservationId = " ", Kind = leak, BypassObserved = true },
            Obs("valid-a", leak, true),
            Obs("control", leak, false, control: true),
            Obs("failed", leak, true, succeeded: false),
        ];
        var malformed = new DelegateProbe(leak, _ => ValueTask.FromResult<IReadOnlyList<DiagnosticObservation>>(supplied));
        var service = new DnsDiagnosticService([malformed], new DnsDiagnosticOptions { RequiredChecks = [leak] });
        DnsDiagnosticReport report = await service.RunAsync();
        Assert.Equal(6, report.Observations.Count);
        DiagnosticObservation[] synthesized = report.Observations.Take(3).ToArray();
        Assert.All(synthesized, observation =>
        {
            Assert.Equal(leak, observation.Kind);
            Assert.False(observation.Succeeded);
            Assert.Null(observation.BypassObserved);
            Assert.Equal("probe-execution", observation.VectorId);
            Assert.StartsWith("DnsLeak:probe-error:", observation.ObservationId);
            Assert.Equal(typeof(InvalidOperationException).FullName, observation.Observed);
            Assert.StartsWith("The probe returned", observation.Difference);
        });
        DiagnosticFinding finding = report.GetFinding(leak);
        Assert.Equal(DiagnosticVerdict.Inconclusive, finding.Verdict);
        Assert.Equal(6, finding.EvidenceObservationIds.Count);
        Assert.False(report.PolicyChanged);

        var throwing = new DelegateProbe(DiagnosticCheckKind.DnsPollution,
            _ => throw new InvalidOperationException("synthetic probe failure"));
        var throwingService = new DnsDiagnosticService([throwing], new DnsDiagnosticOptions
        {
            RequiredChecks = [DiagnosticCheckKind.DnsPollution],
        });
        DnsDiagnosticReport failureReport = await throwingService.RunAsync();
        DiagnosticObservation failure = Assert.Single(failureReport.Observations);
        Assert.Equal(DiagnosticCheckKind.DnsPollution, failure.Kind);
        Assert.False(failure.Succeeded);
        Assert.Null(failure.BypassObserved);
        Assert.Equal("probe-execution", failure.VectorId);
        Assert.Equal(typeof(InvalidOperationException).FullName, failure.Observed);
        Assert.Equal("synthetic probe failure", failure.Difference);
        Assert.Equal(typeof(InvalidOperationException).FullName, failure.RawMetadata["exception"]);
        Assert.Equal("synthetic probe failure", failure.RawMetadata["message"]);
        DiagnosticFinding failureFinding = failureReport.GetFinding(DiagnosticCheckKind.DnsPollution);
        Assert.Equal(DiagnosticVerdict.Inconclusive, failureFinding.Verdict);
        Assert.Equal([failure.ObservationId], failureFinding.EvidenceObservationIds);
        Assert.False(failureReport.PolicyChanged);

        var returnsNull = new DelegateProbe(DiagnosticCheckKind.RouteTun,
            _ => ValueTask.FromResult<IReadOnlyList<DiagnosticObservation>>(null!));
        var nullService = new DnsDiagnosticService([returnsNull], new DnsDiagnosticOptions
        {
            RequiredChecks = [DiagnosticCheckKind.RouteTun],
        });
        DnsDiagnosticReport nullReport = await nullService.RunAsync();
        DiagnosticObservation nullFailure = Assert.Single(nullReport.Observations);
        Assert.False(nullFailure.Succeeded);
        Assert.Equal("The probe returned a null observation list.", nullFailure.Difference);
        Assert.Equal(DiagnosticVerdict.Inconclusive, nullReport.GetFinding(DiagnosticCheckKind.RouteTun).Verdict);
    }

    [Fact]
    public async Task Diagnostics_PropagatesCallerCancellationWithoutRunningProbes()
    {
        var probe = new DelegateProbe(DiagnosticCheckKind.DnsLeak,
            _ => ValueTask.FromResult<IReadOnlyList<DiagnosticObservation>>([]));
        var service = new DnsDiagnosticService([probe], new DnsDiagnosticOptions
        {
            RequiredChecks = [DiagnosticCheckKind.DnsLeak],
        });
        using var canceled = new CancellationTokenSource();
        canceled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await service.RunAsync(canceled.Token));
        Assert.Equal(0, probe.Calls);
    }

    [Fact]
    public void Diagnostics_ConstructorAndOptionsValidateInputs()
    {
        var probe = new DelegateProbe(DiagnosticCheckKind.DnsLeak,
            _ => ValueTask.FromResult<IReadOnlyList<DiagnosticObservation>>([]));
        Assert.Throws<ArgumentNullException>(() => new DnsDiagnosticService(null!));
        Assert.Throws<ArgumentNullException>(() => new DnsDiagnosticService([null!]));
        Assert.Throws<ArgumentException>(() => new DnsDiagnosticService([probe, new DelegateProbe(DiagnosticCheckKind.DnsLeak,
            _ => ValueTask.FromResult<IReadOnlyList<DiagnosticObservation>>([]))]));
        Assert.Throws<ArgumentException>(() => new DnsDiagnosticService([new DelegateProbe((DiagnosticCheckKind)999,
            _ => ValueTask.FromResult<IReadOnlyList<DiagnosticObservation>>([]))]));
        Assert.Throws<ArgumentOutOfRangeException>(() => new DnsDiagnosticService([probe], new DnsDiagnosticOptions
        {
            MinimumSamplesPerCheck = 0,
        }));
        Assert.Throws<ArgumentException>(() => new DnsDiagnosticService([probe], new DnsDiagnosticOptions
        {
            RequiredChecks = null!,
        }));
        Assert.Throws<ArgumentException>(() => new DnsDiagnosticService([probe], new DnsDiagnosticOptions
        {
            RequiredChecks = [(DiagnosticCheckKind)999],
        }));
    }

    private static async Task<DnsDiagnosticReport> RunSingleAsync(
        DiagnosticCheckKind kind,
        IReadOnlyList<DiagnosticObservation> observations,
        DnsDiagnosticOptions? options = null,
        ManualTimeProvider? timeProvider = null)
    {
        var probe = new DelegateProbe(kind, _ => ValueTask.FromResult(observations));
        var service = new DnsDiagnosticService(
            [probe],
            options ?? new DnsDiagnosticOptions { RequiredChecks = [kind] },
            timeProvider);
        return await service.RunAsync();
    }

    private static DiagnosticObservation Obs(
        string id,
        DiagnosticCheckKind kind,
        bool? bypass,
        bool control = false,
        bool succeeded = true)
    {
        return new DiagnosticObservation
        {
            ObservationId = id,
            Kind = kind,
            VectorId = "fixed-vector-1",
            ObservedAt = new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero),
            Succeeded = succeeded,
            IsTrustedControl = control,
            BypassObserved = bypass,
            PoolId = "pool-primary",
            Resolver = "unit-test-probe",
            NetworkPath = "loopback-test-harness",
            Expected = "expected",
            Observed = "observed",
            Difference = "difference",
            RawMetadata = new Dictionary<string, string>
            {
                ["source"] = "unit-test-probe",
                ["vector"] = "fixed-vector-1",
            },
        };
    }

    private sealed class DelegateProbe : IDiagnosticProbe
    {
        private readonly Func<CancellationToken, ValueTask<IReadOnlyList<DiagnosticObservation>>> _handler;
        private int _calls;

        public DelegateProbe(DiagnosticCheckKind kind, Func<CancellationToken, ValueTask<IReadOnlyList<DiagnosticObservation>>> handler)
        {
            Kind = kind;
            _handler = handler;
        }

        public DiagnosticCheckKind Kind { get; }

        public int Calls => Volatile.Read(ref _calls);

        public ValueTask<IReadOnlyList<DiagnosticObservation>> ProbeAsync(CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _calls);
            return _handler(cancellationToken);
        }
    }
}
