using System.Diagnostics;

namespace TsubasaSharp.V1.Diagnostics.Tests;

public sealed class DiagnosticEngineTests
{
    private const string CheckId = "config.tun-driver";

    private static DiagnosticRunRequest Request(params string[] ids)
    {
        return new DiagnosticRunRequest
        {
            CheckIds = ids,
            Context = TestData.Context,
        };
    }

    private static DiagnosticProbeResult MeasuredProbe(params DiagnosticEvidence[] evidence)
    {
        return new DiagnosticProbeResult
        {
            State = MeasurementState.Measured,
            Conclusion = EvidenceConclusion.Supported,
            ObservedAt = TestData.Start,
            Evidence = evidence,
        };
    }

    private static DiagnosticEvidence Finding(string value = "sample observation")
    {
        return new DiagnosticEvidence { Key = "evidence.probe.finding", Value = value };
    }

    private static async Task<DiagnosticCheckResult> RunSingleProbeAsync(
        DiagnosticProbeResult probeResult,
        DiagnosticRunOptions? options = null)
    {
        var registry = DiagnosticRegistry.CreateDefault();
        registry.RegisterProbe(CheckId, new DelegateProbe((_, _) => Task.FromResult(probeResult)));
        var engine = new DiagnosticEngine(registry);
        var report = await engine.RunAsync(new DiagnosticRunRequest
        {
            CheckIds = [CheckId],
            Context = TestData.Context,
            Options = options ?? new DiagnosticRunOptions(),
        });
        return Assert.Single(report.Results);
    }

    [Fact]
    public async Task DefaultRegistry_AllChecks_AreUnavailableWithoutProbes()
    {
        var engine = new DiagnosticEngine(DiagnosticRegistry.CreateDefault());
        var expectedIds = DiagnosticCatalog.All.Select(static d => d.Id).ToArray();

        var report = await engine.RunAsync(Request(expectedIds));

        Assert.Equal(DiagnosticReport.CurrentSchemaVersion, report.SchemaVersion);
        Assert.Equal(DiagnosticRunStatus.Completed, report.Status);
        Assert.False(report.IsCancelled);
        Assert.False(string.IsNullOrWhiteSpace(report.ReportId));
        Assert.Equal(expectedIds, report.Results.Select(static r => r.CheckId).ToArray());
        Assert.Equal(TestData.Context, report.Context);
        Assert.True(report.CompletedAt >= report.StartedAt);

        var definitions = DiagnosticCatalog.All.ToDictionary(static d => d.Id);
        foreach (var result in report.Results)
        {
            var definition = definitions[result.CheckId];
            Assert.Equal(definition.Group, result.Group);
            Assert.Equal(definition.TitleKey, result.TitleKey);
            Assert.Equal(definition.ClaimKey, result.ClaimKey);
            Assert.Equal(TestData.Context, result.Context);
            Assert.Equal(MeasurementState.Unavailable, result.State);
            Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
            Assert.True(result.CompletedAt >= result.StartedAt);
            Assert.Null(result.ObservedAt);
            Assert.Empty(result.Evidence);
            Assert.Contains(result.Limitations, l => l.Key == "diagnostic.probe-unavailable");
            Assert.Contains(result.Limitations, l => l.Key == "diagnostic.limitation.point-in-time");

            var remediation = Assert.Single(result.Remediations);
            Assert.Equal($"default:{result.CheckId}", remediation.Id);
            Assert.Equal("remediation.default.title", remediation.TitleKey);
            Assert.Equal(definition.RemediationKey, remediation.PreviewKey);
            Assert.True(remediation.RequiresConfirmation);
            Assert.True(remediation.IsPreviewOnly);
            Assert.True(remediation.CanRollback);
        }
    }

    [Fact]
    public async Task Run_DeduplicatesCheckIdsAndPreservesOrder()
    {
        var engine = new DiagnosticEngine(DiagnosticRegistry.CreateDefault());
        var report = await engine.RunAsync(Request("net.mtu-fragment", CheckId, "net.mtu-fragment"));

        Assert.Equal(new[] { "net.mtu-fragment", CheckId }, report.Results.Select(static r => r.CheckId).ToArray());
        Assert.Equal(TestData.Context, report.Context);
    }

    [Fact]
    public async Task MeasuredResult_IsPreservedWithEvidenceAndCustomRemediation()
    {
        var observed = TestData.Start.AddSeconds(-10);
        var custom = new RemediationProposal
        {
            Id = "sample-remediation",
            TitleKey = "check.config.tun-driver.title",
            PreviewKey = "check.config.tun-driver.remediation",
            RollbackKey = "",
        };
        var registry = DiagnosticRegistry.CreateDefault();
        registry.RegisterProbe(CheckId, new DelegateProbe((_, _) => Task.FromResult(new DiagnosticProbeResult
        {
            State = MeasurementState.Measured,
            Conclusion = EvidenceConclusion.Supported,
            ObservedAt = observed,
            Evidence = [Finding("sample measured evidence")],
            Limitations = [new DiagnosticLimitation("sample.limitation")],
            Remediations = [custom],
        })));

        var report = await new DiagnosticEngine(registry).RunAsync(Request(CheckId));
        var result = Assert.Single(report.Results);

        Assert.Equal(MeasurementState.Measured, result.State);
        Assert.Equal(EvidenceConclusion.Supported, result.Conclusion);
        Assert.Equal<DateTimeOffset?>(observed, result.ObservedAt);
        Assert.Same(custom, Assert.Single(result.Remediations));
        Assert.False(result.Remediations[0].CanRollback);
        Assert.Single(result.Evidence);
        Assert.Equal("sample measured evidence", result.Evidence[0].Value);
        Assert.Contains(result.Limitations, l => l.Key == "sample.limitation");
        Assert.Contains(result.Limitations, l => l.Key == "diagnostic.limitation.point-in-time");
    }

    [Fact]
    public async Task CachedResult_RequiresObservedAtAndKeepsCachedStateWhenMissing()
    {
        var observed = TestData.Start.AddMinutes(-5);
        var cached = new DiagnosticProbeResult
        {
            State = MeasurementState.Cached,
            Conclusion = EvidenceConclusion.Supported,
            ObservedAt = observed,
            Evidence = [Finding("sample cached evidence")],
        };
        var withTime = await RunSingleProbeAsync(cached);
        Assert.Equal(MeasurementState.Cached, withTime.State);
        Assert.Equal(EvidenceConclusion.Supported, withTime.Conclusion);
        Assert.Equal<DateTimeOffset?>(observed, withTime.ObservedAt);

        var withoutTime = await RunSingleProbeAsync(cached with { ObservedAt = null });
        Assert.Equal(MeasurementState.Cached, withoutTime.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, withoutTime.Conclusion);
        Assert.Contains(withoutTime.Limitations, l => l.Key == "diagnostic.cached-observed-at-missing");
    }

    [Fact]
    public async Task UnsupportedState_DiscardsSupportedConclusionAndIsIndeterminate()
    {
        var result = await RunSingleProbeAsync(new DiagnosticProbeResult
        {
            State = MeasurementState.Unsupported,
            Conclusion = EvidenceConclusion.Supported,
            Evidence = [Finding()],
        });

        Assert.Equal(MeasurementState.Unsupported, result.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
        Assert.Contains(result.Limitations, l => l.Key == "diagnostic.conclusion-discarded");
        Assert.Single(result.Evidence);
    }

    [Fact]
    public async Task UndefinedEnums_AreRejectedAsIndeterminate()
    {
        var invalidState = await RunSingleProbeAsync(new DiagnosticProbeResult
        {
            State = (MeasurementState)999,
            Conclusion = EvidenceConclusion.Supported,
            Evidence = [Finding()],
        });
        Assert.Equal(MeasurementState.Unavailable, invalidState.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, invalidState.Conclusion);
        Assert.Contains(invalidState.Limitations, l => l.Key == "diagnostic.invalid-state");

        var invalidConclusion = await RunSingleProbeAsync(new DiagnosticProbeResult
        {
            State = MeasurementState.Measured,
            Conclusion = (EvidenceConclusion)999,
            Evidence = [Finding()],
        });
        Assert.Equal(MeasurementState.Measured, invalidConclusion.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, invalidConclusion.Conclusion);
        Assert.Contains(invalidConclusion.Limitations, l => l.Key == "diagnostic.invalid-conclusion");
    }

    [Fact]
    public async Task ThrownProbe_BecomesUnavailableAndDoesNotLeakExceptionMessage()
    {
        var registry = DiagnosticRegistry.CreateDefault();
        registry.RegisterProbe(CheckId, new DelegateProbe((_, _) =>
            Task.FromException<DiagnosticProbeResult>(new InvalidOperationException("sample-sensitive-detail"))));
        var engine = new DiagnosticEngine(registry);

        var report = await engine.RunAsync(Request(CheckId));
        var result = Assert.Single(report.Results);

        Assert.Equal(MeasurementState.Unavailable, result.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
        Assert.Empty(result.Evidence);
        var limitation = Assert.Single(result.Limitations, l => l.Key == "diagnostic.probe-failed");
        Assert.Equal(nameof(InvalidOperationException), limitation.Detail);
        Assert.DoesNotContain(result.Limitations, l => l.Detail?.Contains("sample-sensitive-detail", StringComparison.Ordinal) == true);
        Assert.NotEmpty(result.Remediations);
    }

    [Fact]
    public async Task NullProbeResult_BecomesUnavailableWithoutEvidence()
    {
        var registry = DiagnosticRegistry.CreateDefault();
        registry.RegisterProbe(CheckId, new DelegateProbe((_, _) => Task.FromResult<DiagnosticProbeResult>(null!)));
        var report = await new DiagnosticEngine(registry).RunAsync(Request(CheckId));
        var result = Assert.Single(report.Results);

        Assert.Equal(MeasurementState.Unavailable, result.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
        Assert.Contains(result.Limitations, l => l.Key == "diagnostic.probe-failed" && l.Detail == "null-result");
        Assert.Empty(result.Evidence);
    }

    [Fact]
    public async Task MeasuredWithoutEvidence_IsDowngradedToUnavailable()
    {
        var result = await RunSingleProbeAsync(new DiagnosticProbeResult
        {
            State = MeasurementState.Measured,
            Conclusion = EvidenceConclusion.Supported,
            ObservedAt = TestData.Start,
        });

        Assert.Equal(MeasurementState.Unavailable, result.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
        Assert.Contains(result.Limitations, l => l.Key == "diagnostic.evidence-missing");
        Assert.Contains(result.Limitations, l => l.Key == "diagnostic.no-evidence-retained");
        Assert.Empty(result.Evidence);
    }

    [Fact]
    public async Task EvidenceItemLimit_DiscardsExtraItemsAndIndeterminatesConclusion()
    {
        var result = await RunSingleProbeAsync(MeasuredProbe(Finding("sample first"), Finding("sample second")),
            new DiagnosticRunOptions { MaxEvidenceItems = 1 });

        Assert.Equal(MeasurementState.Measured, result.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
        Assert.Equal("sample first", Assert.Single(result.Evidence).Value);
        Assert.Contains(result.Limitations, l => l.Key == "diagnostic.evidence-truncated");
    }

    [Fact]
    public async Task EvidenceByteLimit_CanDropAllEvidenceAndUnavailable()
    {
        var result = await RunSingleProbeAsync(MeasuredProbe(Finding("sample value that cannot fit")),
            new DiagnosticRunOptions { MaxEvidenceBytes = 2, MaxEvidenceItems = 10 });

        Assert.Equal(MeasurementState.Unavailable, result.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
        Assert.Empty(result.Evidence);
        Assert.Contains(result.Limitations, l => l.Key == "diagnostic.evidence-truncated");
        Assert.Contains(result.Limitations, l => l.Key == "diagnostic.no-evidence-retained");
        Assert.DoesNotContain(result.Limitations, l => l.Key == "diagnostic.evidence-missing");
    }

    [Fact]
    public async Task InvalidEvidenceAndInvalidRemediation_AreDroppedWithLimitations()
    {
        var result = await RunSingleProbeAsync(new DiagnosticProbeResult
        {
            State = MeasurementState.Measured,
            Conclusion = EvidenceConclusion.Supported,
            Evidence =
            [
                new DiagnosticEvidence { Key = " " },
                Finding("sample valid evidence"),
            ],
            Remediations =
            [
                new RemediationProposal { Id = "", TitleKey = "x", PreviewKey = "y" },
            ],
        });

        Assert.Equal(EvidenceConclusion.Supported, result.Conclusion);
        Assert.Equal("sample valid evidence", Assert.Single(result.Evidence).Value);
        Assert.Contains(result.Limitations, l => l.Key == "diagnostic.invalid-evidence");
        Assert.Contains(result.Limitations, l => l.Key == "diagnostic.invalid-remediation");
        var remediation = Assert.Single(result.Remediations);
        Assert.Equal($"default:{CheckId}", remediation.Id);
    }

    [Fact]
    public async Task Run_RejectsInvalidRequestsAndOptions()
    {
        var engine = new DiagnosticEngine(DiagnosticRegistry.CreateDefault());

        await Assert.ThrowsAsync<ArgumentException>(() => engine.RunAsync(new DiagnosticRunRequest
        {
            CheckIds = [],
            Context = TestData.Context,
        }));
        await Assert.ThrowsAsync<ArgumentException>(() => engine.RunAsync(Request("missing.check")));
        await Assert.ThrowsAsync<ArgumentException>(() => engine.RunAsync(Request(" ")));
        await Assert.ThrowsAsync<ArgumentException>(() => engine.RunAsync(new DiagnosticRunRequest
        {
            CheckIds = [CheckId],
            Context = new DiagnosticRunContext(" ", "sample network"),
        }));

        DiagnosticRunOptions[] invalidOptions =
        [
            new() { MaxConcurrency = 0 },
            new() { MaxConcurrency = DiagnosticRunOptions.HardMaxConcurrency + 1 },
            new() { PerCheckTimeout = TimeSpan.Zero },
            new() { PerCheckTimeout = DiagnosticRunOptions.HardMaxPerCheckTimeout + TimeSpan.FromSeconds(1) },
            new() { MaxEvidenceBytes = 0 },
            new() { MaxEvidenceItems = 0 },
        ];
        foreach (var options in invalidOptions)
        {
            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => engine.RunAsync(new DiagnosticRunRequest
            {
                CheckIds = [CheckId],
                Context = TestData.Context,
                Options = options,
            }));
        }
    }

    [Fact]
    public async Task ConcurrentExecution_NeverExceedsConfiguredConcurrency()
    {
        string[] ids = ["config.tun-driver", "config.system-routing", "config.dns-fake-ip"];
        var registry = DiagnosticRegistry.CreateDefault();
        var gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var twoEntered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var active = 0;
        var peak = 0;
        var entered = 0;

        foreach (var id in ids)
        {
            registry.RegisterProbe(id, new DelegateProbe(async (_, ct) =>
            {
                var current = Interlocked.Increment(ref active);
                UpdateMax(ref peak, current);
                if (Interlocked.Increment(ref entered) == 2)
                {
                    twoEntered.TrySetResult(true);
                }

                try
                {
                    await gate.Task.WaitAsync(ct);
                }
                finally
                {
                    Interlocked.Decrement(ref active);
                }

                return MeasuredProbe(Finding());
            }));
        }

        var engine = new DiagnosticEngine(registry);
        var run = engine.RunAsync(new DiagnosticRunRequest
        {
            CheckIds = ids,
            Context = TestData.Context,
            Options = new DiagnosticRunOptions { MaxConcurrency = 2 },
        });

        await twoEntered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await Task.Delay(100);
        Assert.Equal(2, Volatile.Read(ref peak));
        Assert.Equal(2, Volatile.Read(ref entered));
        gate.TrySetResult(true);

        var report = await run.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(2, Volatile.Read(ref peak));
        Assert.Equal(ids, report.Results.Select(static r => r.CheckId).ToArray());
        Assert.All(report.Results, static r => Assert.Equal(EvidenceConclusion.Supported, r.Conclusion));

        static void UpdateMax(ref int target, int value)
        {
            var snapshot = Volatile.Read(ref target);
            while (snapshot < value)
            {
                var seen = Interlocked.CompareExchange(ref target, value, snapshot);
                if (seen == snapshot)
                {
                    break;
                }

                snapshot = seen;
            }
        }
    }

    [Fact]
    public async Task PerCheckTimeout_ReturnsTimedOutUnavailableResult()
    {
        var registry = DiagnosticRegistry.CreateDefault();
        registry.RegisterProbe(CheckId, new DelegateProbe(async (_, ct) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            return MeasuredProbe(Finding());
        }));
        var engine = new DiagnosticEngine(registry);

        var stopwatch = Stopwatch.StartNew();
        var report = await engine.RunAsync(new DiagnosticRunRequest
        {
            CheckIds = [CheckId],
            Context = TestData.Context,
            Options = new DiagnosticRunOptions { PerCheckTimeout = TimeSpan.FromMilliseconds(60) },
        }).WaitAsync(TimeSpan.FromSeconds(5));
        stopwatch.Stop();

        var result = Assert.Single(report.Results);
        Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(3));
        Assert.Equal(DiagnosticRunStatus.Completed, report.Status);
        Assert.Equal(MeasurementState.Unavailable, result.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
        Assert.Contains(result.Limitations, l => l.Key == "diagnostic.timed-out");
        Assert.Empty(result.Evidence);
    }

    [Fact]
    public async Task ProbeThrownCancellationBeforeTimeout_IsClassifiedAsProbeFailure()
    {
        var registry = DiagnosticRegistry.CreateDefault();
        registry.RegisterProbe(CheckId, new DelegateProbe((_, _) =>
            Task.FromException<DiagnosticProbeResult>(new OperationCanceledException("synthetic cancellation"))));
        var engine = new DiagnosticEngine(registry);

        var report = await engine.RunAsync(new DiagnosticRunRequest
        {
            CheckIds = [CheckId],
            Context = TestData.Context,
            Options = new DiagnosticRunOptions { PerCheckTimeout = TimeSpan.FromSeconds(10) },
        }).WaitAsync(TimeSpan.FromSeconds(5));

        var result = Assert.Single(report.Results);
        Assert.Equal(DiagnosticRunStatus.Completed, report.Status);
        Assert.Equal(MeasurementState.Unavailable, result.State);
        Assert.Equal(EvidenceConclusion.Indeterminate, result.Conclusion);
        Assert.Contains(result.Limitations, l => l.Key == "diagnostic.probe-failed" && l.Detail == "OperationCanceledException");
        Assert.DoesNotContain(result.Limitations, l => l.Key == "diagnostic.timed-out");
    }

    [Fact]
    public async Task Cancellation_ReturnsCancelledReportAndCancelsStartedProbe()
    {
        var registry = DiagnosticRegistry.CreateDefault();
        var entered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var calls = 0;
        registry.RegisterProbe(CheckId, new DelegateProbe(async (_, ct) =>
        {
            Interlocked.Increment(ref calls);
            entered.TrySetResult(true);
            await Task.Delay(Timeout.InfiniteTimeSpan, ct);
            return MeasuredProbe(Finding());
        }));
        var engine = new DiagnosticEngine(registry);
        using var cancellation = new CancellationTokenSource();

        var run = engine.RunAsync(new DiagnosticRunRequest
        {
            CheckIds = [CheckId, "config.system-routing"],
            Context = TestData.Context,
            Options = new DiagnosticRunOptions { MaxConcurrency = 1 },
        }, cancellation.Token);

        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        cancellation.Cancel();
        var report = await run.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.Equal(DiagnosticRunStatus.Cancelled, report.Status);
        Assert.True(report.IsCancelled);
        Assert.Equal(1, Volatile.Read(ref calls));
        Assert.Equal(2, report.Results.Count);
        Assert.Contains(report.Results[0].Limitations, l => l.Key == "diagnostic.cancelled");
        Assert.Contains(report.Results[1].Limitations, l => l.Key == "diagnostic.cancelled-before-start");
        Assert.All(report.Results, static r =>
        {
            Assert.Equal(MeasurementState.Unavailable, r.State);
            Assert.Equal(EvidenceConclusion.Indeterminate, r.Conclusion);
            Assert.Empty(r.Evidence);
            Assert.NotEmpty(r.Remediations);
        });
    }

    [Fact]
    public async Task AlreadyCancelledToken_StartsNoProbesAndStillReturnsResults()
    {
        var registry = DiagnosticRegistry.CreateDefault();
        var calls = 0;
        registry.RegisterProbe(CheckId, new DelegateProbe((_, _) =>
        {
            Interlocked.Increment(ref calls);
            return Task.FromResult(MeasuredProbe(Finding()));
        }));
        var engine = new DiagnosticEngine(registry);
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        var report = await engine.RunAsync(Request(CheckId, "config.system-routing"), cancellation.Token);

        Assert.Equal(DiagnosticRunStatus.Cancelled, report.Status);
        Assert.Equal(0, Volatile.Read(ref calls));
        Assert.Equal(2, report.Results.Count);
        Assert.All(report.Results, static r =>
        {
            Assert.Equal(MeasurementState.Unavailable, r.State);
            Assert.Equal(EvidenceConclusion.Indeterminate, r.Conclusion);
            Assert.Contains(r.Limitations, l => l.Key == "diagnostic.cancelled-before-start");
        });
    }
}
