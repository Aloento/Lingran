using System.Text;

namespace TsubasaSharp.V1.Diagnostics;

/// <summary>Hard ceilings for an engine run, validated before any probe is started.</summary>
public sealed record DiagnosticRunOptions
{
    public const int HardMaxConcurrency = 64;
    public const int HardMaxEvidenceBytes = 16 * 1024 * 1024;
    public const int HardMaxEvidenceItems = 4096;
    public static readonly TimeSpan HardMaxPerCheckTimeout = TimeSpan.FromMinutes(10);

    public int MaxConcurrency { get; init; } = 4;
    public TimeSpan PerCheckTimeout { get; init; } = TimeSpan.FromSeconds(20);
    public int MaxEvidenceBytes { get; init; } = 64 * 1024;
    public int MaxEvidenceItems { get; init; } = 32;

    internal void Validate()
    {
        if (MaxConcurrency is < 1 or > HardMaxConcurrency)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxConcurrency), MaxConcurrency, $"MaxConcurrency must be between 1 and {HardMaxConcurrency}.");
        }

        if (PerCheckTimeout <= TimeSpan.Zero || PerCheckTimeout > HardMaxPerCheckTimeout)
        {
            throw new ArgumentOutOfRangeException(nameof(PerCheckTimeout), PerCheckTimeout, $"PerCheckTimeout must be positive and at most {HardMaxPerCheckTimeout}.");
        }

        if (MaxEvidenceBytes is < 1 or > HardMaxEvidenceBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxEvidenceBytes), MaxEvidenceBytes, $"MaxEvidenceBytes must be between 1 and {HardMaxEvidenceBytes}.");
        }

        if (MaxEvidenceItems is < 1 or > HardMaxEvidenceItems)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxEvidenceItems), MaxEvidenceItems, $"MaxEvidenceItems must be between 1 and {HardMaxEvidenceItems}.");
        }
    }
}

/// <summary>A finite, ordered set of checks for one explicit target and network.</summary>
public sealed record DiagnosticRunRequest
{
    public required IReadOnlyList<string> CheckIds { get; init; }
    public required DiagnosticRunContext Context { get; init; }
    public DiagnosticRunOptions Options { get; init; } = new();
}

/// <summary>
/// Bounded diagnostic orchestration. It only calls injected probes, never changes system or policy state,
/// never persists a report, and turns cancellation, timeouts, missing probes and malformed results into
/// explicit non-supporting evidence states.
/// </summary>
public sealed class DiagnosticEngine
{
    private readonly DiagnosticRegistry _registry;
    private readonly TimeProvider _timeProvider;

    public DiagnosticEngine(DiagnosticRegistry registry, TimeProvider? timeProvider = null)
    {
        _registry = registry ?? throw new ArgumentNullException(nameof(registry));
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public async Task<DiagnosticReport> RunAsync(DiagnosticRunRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var ids = ResolveCheckIds(request);
        var context = request.Context ?? throw new ArgumentException("A run context is required.", nameof(request));
        if (string.IsNullOrWhiteSpace(context.Target) || string.IsNullOrWhiteSpace(context.Network))
        {
            throw new ArgumentException("The run context needs a non-empty target and network.", nameof(request));
        }

        var options = request.Options ?? throw new ArgumentException("Run options are required.", nameof(request));
        options.Validate();

        var work = new WorkItem[ids.Count];
        for (var i = 0; i < ids.Count; i++)
        {
            if (!_registry.TryGetRegistration(ids[i], out var definition, out var probe) || definition is null)
            {
                throw new ArgumentException($"Unknown diagnostic check id: '{ids[i]}'.", nameof(request));
            }

            work[i] = new WorkItem(i, definition, probe);
        }

        var runStartedAt = _timeProvider.GetUtcNow();
        var cancellationSeen = new int[1];
        using var semaphore = new SemaphoreSlim(options.MaxConcurrency, options.MaxConcurrency);
        var tasks = new Task<DiagnosticCheckResult>[work.Length];
        for (var i = 0; i < work.Length; i++)
        {
            tasks[i] = ExecuteCheckAsync(work[i], context, options, semaphore, cancellationSeen, cancellationToken);
        }

        var results = await Task.WhenAll(tasks).ConfigureAwait(false);
        var completedAt = _timeProvider.GetUtcNow();

        return new DiagnosticReport
        {
            SchemaVersion = DiagnosticReport.CurrentSchemaVersion,
            ReportId = Guid.NewGuid().ToString("N"),
            StartedAt = runStartedAt,
            CompletedAt = completedAt,
            Status = Volatile.Read(ref cancellationSeen[0]) != 0
                ? DiagnosticRunStatus.Cancelled
                : DiagnosticRunStatus.Completed,
            Context = context,
            Results = results,
        };
    }

    private static List<string> ResolveCheckIds(DiagnosticRunRequest request)
    {
        if (request.CheckIds is null || request.CheckIds.Count == 0)
        {
            throw new ArgumentException("At least one check id is required.", nameof(request));
        }

        var ids = new List<string>(request.CheckIds.Count);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var id in request.CheckIds)
        {
            if (string.IsNullOrWhiteSpace(id))
            {
                throw new ArgumentException("Check ids cannot be empty.", nameof(request));
            }

            if (seen.Add(id))
            {
                ids.Add(id);
            }
        }

        return ids;
    }

    private async Task<DiagnosticCheckResult> ExecuteCheckAsync(
        WorkItem work,
        DiagnosticRunContext context,
        DiagnosticRunOptions options,
        SemaphoreSlim semaphore,
        int[] cancellationSeen,
        CancellationToken cancellationToken)
    {
        var acquired = false;
        try
        {
            try
            {
                await semaphore.WaitAsync(cancellationToken).ConfigureAwait(false);
                acquired = true;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                Interlocked.Exchange(ref cancellationSeen[0], 1);
                var at = _timeProvider.GetUtcNow();
                return Failure(work.Definition, context, at, at, "diagnostic.cancelled-before-start");
            }

            var startedAt = _timeProvider.GetUtcNow();
            if (cancellationToken.IsCancellationRequested)
            {
                Interlocked.Exchange(ref cancellationSeen[0], 1);
                return Failure(work.Definition, context, startedAt, startedAt, "diagnostic.cancelled-before-start");
            }

            if (work.Probe is null)
            {
                return Failure(work.Definition, context, startedAt, _timeProvider.GetUtcNow(), "diagnostic.probe-unavailable");
            }

            using var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutSource.CancelAfter(options.PerCheckTimeout);
            DiagnosticProbeResult? probeResult;
            try
            {
                var probeContext = new DiagnosticProbeContext
                {
                    Definition = work.Definition,
                    RunContext = context,
                    StartedAt = startedAt,
                    MaxEvidenceBytes = options.MaxEvidenceBytes,
                    MaxEvidenceItems = options.MaxEvidenceItems,
                };
                var probeTask = work.Probe.ProbeAsync(probeContext, timeoutSource.Token).AsTask();
                ObserveFault(probeTask);
                probeResult = await probeTask.WaitAsync(timeoutSource.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                Interlocked.Exchange(ref cancellationSeen[0], 1);
                return Failure(work.Definition, context, startedAt, _timeProvider.GetUtcNow(), "diagnostic.cancelled");
            }
            catch (OperationCanceledException) when (timeoutSource.IsCancellationRequested)
            {
                return Failure(work.Definition, context, startedAt, _timeProvider.GetUtcNow(), "diagnostic.timed-out");
            }
            catch (OperationCanceledException ex)
            {
                return Failure(work.Definition, context, startedAt, _timeProvider.GetUtcNow(), "diagnostic.probe-failed", ex.GetType().Name);
            }
            catch (Exception ex)
            {
                return Failure(work.Definition, context, startedAt, _timeProvider.GetUtcNow(), "diagnostic.probe-failed", ex.GetType().Name);
            }

            var completedAt = _timeProvider.GetUtcNow();
            if (probeResult is null)
            {
                return Failure(work.Definition, context, startedAt, completedAt, "diagnostic.probe-failed", "null-result");
            }

            try
            {
                return Normalize(work.Definition, context, startedAt, completedAt, probeResult, options);
            }
            catch (Exception ex)
            {
                return Failure(work.Definition, context, startedAt, completedAt, "diagnostic.probe-failed", ex.GetType().Name);
            }
        }
        finally
        {
            if (acquired)
            {
                semaphore.Release();
            }
        }
    }

    private static void ObserveFault(Task task)
    {
        _ = task.ContinueWith(
            static failed => _ = failed.Exception,
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }

    private static DiagnosticCheckResult Normalize(
        DiagnosticCheckDefinition definition,
        DiagnosticRunContext context,
        DateTimeOffset startedAt,
        DateTimeOffset completedAt,
        DiagnosticProbeResult raw,
        DiagnosticRunOptions options)
    {
        var limitations = new List<DiagnosticLimitation>();
        if (raw.Limitations is not null)
        {
            foreach (var limitation in raw.Limitations)
            {
                if (limitation is not null)
                {
                    limitations.Add(limitation);
                }
            }
        }

        var state = raw.State;
        if (!Enum.IsDefined(state))
        {
            limitations.Add(new DiagnosticLimitation("diagnostic.invalid-state"));
            state = MeasurementState.Unavailable;
        }

        var conclusion = raw.Conclusion;
        if (!Enum.IsDefined(conclusion))
        {
            limitations.Add(new DiagnosticLimitation("diagnostic.invalid-conclusion"));
            conclusion = EvidenceConclusion.Indeterminate;
        }

        if (state is MeasurementState.Unavailable or MeasurementState.Unsupported
            && conclusion != EvidenceConclusion.Indeterminate)
        {
            limitations.Add(new DiagnosticLimitation("diagnostic.conclusion-discarded"));
            conclusion = EvidenceConclusion.Indeterminate;
        }

        var rawEvidence = raw.Evidence ?? [];
        var accepted = new List<DiagnosticEvidence>();
        var usedBytes = 0L;
        var invalidEvidence = false;
        var droppedForBudget = false;
        foreach (var evidence in rawEvidence)
        {
            if (evidence is null || string.IsNullOrWhiteSpace(evidence.Key))
            {
                invalidEvidence = true;
                continue;
            }

            var size = EstimateEvidenceBytes(evidence);
            if (accepted.Count >= options.MaxEvidenceItems || usedBytes + size > options.MaxEvidenceBytes)
            {
                droppedForBudget = true;
                continue;
            }

            accepted.Add(evidence);
            usedBytes += size;
        }

        if (invalidEvidence)
        {
            limitations.Add(new DiagnosticLimitation("diagnostic.invalid-evidence"));
        }

        if (droppedForBudget)
        {
            limitations.Add(new DiagnosticLimitation("diagnostic.evidence-truncated"));
            if (conclusion != EvidenceConclusion.Indeterminate)
            {
                conclusion = EvidenceConclusion.Indeterminate;
            }
        }

        if (accepted.Count == 0 && state is MeasurementState.Measured or MeasurementState.Cached)
        {
            limitations.Add(new DiagnosticLimitation("diagnostic.no-evidence-retained"));
            if (rawEvidence.Count == 0)
            {
                limitations.Add(new DiagnosticLimitation("diagnostic.evidence-missing"));
            }

            state = MeasurementState.Unavailable;
            conclusion = EvidenceConclusion.Indeterminate;
        }

        if (state == MeasurementState.Cached && raw.ObservedAt is null)
        {
            limitations.Add(new DiagnosticLimitation("diagnostic.cached-observed-at-missing"));
            conclusion = EvidenceConclusion.Indeterminate;
        }

        var remediations = new List<RemediationProposal>();
        var invalidRemediation = false;
        if (raw.Remediations is not null)
        {
            foreach (var remediation in raw.Remediations)
            {
                if (remediation is null
                    || string.IsNullOrWhiteSpace(remediation.Id)
                    || string.IsNullOrWhiteSpace(remediation.TitleKey)
                    || string.IsNullOrWhiteSpace(remediation.PreviewKey))
                {
                    invalidRemediation = true;
                    continue;
                }

                remediations.Add(remediation);
            }
        }

        if (invalidRemediation)
        {
            limitations.Add(new DiagnosticLimitation("diagnostic.invalid-remediation"));
        }

        if (remediations.Count == 0)
        {
            remediations.Add(DefaultRemediation(definition));
        }

        limitations.Add(new DiagnosticLimitation("diagnostic.limitation.point-in-time"));

        return new DiagnosticCheckResult
        {
            CheckId = definition.Id,
            Group = definition.Group,
            TitleKey = definition.TitleKey,
            ClaimKey = definition.ClaimKey,
            State = state,
            Conclusion = conclusion,
            StartedAt = startedAt,
            CompletedAt = completedAt,
            Context = context,
            Evidence = accepted.ToArray(),
            Limitations = limitations.ToArray(),
            Remediations = remediations.ToArray(),
            ObservedAt = raw.ObservedAt,
        };
    }

    private static long EstimateEvidenceBytes(DiagnosticEvidence evidence)
    {
        var bytes = (long)Encoding.UTF8.GetByteCount(evidence.Key ?? string.Empty);
        if (evidence.Value is not null)
        {
            bytes += Encoding.UTF8.GetByteCount(evidence.Value);
        }

        if (evidence.Metadata is not null)
        {
            foreach (var pair in evidence.Metadata)
            {
                bytes += Encoding.UTF8.GetByteCount(pair.Key ?? string.Empty);
                if (pair.Value is not null)
                {
                    bytes += Encoding.UTF8.GetByteCount(pair.Value);
                }
            }
        }

        return bytes;
    }

    private static DiagnosticCheckResult Failure(
        DiagnosticCheckDefinition definition,
        DiagnosticRunContext context,
        DateTimeOffset startedAt,
        DateTimeOffset completedAt,
        string limitationKey,
        string? detail = null)
    {
        return new DiagnosticCheckResult
        {
            CheckId = definition.Id,
            Group = definition.Group,
            TitleKey = definition.TitleKey,
            ClaimKey = definition.ClaimKey,
            State = MeasurementState.Unavailable,
            Conclusion = EvidenceConclusion.Indeterminate,
            StartedAt = startedAt,
            CompletedAt = completedAt,
            Context = context,
            Evidence = [],
            Limitations =
            [
                new DiagnosticLimitation(limitationKey, detail),
                new DiagnosticLimitation("diagnostic.limitation.point-in-time"),
            ],
            Remediations = [DefaultRemediation(definition)],
            ObservedAt = null,
        };
    }

    private static RemediationProposal DefaultRemediation(DiagnosticCheckDefinition definition)
    {
        return new RemediationProposal
        {
            Id = $"default:{definition.Id}",
            TitleKey = "remediation.default.title",
            PreviewKey = definition.RemediationKey,
        };
    }

    private sealed record WorkItem(int Index, DiagnosticCheckDefinition Definition, IDiagnosticProbe? Probe);
}
