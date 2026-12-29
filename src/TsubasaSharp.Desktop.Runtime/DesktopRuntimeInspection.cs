using TsubasaSharp.Diagnostics;
using TsubasaSharp.Diagnostics.Host;
using TsubasaSharp.Policy;

namespace TsubasaSharp.Desktop.Runtime;

/// <summary>One configured node with the latest real ClientHost observation, or Unknown when none is available.</summary>
public sealed record DesktopRuntimeNodeSnapshot
{
    public required string NodeId { get; init; }
    public string? Name { get; init; }
    public DesktopRuntimeExitState State { get; init; } = DesktopRuntimeExitState.Unknown;
    public DesktopRuntimeValidationState Health { get; init; } = DesktopRuntimeValidationState.Unknown;
    public DesktopRuntimeCarrier? Carrier { get; init; }
    public DateTimeOffset? ObservedAtUtc { get; init; }

    public override string ToString() => NodeId + " " + State + " " + Health + (Carrier is null ? "" : " " + Carrier);
}

/// <summary>A read-only join of configured nodes with current runtime state. No value is inferred from a missing observation.</summary>
public sealed record DesktopRuntimeNodesSnapshot
{
    public required DateTimeOffset CapturedAtUtc { get; init; }
    public bool IsAvailable { get; init; }
    public string? UnavailableReason { get; init; }
    public DesktopRuntimeError? Error { get; init; }
    public IReadOnlyList<DesktopRuntimeNodeSnapshot> Nodes { get; init; } = [];

    public override string ToString() => IsAvailable ? "Nodes: " + Nodes.Count.ToString(System.Globalization.CultureInfo.InvariantCulture) : "Nodes unavailable: " + UnavailableReason;
}

/// <summary>One rule from the compiled policy snapshot. Matcher summaries are supplied by the real compiler.</summary>
public sealed record DesktopRuntimeRuleSnapshot
{
    public required int Index { get; init; }
    public required string Id { get; init; }
    public string? Description { get; init; }
    public required PolicyActionKind ActionKind { get; init; }
    public string? TargetId { get; init; }
    public required string MatcherSummary { get; init; }
    public bool IsTerminalMatchAll { get; init; }

    public override string ToString() => Index.ToString(System.Globalization.CultureInfo.InvariantCulture) + ": " + Id + " " + ActionKind + (TargetId is null ? "" : " " + TargetId);
}

/// <summary>One declared exit pool from the loaded plan; ordering and membership are not inferred.</summary>
public sealed record DesktopRuntimePoolSnapshot
{
    public required string Id { get; init; }
    public TsubasaSharp.Config.ExitSelectorKind Selector { get; init; }
    public string? ManualNodeId { get; init; }
    public IReadOnlyList<string> Members { get; init; } = [];
    public bool IsDefault { get; init; }

    public override string ToString() => Id + " " + Selector;
}

/// <summary>Read-only view of the exact compiled policy snapshot attached to the loaded configuration.</summary>
public sealed record DesktopRuntimeRulesSnapshot
{
    public required DateTimeOffset CapturedAtUtc { get; init; }
    public bool IsAvailable { get; init; }
    public string? UnavailableReason { get; init; }
    public DesktopRuntimeError? Error { get; init; }
    public string? PolicyId { get; init; }
    public string? PolicyName { get; init; }
    public PolicyMode Mode { get; init; }
    public string? SourceVersion { get; init; }
    public string? Fingerprint { get; init; }
    public int RuleCount { get; init; }
    public IReadOnlyList<DesktopRuntimeRuleSnapshot> Rules { get; init; } = [];
    public IReadOnlyList<string> RuleSetIds { get; init; } = [];
    public IReadOnlyList<DesktopRuntimeDiagnostic> Diagnostics { get; init; } = [];
    public string? DefaultPoolId { get; init; }
    public IReadOnlyList<DesktopRuntimePoolSnapshot> Pools { get; init; } = [];

    public override string ToString() => IsAvailable ? "Rules: " + RuleCount.ToString(System.Globalization.CultureInfo.InvariantCulture) : "Rules unavailable: " + UnavailableReason;
}

/// <summary>
/// Result of the focused diagnostics service. Only config-derived probes and the built-in rule-set snapshot probe
/// are registered. Network probes are deliberately not run and their ids are listed in UnavailableCheckIds.
/// </summary>
public sealed record DesktopRuntimeDiagnosticsSnapshot
{
    public required DateTimeOffset CapturedAtUtc { get; init; }
    public bool IsAvailable { get; init; }
    public string? UnavailableReason { get; init; }
    public DesktopRuntimeError? Error { get; init; }
    public DiagnosticReport? Report { get; init; }
    public IReadOnlyList<string> UnavailableCheckIds { get; init; } = [];
    public string? PolicyFingerprint { get; init; }

    public override string ToString() => IsAvailable && Report is not null
        ? "Diagnostics: " + Report.Results.Count.ToString(System.Globalization.CultureInfo.InvariantCulture) + " checks, " + UnavailableCheckIds.Count.ToString(System.Globalization.CultureInfo.InvariantCulture) + " unavailable"
        : "Diagnostics unavailable: " + UnavailableReason;
}

public sealed partial class DesktopClientRuntime
{
    /// <summary>Configured nodes joined with the current observed exit state. Missing observations stay Unknown.</summary>
    public DesktopRuntimeNodesSnapshot GetNodesSnapshot()
    {
        DateTimeOffset now = _timeProvider.GetUtcNow();
        DesktopRuntimeSnapshot snapshot = Snapshot;
        if (IsDisposed)
            return NodesUnavailable("The desktop runtime has been disposed.", DesktopRuntimeErrors.Disposed());
        DesktopRuntimeConfigSummary? configuration = snapshot.Configuration;
        if (configuration is null)
            return NodesUnavailable("No validated configuration is loaded.", null);

        var nodes = new DesktopRuntimeNodeSnapshot[configuration.Nodes.Count];
        for (int index = 0; index < nodes.Length; index++)
        {
            DesktopRuntimeConfiguredNode configured = configuration.Nodes[index];
            DesktopRuntimeExitSnapshot? exit = null;
            foreach (DesktopRuntimeExitSnapshot candidate in snapshot.Exits)
            {
                if (string.Equals(candidate.NodeId, configured.Id, StringComparison.Ordinal))
                {
                    exit = candidate;
                    break;
                }
            }

            nodes[index] = new DesktopRuntimeNodeSnapshot
            {
                NodeId = configured.Id,
                Name = configured.Name,
                State = exit?.State ?? DesktopRuntimeExitState.Unknown,
                Health = exit?.Health ?? DesktopRuntimeValidationState.Unknown,
                Carrier = exit?.Carrier,
                ObservedAtUtc = exit?.ObservedAtUtc,
            };
        }

        return new DesktopRuntimeNodesSnapshot
        {
            CapturedAtUtc = now,
            IsAvailable = true,
            Nodes = nodes,
        };
    }

    /// <summary>Reads the compiled policy snapshot for the loaded configuration. This does not evaluate a flow.</summary>
    public async Task<DesktopRuntimeRulesSnapshot> GetRulesSnapshotAsync(CancellationToken cancellationToken = default)
    {
        if (IsDisposed)
            return RulesUnavailable("The desktop runtime has been disposed.", DesktopRuntimeErrors.Disposed());
        try
        {
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return RulesUnavailable("Reading the compiled rules was cancelled.", DesktopRuntimeErrors.Cancelled("Reading the compiled rules was cancelled."));
        }

        try
        {
            if (IsDisposed)
                return RulesUnavailable("The desktop runtime has been disposed.", DesktopRuntimeErrors.Disposed());
            DesktopLoadedConfig? loaded = _loaded;
            if (loaded is null)
                return RulesUnavailable("No validated configuration is loaded.", null);
            CompiledPolicySnapshot policy = loaded.PolicySnapshot;
            var rules = new DesktopRuntimeRuleSnapshot[policy.Rules.Length];
            for (int index = 0; index < rules.Length; index++)
            {
                CompiledPolicyRule rule = policy.Rules[index];
                rules[index] = new DesktopRuntimeRuleSnapshot
                {
                    Index = rule.Index,
                    Id = rule.Id,
                    Description = rule.Description,
                    ActionKind = rule.Action.Kind,
                    TargetId = rule.Action.TargetId,
                    MatcherSummary = rule.MatcherSummary,
                    IsTerminalMatchAll = rule.IsTerminalMatchAll,
                };
            }

            return new DesktopRuntimeRulesSnapshot
            {
                CapturedAtUtc = _timeProvider.GetUtcNow(),
                IsAvailable = true,
                PolicyId = policy.PolicyId,
                PolicyName = policy.PolicyName,
                Mode = policy.Mode,
                SourceVersion = policy.SourceVersion,
                Fingerprint = policy.Fingerprint,
                RuleCount = policy.RuleCount,
                Rules = rules,
                RuleSetIds = loaded.Plan.RuleSetIds.ToArray(),
                Diagnostics = loaded.Warnings.ToArray(),
                DefaultPoolId = loaded.Plan.DefaultPoolId,
                Pools = loaded.Plan.Pools.Select(pool => new DesktopRuntimePoolSnapshot
                {
                    Id = pool.Id,
                    Selector = pool.Selector,
                    ManualNodeId = pool.ManualNodeId,
                    Members = pool.Members.ToArray(),
                    IsDefault = string.Equals(pool.Id, loaded.Plan.DefaultPoolId, StringComparison.Ordinal),
                }).ToArray(),
            };
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>
    /// Runs the registered config-derived diagnostic probes plus the built-in rule-set snapshot probe through the real
    /// DiagnosticEngine. Only these checks are registered; every other catalog check is returned as explicitly unavailable.
    /// The service does not inspect OS state, send packets, mutate policy or persist the report. Caller-supplied observation
    /// facts are intentionally unset, so probes return Indeterminate where a runtime observation would be required.
    /// </summary>
    public async Task<DesktopRuntimeDiagnosticsSnapshot> RunDiagnosticsAsync(CancellationToken cancellationToken = default)
    {
        if (IsDisposed)
            return DiagnosticsUnavailable("The desktop runtime has been disposed.", DesktopRuntimeErrors.Disposed());
        try
        {
            await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return DiagnosticsUnavailable("Running diagnostics was cancelled.",
                DesktopRuntimeErrors.Cancelled("Running diagnostics was cancelled."));
        }

        try
        {
            if (IsDisposed)
                return DiagnosticsUnavailable("The desktop runtime has been disposed.", DesktopRuntimeErrors.Disposed());
            DesktopLoadedConfig? loaded = _loaded;
            if (loaded is null)
                return DiagnosticsUnavailable("No validated configuration is loaded.", null);

            DiagnosticReport report;
            try
            {
                var registration = HostProbeRegistration.Create(config: ConfigDiagnosticProbeOptions.FromClient(loaded.Config));
                DiagnosticRegistry registry = registration.CreateRegistry();
                string[] checkIds = registry.Definitions.Select(static definition => definition.Id).ToArray();
                var engine = new DiagnosticEngine(registry, _timeProvider);
                var request = new DiagnosticRunRequest
                {
                    CheckIds = checkIds,
                    Context = new DiagnosticRunContext("desktop-runtime", "local-config"),
                    Options = new DiagnosticRunOptions(),
                };
                report = await engine.RunAsync(request, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return DiagnosticsUnavailable("Running diagnostics was cancelled.",
                    DesktopRuntimeErrors.Cancelled("Running diagnostics was cancelled."));
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                return DiagnosticsUnavailable("The focused diagnostics engine could not run.",
                    DesktopRuntimeErrors.FromDiagnostic(DesktopRuntimeErrors.UnexpectedDiagnostic("The focused diagnostics engine could not run.")));
            }

            var unavailable = new List<string>();
            foreach (DiagnosticCheckResult result in report.Results)
            {
                if (result.State == MeasurementState.Unavailable)
                    unavailable.Add(result.CheckId);
            }
            return new DesktopRuntimeDiagnosticsSnapshot
            {
                CapturedAtUtc = _timeProvider.GetUtcNow(),
                IsAvailable = true,
                Report = report,
                UnavailableCheckIds = unavailable.ToArray(),
                PolicyFingerprint = loaded.PolicySnapshot.Fingerprint,
            };
        }
        finally
        {
            _gate.Release();
        }
    }

    private DesktopRuntimeNodesSnapshot NodesUnavailable(string reason, DesktopRuntimeError? error) =>
        new() { CapturedAtUtc = _timeProvider.GetUtcNow(), IsAvailable = false, UnavailableReason = reason, Error = error };

    private DesktopRuntimeRulesSnapshot RulesUnavailable(string reason, DesktopRuntimeError? error) =>
        new() { CapturedAtUtc = _timeProvider.GetUtcNow(), IsAvailable = false, UnavailableReason = reason, Error = error };

    private DesktopRuntimeDiagnosticsSnapshot DiagnosticsUnavailable(string reason, DesktopRuntimeError? error) =>
        new() { CapturedAtUtc = _timeProvider.GetUtcNow(), IsAvailable = false, UnavailableReason = reason, Error = error };

    /// <summary>Check-only path: loads into a private controller, validates with the real composition, and disposes it. No listener is started.</summary>
    public static async Task<DesktopRuntimeValidationReport> CheckAsync(
        string configurationJson, DesktopRuntimeLoadOptions? options = null, CancellationToken cancellationToken = default)
    {
        await using var runtime = new DesktopClientRuntime();
        DesktopRuntimeOperationResult loaded = await runtime.LoadAsync(configurationJson, options, cancellationToken).ConfigureAwait(false);
        if (!loaded.Succeeded)
        {
            return new DesktopRuntimeValidationReport
            {
                IsValid = false,
                CheckedAtUtc = DateTimeOffset.UtcNow,
                Diagnostics = loaded.Diagnostics,
                Error = loaded.Error,
            };
        }
        return await runtime.ValidateAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Check-only path for a file: the document is read, validated and composed but never exposed in a snapshot.</summary>
    public static async Task<DesktopRuntimeValidationReport> CheckFileAsync(
        string path, DesktopRuntimeLoadOptions? options = null, CancellationToken cancellationToken = default)
    {
        await using var runtime = new DesktopClientRuntime();
        DesktopRuntimeOperationResult loaded = await runtime.LoadFileAsync(path, options, cancellationToken).ConfigureAwait(false);
        if (!loaded.Succeeded)
        {
            return new DesktopRuntimeValidationReport
            {
                IsValid = false,
                CheckedAtUtc = DateTimeOffset.UtcNow,
                Diagnostics = loaded.Diagnostics,
                Error = loaded.Error,
            };
        }
        return await runtime.ValidateAsync(cancellationToken).ConfigureAwait(false);
    }
}
