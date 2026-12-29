using TsubasaSharp.Desktop.Runtime;
using TsubasaSharp.Diagnostics;
using TsubasaSharp.Policy;
using TsubasaSharp.ClientHost;

namespace TsubasaSharp.Desktop.Runtime.Tests;

public sealed class RuntimeInspectionTests
{
    [Fact]
    public void Refresh_assessment_requires_a_running_host_entry_and_verified_connected_exit()
    {
        var local = new DesktopRuntimeLocalProxy { Address = "127.0.0.1", Port = 7890 };
        var carrier = new DesktopRuntimeCarrier { Name = "quic-stream", TlsVersion = "tls1.3" };
        var connected = new DesktopRuntimeExitSnapshot
        {
            NodeId = "edge-a",
            State = DesktopRuntimeExitState.Connected,
            Health = DesktopRuntimeValidationState.Healthy,
            Carrier = carrier,
        };

        Assert.Equal((DesktopRuntimeState.Connected, carrier), DesktopClientRuntime.AssessConnection(
            ClientHostState.Running, local, [connected]));
        Assert.Equal((DesktopRuntimeState.Failed, (DesktopRuntimeCarrier?)null), DesktopClientRuntime.AssessConnection(
            ClientHostState.Running, local, [connected with { State = DesktopRuntimeExitState.Reconnecting }]));
        Assert.Equal((DesktopRuntimeState.Failed, (DesktopRuntimeCarrier?)null), DesktopClientRuntime.AssessConnection(
            ClientHostState.Running, local, [connected with { Carrier = null }]));
        Assert.Equal((DesktopRuntimeState.Failed, (DesktopRuntimeCarrier?)null), DesktopClientRuntime.AssessConnection(
            ClientHostState.Running, null, [connected]));
        Assert.Equal((DesktopRuntimeState.Failed, (DesktopRuntimeCarrier?)null), DesktopClientRuntime.AssessConnection(
            ClientHostState.Stopped, local, [connected]));
    }

    [Fact]
    public async Task QueriesBeforeConfiguration_AreExplicitlyUnavailableWithoutInventingErrors()
    {
        await using var runtime = new DesktopClientRuntime();

        DesktopRuntimeNodesSnapshot nodes = runtime.GetNodesSnapshot();
        DesktopRuntimeRulesSnapshot rules = await runtime.GetRulesSnapshotAsync();
        DesktopRuntimeDiagnosticsSnapshot diagnostics = await runtime.RunDiagnosticsAsync();

        Assert.False(nodes.IsAvailable);
        Assert.False(string.IsNullOrWhiteSpace(nodes.UnavailableReason));
        Assert.Null(nodes.Error);
        Assert.Empty(nodes.Nodes);
        Assert.False(rules.IsAvailable);
        Assert.Null(rules.Error);
        Assert.Null(rules.Fingerprint);
        Assert.Empty(rules.Rules);
        Assert.False(diagnostics.IsAvailable);
        Assert.Null(diagnostics.Error);
        Assert.Null(diagnostics.Report);
        Assert.Empty(diagnostics.UnavailableCheckIds);
    }

    [Fact]
    public async Task AfterLoad_NodesStayUnknown_AndRulesReflectTheRealCompiledPolicy()
    {
        await using var runtime = new DesktopClientRuntime();
        Assert.True((await runtime.LoadAsync(RuntimeTestData.SingleNode().ToJsonString(), RuntimeTestData.ExplicitSecrets())).Succeeded);
        DesktopRuntimeSnapshot before = runtime.Snapshot;

        DesktopRuntimeNodesSnapshot nodes = runtime.GetNodesSnapshot();
        DesktopRuntimeRulesSnapshot rules = await runtime.GetRulesSnapshotAsync();

        Assert.True(nodes.IsAvailable, nodes.ToString());
        Assert.Null(nodes.Error);
        DesktopRuntimeNodeSnapshot node = Assert.Single(nodes.Nodes);
        Assert.Equal("edge-a", node.NodeId);
        Assert.Equal("Edge A", node.Name);
        Assert.Equal(DesktopRuntimeExitState.Unknown, node.State);
        Assert.Equal(DesktopRuntimeValidationState.Unknown, node.Health);
        Assert.Null(node.Carrier);
        Assert.Null(node.ObservedAtUtc);
        Assert.True(nodes.CapturedAtUtc >= before.CapturedAtUtc);

        Assert.True(rules.IsAvailable, rules.ToString());
        Assert.Null(rules.Error);
        Assert.False(string.IsNullOrWhiteSpace(rules.PolicyId));
        Assert.False(string.IsNullOrWhiteSpace(rules.Fingerprint));
        Assert.True(rules.RuleCount > 0);
        Assert.Equal(rules.RuleCount, rules.Rules.Count);
        Assert.All(rules.Rules, rule =>
        {
            Assert.False(string.IsNullOrWhiteSpace(rule.Id));
            Assert.False(string.IsNullOrWhiteSpace(rule.MatcherSummary));
            Assert.True(Enum.IsDefined(rule.ActionKind));
        });
        Assert.Equal(Enumerable.Range(rules.Rules.Count == 0 ? 0 : rules.Rules[0].Index, rules.Rules.Count), rules.Rules.Select(rule => rule.Index));
        Assert.Empty(rules.RuleSetIds);
        Assert.Empty(rules.Diagnostics);
        Assert.Equal("primary", rules.DefaultPoolId);
        DesktopRuntimePoolSnapshot pool = Assert.Single(rules.Pools);
        Assert.Equal("primary", pool.Id);
        Assert.True(pool.IsDefault);
        Assert.Equal(TsubasaSharp.Config.ExitSelectorKind.Failover, pool.Selector);
        Assert.Equal(["edge-a"], pool.Members);
        Assert.Null(pool.ManualNodeId);
        Assert.DoesNotContain(rules.ToString(), "secret", StringComparison.OrdinalIgnoreCase);
        Assert.Equal(before.Revision, runtime.Snapshot.Revision);
        Assert.Equal(DesktopRuntimeState.Idle, runtime.Snapshot.State);
        Assert.Null(runtime.Snapshot.LocalProxy);
    }

    [Fact]
    public async Task RunDiagnosticsAsync_UsesOnlyConfigDerivedProbesAndListsEverythingUnavailable()
    {
        await using var runtime = new DesktopClientRuntime();
        Assert.True((await runtime.LoadAsync(RuntimeTestData.SingleNode().ToJsonString(), RuntimeTestData.ExplicitSecrets())).Succeeded);
        DesktopRuntimeRulesSnapshot rules = await runtime.GetRulesSnapshotAsync();

        DesktopRuntimeDiagnosticsSnapshot diagnostics = await runtime.RunDiagnosticsAsync();

        Assert.True(diagnostics.IsAvailable, diagnostics.ToString());
        Assert.Null(diagnostics.Error);
        Assert.Null(diagnostics.UnavailableReason);
        Assert.Equal(rules.Fingerprint, diagnostics.PolicyFingerprint);
        Assert.NotNull(diagnostics.Report);
        DiagnosticReport report = diagnostics.Report!;
        Assert.Equal(DiagnosticRunStatus.Completed, report.Status);
        Assert.False(report.IsCancelled);
        Assert.Equal("desktop-runtime", report.Context.Target);
        Assert.Equal("local-config", report.Context.Network);
        Assert.NotEmpty(report.Results);
        Assert.Equal(
            report.Results.Where(result => result.State == MeasurementState.Unavailable).Select(result => result.CheckId).Order(),
            diagnostics.UnavailableCheckIds.Order());
        Assert.NotEmpty(diagnostics.UnavailableCheckIds);
        Assert.Contains(report.Results, result => result.CheckId == "config.dns-fake-ip" && result.State != MeasurementState.Unavailable);
        Assert.Contains(report.Results, result => result.CheckId == "config.rules-snapshot" && result.State != MeasurementState.Unavailable);
        Assert.Contains(diagnostics.UnavailableCheckIds, id => id.StartsWith("net.", StringComparison.Ordinal));
        Assert.DoesNotContain("config.dns-fake-ip", diagnostics.UnavailableCheckIds);
        Assert.Equal(DesktopRuntimeState.Idle, runtime.Snapshot.State);
        Assert.Null(runtime.Snapshot.LocalProxy);
        Assert.Null(runtime.Snapshot.Error);

        DesktopRuntimeDiagnosticsSnapshot again = await runtime.RunDiagnosticsAsync();
        Assert.True(again.IsAvailable, again.ToString());
        Assert.NotSame(diagnostics.Report, again.Report);
    }

    [Fact]
    public async Task InspectionQueries_DoNotReportUnavailableAsSuccessAndRespectPreCancellation()
    {
        await using var runtime = new DesktopClientRuntime();
        Assert.True((await runtime.LoadAsync(RuntimeTestData.SingleNode().ToJsonString(), RuntimeTestData.ExplicitSecrets())).Succeeded);
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();

        DesktopRuntimeRulesSnapshot rules = await runtime.GetRulesSnapshotAsync(cancelled.Token);
        DesktopRuntimeDiagnosticsSnapshot diagnostics = await runtime.RunDiagnosticsAsync(cancelled.Token);

        Assert.False(rules.IsAvailable);
        Assert.Equal(DesktopRuntimeErrorKind.Cancelled, rules.Error?.Kind);
        Assert.NotEmpty(rules.UnavailableReason ?? "");
        Assert.False(diagnostics.IsAvailable);
        Assert.Equal(DesktopRuntimeErrorKind.Cancelled, diagnostics.Error?.Kind);
        Assert.Null(diagnostics.Report);

        Assert.True((await runtime.GetRulesSnapshotAsync()).IsAvailable);
        Assert.True((await runtime.RunDiagnosticsAsync()).IsAvailable);
    }

    [Fact]
    public async Task DiagnosticsReport_IsAnImmutableProjectionAndCannotMutateRuntimePolicy()
    {
        await using var runtime = new DesktopClientRuntime();
        Assert.True((await runtime.LoadAsync(RuntimeTestData.SingleNode().ToJsonString(), RuntimeTestData.ExplicitSecrets())).Succeeded);
        DesktopRuntimeRulesSnapshot first = await runtime.GetRulesSnapshotAsync();
        DesktopRuntimeDiagnosticsSnapshot diagnostics = await runtime.RunDiagnosticsAsync();
        Assert.NotNull(diagnostics.Report);

        Assert.Equal(first.Fingerprint, diagnostics.PolicyFingerprint);
        Assert.True(diagnostics.Report!.CompletedAt >= diagnostics.Report.StartedAt);
        DesktopRuntimeRulesSnapshot after = await runtime.GetRulesSnapshotAsync();
        Assert.Equal(first.Fingerprint, after.Fingerprint);
        Assert.Equal(first.RuleCount, after.RuleCount);
        Assert.Equal(runtime.Snapshot.Configuration?.Nodes.Count, runtime.GetNodesSnapshot().Nodes.Count);
    }
}
