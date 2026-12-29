using System.Reflection;
using System.Text.Json;
using TsubasaSharp.ClientHost;
using TsubasaSharp.Desktop.Runtime;
using TsubasaSharp.Policy;
using TsubasaSharp.Session;

namespace TsubasaSharp.Desktop.Runtime.Tests;

public sealed class RuntimeLifecycleTests
{
    [Fact]
    public async Task InitialSnapshot_IsIdleAtRevisionZeroAndRefreshDoesNotFabricateActivity()
    {
        var time = new ReturnTimeProvider(new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero));
        await using var runtime = new DesktopClientRuntime(time);
        DesktopRuntimeSnapshot initial = runtime.Snapshot;

        Assert.Equal(DesktopRuntimeState.Idle, initial.State);
        Assert.Equal(0, initial.Revision);
        Assert.Equal(time.GetUtcNow(), initial.StateChangedAtUtc);
        Assert.Equal(time.GetUtcNow(), initial.CapturedAtUtc);
        Assert.Null(initial.Uptime);
        Assert.Null(initial.ConnectedAtUtc);
        Assert.Null(initial.Configuration);
        Assert.Null(initial.Error);
        Assert.Empty(initial.Exits);
        Assert.Empty(initial.LogEntries);
        Assert.Equal(DesktopRuntimeCapabilities.All, initial.Features);

        int changes = 0;
        runtime.Changed += _ => changes++;
        time.Advance(TimeSpan.FromMinutes(5));
        runtime.Refresh();
        Assert.Equal(0, changes);
        Assert.Equal(0, runtime.Snapshot.Revision);
        Assert.Null(runtime.Snapshot.Uptime);
        Assert.True((await runtime.DisconnectAsync()).Succeeded);
        Assert.Equal(0, changes);
        runtime.RequestCancel();
        runtime.RequestCancel();
        Assert.Equal(0, changes);
    }

    [Fact]
    public async Task ConnectWithoutConfiguration_IsTypedInvalidStateAndDoesNotPublish()
    {
        await using var runtime = new DesktopClientRuntime();
        int changes = 0;
        runtime.Changed += _ => changes++;

        DesktopRuntimeOperationResult result = await runtime.ConnectAsync();

        Assert.False(result.Succeeded);
        Assert.Equal(DesktopRuntimeErrorKind.InvalidState, result.Error?.Kind);
        Assert.Equal("desktop_runtime.no_configuration", result.Error?.Code);
        Assert.Equal(DesktopRuntimeState.Idle, runtime.Snapshot.State);
        Assert.Equal(0, changes);
        Assert.Null(runtime.Snapshot.Error);
    }

    [Fact]
    public async Task PreCancelledLoadAndConnect_ReturnCancelledWithoutChangingState()
    {
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();
        await using var runtime = new DesktopClientRuntime();
        int changes = 0;
        runtime.Changed += _ => changes++;

        DesktopRuntimeOperationResult load = await runtime.LoadAsync(
            RuntimeTestData.SingleNode().ToJsonString(), RuntimeTestData.ExplicitSecrets(), cancelled.Token);
        Assert.False(load.Succeeded);
        Assert.Equal(DesktopRuntimeErrorKind.Cancelled, load.Error?.Kind);
        Assert.Equal(DesktopRuntimeState.Idle, runtime.Snapshot.State);
        Assert.Equal(0, changes);

        Assert.True((await runtime.LoadAsync(RuntimeTestData.SingleNode().ToJsonString(), RuntimeTestData.ExplicitSecrets())).Succeeded);
        long revision = runtime.Snapshot.Revision;
        int changesAfterLoad = changes;
        DesktopRuntimeOperationResult connect = await runtime.ConnectAsync(cancelled.Token);
        Assert.False(connect.Succeeded);
        Assert.Equal(DesktopRuntimeErrorKind.Cancelled, connect.Error?.Kind);
        Assert.Equal("desktop_runtime.cancelled", connect.Error?.Code);
        Assert.Equal(DesktopRuntimeState.Idle, runtime.Snapshot.State);
        Assert.Equal(revision, runtime.Snapshot.Revision);
        Assert.Equal(changesAfterLoad, changes);
        Assert.NotNull(runtime.Snapshot.Configuration);
    }

    [Fact]
    public async Task RequestCancelFromObserver_CancelsInFlightConnect_ReleasesPortAndKeepsConfiguration()
    {
        int port = RuntimeTestData.ReserveLoopbackPort();
        await using var runtime = new DesktopClientRuntime();
        Assert.True((await runtime.LoadAsync(RuntimeTestData.SingleNode(port).ToJsonString(), RuntimeTestData.ExplicitSecrets())).Succeeded);
        var observed = new List<DesktopRuntimeState>();
        bool sawConnecting = false;
        runtime.Changed += snapshot =>
        {
            observed.Add(snapshot.State);
            if (snapshot.State == DesktopRuntimeState.Connecting && !sawConnecting)
            {
                sawConnecting = true;
                runtime.RequestCancel();
            }
        };

        DesktopRuntimeOperationResult result = await runtime.ConnectAsync().WaitAsync(TimeSpan.FromSeconds(30));

        Assert.True(sawConnecting);
        Assert.False(result.Succeeded);
        Assert.Equal(DesktopRuntimeErrorKind.Cancelled, result.Error?.Kind);
        Assert.Equal("desktop_runtime.cancelled", result.Error?.Code);
        Assert.Contains(DesktopRuntimeState.Connecting, observed);
        Assert.Equal(DesktopRuntimeState.Stopped, runtime.Snapshot.State);
        Assert.Equal(result.Error, runtime.Snapshot.Error);
        Assert.Null(runtime.Snapshot.Carrier);
        Assert.Null(runtime.Snapshot.LocalProxy);
        Assert.Null(runtime.Snapshot.LocalProxyActiveConnections);
        Assert.Null(runtime.Snapshot.ConnectedAtUtc);
        Assert.Null(runtime.Snapshot.Uptime);
        Assert.Empty(runtime.Snapshot.Exits);
        Assert.NotNull(runtime.Snapshot.Configuration);
        Assert.Equal(port, runtime.Snapshot.Configuration!.LocalProxyPort);
        Assert.Equal("desktop_runtime.cancelled", runtime.Snapshot.LogEntries[^1].Code);
        Assert.True(RuntimeTestData.IsLoopbackPortBindable(port));

        int changesBeforeNoop = observed.Count;
        Assert.True((await runtime.DisconnectAsync()).Succeeded);
        Assert.Equal(changesBeforeNoop, observed.Count);
        Assert.True((await runtime.LoadAsync(RuntimeTestData.SingleNode(port).ToJsonString(), RuntimeTestData.ExplicitSecrets())).Succeeded);
        Assert.Equal(DesktopRuntimeState.Idle, runtime.Snapshot.State);
    }

    [Fact]
    public async Task DisposeFromObserver_CancelsInFlightConnect_ThenClearsResourcesWithoutThrowing()
    {
        int port = RuntimeTestData.ReserveLoopbackPort();
        var runtime = new DesktopClientRuntime();
        Assert.True((await runtime.LoadAsync(RuntimeTestData.SingleNode(port).ToJsonString(), RuntimeTestData.ExplicitSecrets())).Succeeded);
        Task? disposeTask = null;
        int disposeRequests = 0;
        runtime.Changed += snapshot =>
        {
            if (snapshot.State == DesktopRuntimeState.Connecting && disposeRequests == 0)
            {
                disposeRequests++;
                disposeTask = runtime.DisposeAsync().AsTask();
            }
        };

        DesktopRuntimeOperationResult result = await runtime.ConnectAsync().WaitAsync(TimeSpan.FromSeconds(30));
        Assert.NotNull(disposeTask);
        await disposeTask!.WaitAsync(TimeSpan.FromSeconds(30));

        Assert.Equal(1, disposeRequests);
        Assert.False(result.Succeeded);
        Assert.NotNull(result.Error);
        Assert.Equal(DesktopRuntimeState.Stopped, runtime.Snapshot.State);
        Assert.Null(runtime.Snapshot.Configuration);
        Assert.Null(runtime.Snapshot.Carrier);
        Assert.Null(runtime.Snapshot.LocalProxy);
        Assert.Empty(runtime.Snapshot.Exits);
        Assert.Null(runtime.Snapshot.ConnectedAtUtc);
        Assert.Null(runtime.Snapshot.Uptime);
        Assert.True(RuntimeTestData.IsLoopbackPortBindable(port));
        Assert.DoesNotContain(RuntimeTestData.SecretCanary, runtime.Snapshot.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task DisposeAfterLoad_ClearsSnapshotOnceAndMakesEveryOperationReturnTypedDisposed()
    {
        await using var runtime = new DesktopClientRuntime();
        Assert.True((await runtime.LoadAsync(RuntimeTestData.SingleNode().ToJsonString(), RuntimeTestData.ExplicitSecrets())).Succeeded);
        var states = new List<DesktopRuntimeState>();
        runtime.Changed += snapshot => states.Add(snapshot.State);

        await runtime.DisposeAsync();
        long disposedRevision = runtime.Snapshot.Revision;
        int disposedNotifications = states.Count;
        await runtime.DisposeAsync();
        await runtime.DisposeAsync();

        Assert.Equal(disposedRevision, runtime.Snapshot.Revision);
        Assert.Equal(disposedNotifications, states.Count);
        Assert.Equal(DesktopRuntimeState.Stopped, runtime.Snapshot.State);
        Assert.Null(runtime.Snapshot.Configuration);
        Assert.Null(runtime.Snapshot.Error);
        Assert.Contains(runtime.Snapshot.LogEntries, entry => entry.Code == "desktop_runtime.disposed");
        Assert.True((await runtime.DisconnectAsync()).Succeeded is false);
        Assert.Equal(DesktopRuntimeErrorKind.Disposed, (await runtime.LoadAsync(RuntimeTestData.SingleNode().ToJsonString())).Error?.Kind);
        Assert.Equal(DesktopRuntimeErrorKind.Disposed, (await runtime.ConnectAsync()).Error?.Kind);
        Assert.Equal(DesktopRuntimeErrorKind.Disposed, (await runtime.DisconnectAsync()).Error?.Kind);
        Assert.Equal(DesktopRuntimeErrorKind.Disposed, (await runtime.ValidateAsync()).Error?.Kind);
        DesktopRuntimeNodesSnapshot nodes = runtime.GetNodesSnapshot();
        Assert.False(nodes.IsAvailable);
        Assert.Equal(DesktopRuntimeErrorKind.Disposed, nodes.Error?.Kind);
        DesktopRuntimeRulesSnapshot rules = await runtime.GetRulesSnapshotAsync();
        Assert.False(rules.IsAvailable);
        Assert.Equal(DesktopRuntimeErrorKind.Disposed, rules.Error?.Kind);
        DesktopRuntimeDiagnosticsSnapshot diagnostics = await runtime.RunDiagnosticsAsync();
        Assert.False(diagnostics.IsAvailable);
        Assert.Equal(DesktopRuntimeErrorKind.Disposed, diagnostics.Error?.Kind);
        runtime.Refresh();
        runtime.RequestCancel();
    }

    [Fact]
    public async Task ConcurrentDisposeCallsAwaitTheSameSingleCleanup()
    {
        var runtime = new DesktopClientRuntime();
        Assert.True((await runtime.LoadAsync(RuntimeTestData.SingleNode().ToJsonString(), RuntimeTestData.ExplicitSecrets())).Succeeded);
        int stoppedPublishes = 0;
        runtime.Changed += snapshot =>
        {
            if (snapshot.State == DesktopRuntimeState.Stopped)
                Interlocked.Increment(ref stoppedPublishes);
        };

        await Task.WhenAll(
            runtime.DisposeAsync().AsTask(),
            runtime.DisposeAsync().AsTask(),
            runtime.DisposeAsync().AsTask());
        await runtime.DisposeAsync();

        Assert.Equal(1, Volatile.Read(ref stoppedPublishes));
        Assert.Equal(DesktopRuntimeState.Stopped, runtime.Snapshot.State);
        Assert.Null(runtime.Snapshot.Configuration);
    }

    [Fact]
    public async Task ConcurrentLoadsAreSerializedAndRevisionsRemainMonotonic()
    {
        await using var runtime = new DesktopClientRuntime();
        var observedRevisions = new List<long>();
        runtime.Changed += snapshot => observedRevisions.Add(snapshot.Revision);
        int[] ports = Enumerable.Range(0, 6).Select(_ => RuntimeTestData.ReserveLoopbackPort()).ToArray();
        Task<DesktopRuntimeOperationResult>[] loads = ports
            .Select(port => runtime.LoadAsync(RuntimeTestData.SingleNode(port).ToJsonString(), RuntimeTestData.ExplicitSecrets()))
            .ToArray();

        DesktopRuntimeOperationResult[] results = await Task.WhenAll(loads);

        Assert.All(results, result => Assert.True(result.Succeeded, result.ToString()));
        Assert.Equal(12, observedRevisions.Count);
        Assert.True(observedRevisions.Zip(observedRevisions.Skip(1), static (left, right) => left < right).All(static increasing => increasing));
        Assert.Equal(observedRevisions[^1], runtime.Snapshot.Revision);
        Assert.Equal(DesktopRuntimeState.Idle, runtime.Snapshot.State);
        Assert.Equal(ports.Length, results.Length);
    }

    [Fact]
    public async Task ThrowingObserver_IsIsolatedAndHealthyObserverStillReceivesTheSnapshot()
    {
        await using var runtime = new DesktopClientRuntime();
        int healthyCalls = 0;
        runtime.Changed += _ => throw new InvalidOperationException("observer failure must not escape");
        runtime.Changed += _ => healthyCalls++;

        DesktopRuntimeOperationResult result = await runtime.LoadAsync(
            RuntimeTestData.SingleNode().ToJsonString(), RuntimeTestData.ExplicitSecrets());

        Assert.True(result.Succeeded, result.ToString());
        Assert.Equal(2, healthyCalls);
        Assert.Equal(DesktopRuntimeState.Idle, runtime.Snapshot.State);
    }

    [Fact]
    public void SnapshotContract_DoesNotPretendToMeasureLatencyThroughputOrCarrierConnections()
    {
        string[] forbiddenNames = ["Latency", "LatencyMs", "Rtt", "Throughput", "SuccessRate", "CarrierConnections", "FabricatedHealth"];
        foreach (Type type in new[] { typeof(DesktopRuntimeSnapshot), typeof(DesktopRuntimeExitSnapshot), typeof(DesktopRuntimeNodeSnapshot), typeof(DesktopRuntimeLocalProxy) })
        {
            PropertyInfo[] properties = type.GetProperties(BindingFlags.Public | BindingFlags.Instance);
            foreach (string forbidden in forbiddenNames)
                Assert.DoesNotContain(properties, property => property.Name.Contains(forbidden, StringComparison.OrdinalIgnoreCase));
        }

        var exit = new DesktopRuntimeExitSnapshot { NodeId = "unknown-node" };
        Assert.Equal(DesktopRuntimeExitState.Unknown, exit.State);
        Assert.Equal(DesktopRuntimeValidationState.Unknown, exit.Health);
        Assert.Null(exit.Carrier);
        Assert.Null(exit.ObservedAtUtc);
        Assert.Null(new DesktopRuntimeCarrierContractProbe().Carrier);
    }

    private sealed class DesktopRuntimeCarrierContractProbe
    {
        internal DesktopRuntimeCarrier? Carrier => null;
    }
}

public sealed class RuntimeExitMappingTests
{
    [Theory]
    [InlineData(ClientRuntimeState.Idle, DesktopRuntimeExitState.Idle)]
    [InlineData(ClientRuntimeState.Connecting, DesktopRuntimeExitState.Connecting)]
    [InlineData(ClientRuntimeState.Connected, DesktopRuntimeExitState.Connected)]
    [InlineData(ClientRuntimeState.Reconnecting, DesktopRuntimeExitState.Reconnecting)]
    [InlineData(ClientRuntimeState.Unavailable, DesktopRuntimeExitState.Unavailable)]
    [InlineData(ClientRuntimeState.Faulted, DesktopRuntimeExitState.Faulted)]
    [InlineData(ClientRuntimeState.Closed, DesktopRuntimeExitState.Closed)]
    public void ExitStateMapping_UsesOnlyTheRealObservedState(ClientRuntimeState input, DesktopRuntimeExitState expected) =>
        Assert.Equal(expected, DesktopClientRuntime.MapExitState(input));

    [Fact]
    public void ExitStateMapping_UnknownValuesBecomeUnknown()
    {
        Assert.Equal(DesktopRuntimeExitState.Unknown, DesktopClientRuntime.MapExitState((ClientRuntimeState)999));
        Assert.Equal(DesktopRuntimeExitState.Idle, DesktopClientRuntime.MapExitState(default));
    }

    [Theory]
    [InlineData(ExitHealth.Unknown, DesktopRuntimeValidationState.Unknown)]
    [InlineData(ExitHealth.Healthy, DesktopRuntimeValidationState.Healthy)]
    [InlineData(ExitHealth.Degraded, DesktopRuntimeValidationState.Degraded)]
    [InlineData(ExitHealth.Unhealthy, DesktopRuntimeValidationState.Unhealthy)]
    public void HealthMapping_UsesOnlyCaptureExitHealthValues(ExitHealth input, DesktopRuntimeValidationState expected) =>
        Assert.Equal(expected, DesktopClientRuntime.MapHealth(input));

    [Fact]
    public void HealthMapping_UnknownValuesBecomeUnknown() =>
        Assert.Equal(DesktopRuntimeValidationState.Unknown, DesktopClientRuntime.MapHealth((ExitHealth)999));

    [Fact]
    public void CarrierAndEntryContract_AreExplicitlyLoopbackAndHttp2Tls13Only()
    {
        var local = new DesktopRuntimeLocalProxy { Address = "127.0.0.1", Port = 7890 };
        Assert.True(local.IsLoopback);
        Assert.Equal("127.0.0.1:7890", local.Authority);
        Assert.True(local.Socks5Connect);
        Assert.True(local.Socks5UdpAssociate);
        Assert.True(local.HttpConnect);
        Assert.False(new DesktopRuntimeLocalProxy { Address = "0.0.0.0", Port = 7890 }.IsLoopback);
        var carrier = new DesktopRuntimeCarrier { Name = "http2", TlsVersion = "tls1.3" };
        Assert.Equal("http2 + tls1.3", carrier.ToString());
    }
}
