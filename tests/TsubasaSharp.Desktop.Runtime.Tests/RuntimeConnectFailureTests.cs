using System.Text.Json.Nodes;
using TsubasaSharp.ClientHost;
using TsubasaSharp.Desktop.Runtime;
using TsubasaSharp.Session;

namespace TsubasaSharp.Desktop.Runtime.Tests;

public sealed class RuntimeConnectFailureTests
{
    [Fact]
    public async Task ConnectAsync_RealComposedHostWithRefusedEndpoint_FailsTypedAndReleasesResources()
    {
        int entryPort = RuntimeTestData.ReserveLoopbackPort();
        int deadPort = RuntimeTestData.ReserveLoopbackPort();
        JsonObject document = RuntimeTestData.SingleNode(entryPort);
        document["nodes"]![0]!["endpoint"] = "https://localhost:" + deadPort + "/ts1";
        document["nodes"]![0]!["serverName"] = "localhost";
        DesktopRuntimeLoadOptions options = RuntimeTestData.ExplicitSecrets() with
        {
            RuntimeOptions = new ClientRuntimeOptions
            {
                PreferredCarrier = ClientCarrierKind.TlsHttp2,
                MaxConnectRounds = 1,
                ConnectTimeoutMs = 750,
                NoProgressTimeoutMs = 1500,
                InitialBackoffMs = 10,
                MaxBackoffMs = 20,
                TickIntervalMs = 10,
            },
        };
        await using var runtime = new DesktopClientRuntime();
        DesktopRuntimeOperationResult load = await runtime.LoadAsync(document.ToJsonString(), options);
        Assert.True(load.Succeeded, load.ToString());
        var observedStates = new List<DesktopRuntimeState>();
        runtime.Changed += snapshot => observedStates.Add(snapshot.State);

        DesktopRuntimeOperationResult result = await runtime.ConnectAsync().WaitAsync(TimeSpan.FromSeconds(25));

        Assert.False(result.Succeeded);
        Assert.NotNull(result.Error);
        Assert.True(result.Error!.Kind == DesktopRuntimeErrorKind.Startup, "ACTUAL: " + result.Error.Kind + " | " + result.Error.Code + " | " + result.Error.Message);
        Assert.Contains(result.Error.Code, new[] { "client_host.no_eligible_carrier", "client_host.authentication_or_security_fault" });
        Assert.Contains(DesktopRuntimeState.Connecting, observedStates);
        Assert.Equal(DesktopRuntimeState.Failed, runtime.Snapshot.State);
        Assert.Equal(result.Error, runtime.Snapshot.Error);
        Assert.Null(runtime.Snapshot.Carrier);
        Assert.Null(runtime.Snapshot.LocalProxy);
        Assert.Null(runtime.Snapshot.LocalProxyActiveConnections);
        Assert.Null(runtime.Snapshot.ConnectedAtUtc);
        Assert.Null(runtime.Snapshot.Uptime);
        Assert.Empty(runtime.Snapshot.Exits);
        Assert.NotNull(runtime.Snapshot.Configuration);
        Assert.Equal(entryPort, runtime.Snapshot.Configuration!.LocalProxyPort);
        Assert.Equal("desktop_runtime.connect_failed", runtime.Snapshot.LogEntries[^1].Code);
        Assert.DoesNotContain(RuntimeTestData.SecretCanary, runtime.Snapshot.ToString(), StringComparison.Ordinal);
        Assert.True(RuntimeTestData.IsLoopbackPortBindable(entryPort), "Failed composition/start must release the real loopback entry port.");

        DesktopRuntimeNodesSnapshot nodes = runtime.GetNodesSnapshot();
        Assert.True(nodes.IsAvailable);
        Assert.Equal(DesktopRuntimeExitState.Unknown, Assert.Single(nodes.Nodes).State);
        Assert.Equal(DesktopRuntimeValidationState.Unknown, nodes.Nodes[0].Health);

        DesktopRuntimeValidationReport validation = await runtime.ValidateAsync();
        Assert.True(validation.IsValid, validation.ToString());
        Assert.Equal(DesktopRuntimeState.Failed, runtime.Snapshot.State);

        DesktopRuntimeOperationResult disconnect = await runtime.DisconnectAsync();
        Assert.True(disconnect.Succeeded, disconnect.ToString());
        Assert.Equal(DesktopRuntimeState.Stopped, runtime.Snapshot.State);
        Assert.Null(runtime.Snapshot.Error);
        Assert.NotNull(runtime.Snapshot.Configuration);
        Assert.True(RuntimeTestData.IsLoopbackPortBindable(entryPort));
    }

    [Fact]
    public async Task ConnectAsync_AfterTypedFailure_IsAllowedToRetryAndReturnsToConnecting()
    {
        int entryPort = RuntimeTestData.ReserveLoopbackPort();
        int deadPort = RuntimeTestData.ReserveLoopbackPort();
        JsonObject document = RuntimeTestData.SingleNode(entryPort);
        document["nodes"]![0]!["endpoint"] = "https://localhost:" + deadPort + "/ts1";
        document["nodes"]![0]!["serverName"] = "localhost";
        DesktopRuntimeLoadOptions options = RuntimeTestData.ExplicitSecrets() with
        {
            RuntimeOptions = new ClientRuntimeOptions
            {
                PreferredCarrier = ClientCarrierKind.TlsHttp2,
                MaxConnectRounds = 1,
                ConnectTimeoutMs = 500,
                NoProgressTimeoutMs = 1000,
                InitialBackoffMs = 5,
                MaxBackoffMs = 10,
                TickIntervalMs = 10,
            },
        };
        await using var runtime = new DesktopClientRuntime();
        Assert.True((await runtime.LoadAsync(document.ToJsonString(), options)).Succeeded);
        DesktopRuntimeOperationResult first = await runtime.ConnectAsync().WaitAsync(TimeSpan.FromSeconds(20));
        Assert.False(first.Succeeded);
        Assert.Equal(DesktopRuntimeState.Failed, runtime.Snapshot.State);

        DesktopRuntimeOperationResult second = await runtime.ConnectAsync().WaitAsync(TimeSpan.FromSeconds(20));

        Assert.False(second.Succeeded);
        Assert.NotNull(second.Error);
        Assert.Equal(DesktopRuntimeState.Failed, runtime.Snapshot.State);
        Assert.Equal(2, runtime.Snapshot.LogEntries.Count(entry => entry.Code == "desktop_runtime.connect_failed"));
        Assert.True(RuntimeTestData.IsLoopbackPortBindable(entryPort));
    }
}
