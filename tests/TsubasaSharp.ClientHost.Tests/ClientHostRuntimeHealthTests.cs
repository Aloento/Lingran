using System.Net;
using TsubasaSharp.Config;
using TsubasaSharp.Entry;
using TsubasaSharp.Exit;
using TsubasaSharp.Policy;
using TsubasaSharp.Session;
using ConfigExitSelectorKind = TsubasaSharp.Config.ExitSelectorKind;
using PolicyExitSelectorKind = TsubasaSharp.Policy.ExitSelectorKind;

namespace TsubasaSharp.ClientHost.Tests;

public sealed class ClientHostRuntimeHealthTests
{
    private static readonly string[] TwoNodes = ["edge-a", "edge-b"];

    [Fact]
    public void Runtime_state_mapping_is_conservative_and_requires_a_live_session_for_healthy()
    {
        Assert.Equal(ExitHealth.Unknown, ClientHostRuntimeExitHealth.Classify(ClientRuntimeState.Idle));
        Assert.Equal(ExitHealth.Unknown, ClientHostRuntimeExitHealth.Classify(ClientRuntimeState.Connecting));
        Assert.Equal(ExitHealth.Healthy, ClientHostRuntimeExitHealth.Classify(ClientRuntimeState.Connected));
        Assert.Equal(ExitHealth.Unknown, ClientHostRuntimeExitHealth.Classify(ClientRuntimeState.Reconnecting));
        Assert.Equal(ExitHealth.Unhealthy, ClientHostRuntimeExitHealth.Classify(ClientRuntimeState.Unavailable));
        Assert.Equal(ExitHealth.Unhealthy, ClientHostRuntimeExitHealth.Classify(ClientRuntimeState.Faulted));
        Assert.Equal(ExitHealth.Unhealthy, ClientHostRuntimeExitHealth.Classify(ClientRuntimeState.Closed));
        Assert.Equal(ExitHealth.Unknown, ClientHostRuntimeExitHealth.Classify((ClientRuntimeState)int.MaxValue));
        foreach (ClientRuntimeState state in Enum.GetValues<ClientRuntimeState>())
            Assert.NotEqual(ExitHealth.Degraded, ClientHostRuntimeExitHealth.Classify(state));

        Assert.Equal(ExitHealth.Unknown,
            ClientHostRuntimeExitHealth.Observe(new Ts1RuntimeStatus { State = Ts1RuntimeState.Connected }, null));
    }

    [Theory]
    [InlineData("auto")]
    [InlineData("smart")]
    [InlineData("failover")]
    public async Task Connected_runtime_loss_removes_only_that_node_from_live_eligibility(string selectorName)
    {
        PolicyEvaluationContext staticHealthy = AllHealthy(TwoNodes);
        await using RuntimeHealthHost build = await StartAsync(Selector(selectorName), staticHealthy);

        AssertExit(build, "edge-a", ClientRuntimeState.Connected, ExitHealth.Healthy);
        AssertExit(build, "edge-b", ClientRuntimeState.Connected, ExitHealth.Healthy);
        Assert.Equal(2, build.Host.CaptureExitHealth().Observations.Length);

        await ExchangeTcpAsync(build);
        Assert.Equal(1, build.Factory("edge-a").AcceptedFlowCount);
        Assert.Equal(0, build.Factory("edge-b").AcceptedFlowCount);

        await DisconnectAsync(build, "edge-a");

        // The caller-supplied context is untouched but its static Healthy value was ignored.
        Assert.Equal(ExitHealth.Healthy, staticHealthy.Health.GetOrUnknown("edge-a").Health);
        Assert.Equal(ExitHealth.Unhealthy, build.Exit("edge-a").Health);
        Assert.Equal(ExitHealth.Unhealthy, build.Host.CaptureExitHealth().GetOrUnknown("edge-a").Health);
        Assert.Equal(ExitHealth.Healthy, build.Host.CaptureExitHealth().GetOrUnknown("edge-b").Health);
        Assert.Equal(ClientHostState.Running, build.Host.Status.State);

        await ExchangeTcpAsync(build);

        Assert.Equal(1, build.Factory("edge-a").AcceptedFlowCount);
        Assert.Equal(1, build.Factory("edge-b").AcceptedFlowCount);
    }

    [Fact]
    public async Task All_runtimes_unavailable_fail_closed_without_direct_or_other_egress()
    {
        await using RuntimeHealthHost build = await StartAsync(ExitSelector.Failover(), AllHealthy(TwoNodes));
        await DisconnectAsync(build, "edge-a");
        await DisconnectAsync(build, "edge-b");

        AssertExit(build, "edge-a", ClientRuntimeState.Unavailable, ExitHealth.Unhealthy);
        AssertExit(build, "edge-b", ClientRuntimeState.Unavailable, ExitHealth.Unhealthy);
        Assert.Equal(ClientHostState.Running, build.Host.Status.State);

        EntryFlowDispatchException failure = await DispatchFailureAsync(build);
        Assert.Equal(EntryFlowFailure.Denied, failure.Failure);
        Assert.Contains("policy does not select a permitted TS1 exit", failure.Message);
        Assert.Equal(0, build.Factory("edge-a").AcceptedFlowCount);
        Assert.Equal(0, build.Factory("edge-b").AcceptedFlowCount);
    }

    [Fact]
    public async Task Reconnecting_runtime_is_unknown_then_reconnected_runtime_is_healthy_again()
    {
        ClientRuntimeOptions runtimeOptions = ClientHostTestData.CreateRuntimeOptions() with
        {
            InitialBackoffMs = 500,
            MaxBackoffMs = 500,
            MaxConnectRounds = 10,
        };
        await using RuntimeHealthHost build = await StartAsync(
            ExitSelector.Failover(), runtimeOptions: runtimeOptions);
        await ExchangeTcpAsync(build);

        TestOnlyCarrierFactory factory = build.Factory("edge-a");
        Ts1Session original = Assert.IsType<Ts1Session>(factory.LastServerSession);
        // A real peer close starts reconnection. Hold the runtime's honest IsHealthyAsync step
        // so its Reconnecting state is observable instead of racing the synchronous test carrier.
        var healthGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        factory.HealthGate = healthGate;
        await original.CloseAsync();

        Assert.True(await ClientHostTestData.WaitUntilAsync(
            () => build.Exit("edge-a").State == ClientRuntimeState.Reconnecting,
            TimeSpan.FromSeconds(10)), "edge-a did not enter a stalled reconnect.");

        ClientHostExitStatus reconnecting = build.Exit("edge-a");
        Assert.Equal(ClientRuntimeState.Reconnecting, reconnecting.State);
        Assert.Equal(ExitHealth.Unknown, reconnecting.Health);
        Assert.Equal(ExitHealth.Unknown, build.Host.CaptureExitHealth().GetOrUnknown("edge-a").Health);

        await ExchangeTcpAsync(build);
        Assert.Equal(1, factory.AcceptedFlowCount);
        Assert.Equal(1, build.Factory("edge-b").AcceptedFlowCount);

        factory.HealthGate = null;
        factory.Healthy = false;
        healthGate.SetResult();
        Assert.True(await ClientHostTestData.WaitUntilAsync(
            () => build.Exit("edge-a").State == ClientRuntimeState.Unavailable,
            TimeSpan.FromSeconds(10)), "edge-a did not become unavailable after carrier health returned false.");

        factory.Healthy = true;
        Assert.True(await ClientHostTestData.WaitUntilAsync(
            () => build.Exit("edge-a") is { State: ClientRuntimeState.Connected, Health: ExitHealth.Healthy },
            TimeSpan.FromSeconds(10)), "edge-a did not reconnect after carrier health returned.");
        Assert.Equal(ExitHealth.Healthy, build.Host.CaptureExitHealth().GetOrUnknown("edge-a").Health);

        await ExchangeTcpAsync(build);
        Assert.Equal(2, factory.AcceptedFlowCount);
        Assert.Equal(1, build.Factory("edge-b").AcceptedFlowCount);
    }

    [Fact]
    public async Task Manual_healthy_selection_is_preserved_and_unconfirmed_unhealthy_manual_fails_closed()
    {
        await using RuntimeHealthHost build = await StartAsync(ExitSelector.Manual("edge-b"));
        await ExchangeTcpAsync(build);
        Assert.Equal(0, build.Factory("edge-a").AcceptedFlowCount);
        Assert.Equal(1, build.Factory("edge-b").AcceptedFlowCount);

        await DisconnectAsync(build, "edge-b");
        Assert.Equal(ExitHealth.Healthy, build.Exit("edge-a").Health);
        Assert.Equal(ExitHealth.Unhealthy, build.Exit("edge-b").Health);

        EntryFlowDispatchException failure = await DispatchFailureAsync(build);
        Assert.Equal(EntryFlowFailure.Denied, failure.Failure);
        Assert.Equal(0, build.Factory("edge-a").AcceptedFlowCount);
        Assert.Equal(1, build.Factory("edge-b").AcceptedFlowCount);
    }

    [Fact]
    public async Task Confirmed_manual_unhealthy_choice_is_rejected_at_runtime_precheck_without_rerouting()
    {
        var context = new PolicyEvaluationContext { ManualUnhealthyConfirmed = true };
        await using RuntimeHealthHost build = await StartAsync(ExitSelector.Manual("edge-b"), context);
        await DisconnectAsync(build, "edge-b");
        Assert.Equal(ExitHealth.Healthy, build.Exit("edge-a").Health);

        EntryFlowDispatchException failure = await DispatchFailureAsync(build);
        Assert.Equal(EntryFlowFailure.Unavailable, failure.Failure);
        string diagnostic = Assert.IsType<string>(build.Host.LastTcpDispatchDiagnostic);
        Assert.StartsWith("precheck: runtime=Unavailable", diagnostic);
        Assert.Equal(0, build.Factory("edge-a").AcceptedFlowCount);
        Assert.Equal(0, build.Factory("edge-b").AcceptedFlowCount);
    }

    [Fact]
    public async Task Load_balance_preserves_sticky_affinity_while_healthy_and_reassigns_after_runtime_loss()
    {
        var context = new PolicyEvaluationContext { Sticky = new ExitStickyState() };
        await using RuntimeHealthHost build = await StartAsync(
            ExitSelector.LoadBalance(StickyScope.Target), context);

        await ExchangeTcpAsync(build);
        int firstA = build.Factory("edge-a").AcceptedFlowCount;
        int firstB = build.Factory("edge-b").AcceptedFlowCount;
        Assert.Equal(1, firstA + firstB);
        string chosen = firstA == 1 ? "edge-a" : "edge-b";
        string other = chosen == "edge-a" ? "edge-b" : "edge-a";
        Assert.Equal(1, build.Factory(chosen).AcceptedFlowCount);
        Assert.Equal(0, build.Factory(other).AcceptedFlowCount);

        await ExchangeTcpAsync(build);
        Assert.Equal(2, build.Factory(chosen).AcceptedFlowCount);
        Assert.Equal(0, build.Factory(other).AcceptedFlowCount);

        await DisconnectAsync(build, chosen);
        await ExchangeTcpAsync(build);
        Assert.Equal(2, build.Factory(chosen).AcceptedFlowCount);
        Assert.Equal(1, build.Factory(other).AcceptedFlowCount);
    }

    [Fact]
    public async Task Selected_exit_failure_is_reported_without_rerouting_to_another_healthy_node()
    {
        await using RuntimeHealthHost build = await StartAsync(ExitSelector.Failover(), AllHealthy(TwoNodes));
        TestOnlyCarrierFactory first = build.Factory("edge-a");
        first.ExitStatus = TcpExitStatus.Denied;

        EntryFlowDispatchException failure = await DispatchFailureAsync(build);
        Assert.Equal(EntryFlowFailure.Denied, failure.Failure);
        Assert.True(await ClientHostTestData.WaitUntilAsync(
            () => first.AcceptedFlowCount == 1, TimeSpan.FromSeconds(3)));
        Assert.Equal(0, build.Factory("edge-b").AcceptedFlowCount);
        Assert.Equal(ClientRuntimeState.Connected, build.Exit("edge-a").State);
        Assert.Equal(ExitHealth.Healthy, build.Exit("edge-a").Health);
        Assert.Equal(ClientRuntimeState.Connected, build.Exit("edge-b").State);
        string diagnostic = Assert.IsType<string>(build.Host.LastTcpDispatchDiagnostic);
        Assert.DoesNotContain(ClientHostTestData.CreateSyntheticToken(), diagnostic);
    }

    [Fact]
    public async Task Runtime_health_status_and_diagnostics_do_not_expose_secret_material()
    {
        await using RuntimeHealthHost build = await StartAsync(ExitSelector.Failover());
        string statusFields = string.Join("\n", build.Host.Status.Exits.Select(exit =>
            string.Join("|", exit.NodeId, exit.State, exit.CurrentCarrier, exit.Health)));
        string healthFields = string.Join("\n", build.Host.CaptureExitHealth().Observations.Select(observation =>
            string.Join("|", observation.ExitNodeId, observation.Health, observation.Latency, observation.SuccessRate, observation.ObservedAt)));
        string joined = string.Join("\n",
            statusFields,
            healthFields,
            build.Host.Status.ToString(),
            build.Host.CaptureExitHealth().ToString() ?? string.Empty,
            build.Host.LastTcpDispatchDiagnostic ?? string.Empty);
        Assert.Equal(["edge-a", "edge-b"], build.Host.Status.Exits.Select(exit => exit.NodeId));
        Assert.Contains("edge-a|Connected|", statusFields);
        Assert.Contains("|Healthy", statusFields);
        Assert.Contains("edge-b|Healthy", healthFields);
        Assert.DoesNotContain(ClientHostTestData.CreateSyntheticToken(), joined);
        Assert.DoesNotContain("health_failover_synthetic_edge-a", joined);
        Assert.DoesNotContain("health_failover_synthetic_edge-b", joined);
    }

    private static ExitSelectorDefinition Selector(string name) => name switch
    {
        "auto" => ExitSelector.Auto(),
        "smart" => ExitSelector.Smart(),
        "failover" => ExitSelector.Failover(),
        _ => throw new ArgumentOutOfRangeException(nameof(name)),
    };

    private static PolicyEvaluationContext AllHealthy(params string[] nodeIds) => new()
    {
        Health = new ExitHealthSnapshot(nodeIds.Select(id =>
            new ExitObservation(id, ExitHealth.Healthy, TimeSpan.FromMilliseconds(1), 1.0))),
    };

    private static async Task<RuntimeHealthHost> StartAsync(
        ExitSelectorDefinition selector,
        PolicyEvaluationContext? context = null,
        ClientRuntimeOptions? runtimeOptions = null)
    {
        int port = ClientHostTestData.ReserveLoopbackPort();
        var nodes = new ClientHostNode[TwoNodes.Length];
        var factories = new Dictionary<string, TestOnlyCarrierFactory>(StringComparer.Ordinal);
        var exits = new ClientHostExit[TwoNodes.Length];
        for (int i = 0; i < TwoNodes.Length; i++)
        {
            string id = TwoNodes[i];
            nodes[i] = new ClientHostNode(
                id,
                id,
                new Uri("https://" + id + ".example.test:8443/ts1"),
                id + ".example.test",
                new SecretReference(SecretReferenceKind.Environment, new SecretValue("health_failover_synthetic_" + id)));
            var factory = new TestOnlyCarrierFactory();
            factories.Add(id, factory);
            exits[i] = new ClientHostExit(id, [factory], new TestOnlyAuthenticationGate());
        }

        var pool = new ClientHostPool(
            "primary",
            TwoNodes,
            ToConfigSelector(selector.Kind),
            selector is ManualSelectorDefinition manual ? manual.ExitNodeId : null);
        var plan = new ClientHostPlan(
            new IPEndPoint(IPAddress.Loopback, port),
            nodes,
            [pool],
            "primary",
            Array.Empty<string>());

        var resolver = new TestOnlySecretResolver();
        ClientHostSecretResult secretResult = await ClientHostSecretLoader.ResolveAsync(plan, resolver);
        Assert.True(secretResult.IsValid, string.Join(" | ", secretResult.Diagnostics));
        ClientHostSecrets secrets = secretResult.GetSecretsOrThrow();

        var document = new PolicyDocument
        {
            Id = "clienthost-runtime-health-test-policy",
            Rules = [new PolicyRuleDefinition(PolicyMatcher.MatchAll(), PolicyActionDefinition.Route("route-primary"), "match-all")],
            ExitPools = [new ExitPoolDefinition("primary", [.. TwoNodes.Select(id => new ExitCandidateDefinition(id))])],
            RoutePolicies = [new RoutePolicyDefinition("route-primary", "primary", selector)],
        };
        PolicyCompilationResult compiled = PolicyCompiler.Compile(document);
        Assert.True(compiled.Succeeded, string.Join(" | ", compiled.Diagnostics));

        ClientHostOptions defaults = ClientHostTestData.CreateOptions(context: context ?? PolicyEvaluationContext.Empty);
        var options = new ClientHostOptions
        {
            PolicyContext = defaults.PolicyContext,
            RuntimeOptions = runtimeOptions ?? (ClientHostTestData.CreateRuntimeOptions() with { MaxConnectRounds = 1 }),
            LegacyRuntimeOptions = ClientHostTestData.CreateLegacyRuntimeOptions(
                runtimeOptions ?? (ClientHostTestData.CreateRuntimeOptions() with { MaxConnectRounds = 1 })),
            DomainResolver = defaults.DomainResolver,
            FlowEstablishTimeout = defaults.FlowEstablishTimeout,
            RelayPollInterval = defaults.RelayPollInterval,
            RelayBufferSize = defaults.RelayBufferSize,
            MaxConnections = defaults.MaxConnections,
            MaxConnectionsPerSource = defaults.MaxConnectionsPerSource,
            HandshakeTimeout = defaults.HandshakeTimeout,
        };
        ClientHost host = ClientHost.Create(plan, compiled.Snapshot!, exits, secrets, options);
        await host.StartAsync();
        return new RuntimeHealthHost { Host = host, Port = port, Factories = factories };
    }

    private static ConfigExitSelectorKind ToConfigSelector(PolicyExitSelectorKind kind) => kind switch
    {
        PolicyExitSelectorKind.Auto => ConfigExitSelectorKind.Auto,
        PolicyExitSelectorKind.Smart => ConfigExitSelectorKind.Smart,
        PolicyExitSelectorKind.Manual => ConfigExitSelectorKind.Manual,
        PolicyExitSelectorKind.Failover => ConfigExitSelectorKind.Failover,
        PolicyExitSelectorKind.LoadBalance => ConfigExitSelectorKind.LoadBalance,
        _ => throw new ArgumentOutOfRangeException(nameof(kind)),
    };

    private static void AssertExit(RuntimeHealthHost build, string nodeId, ClientRuntimeState state, ExitHealth health)
    {
        ClientHostExitStatus exit = build.Exit(nodeId);
        Assert.Equal(state, exit.State);
        Assert.Equal(health, exit.Health);
    }

    private static async Task DisconnectAsync(RuntimeHealthHost build, string nodeId)
    {
        TestOnlyCarrierFactory factory = build.Factory(nodeId);
        factory.Healthy = false;
        // A real peer TS1 session close drives the runtime's reconnect path. Aborting only the
        // in-memory carrier records IsClosed but does not signal its observer.
        Ts1Session serverSession = Assert.IsType<Ts1Session>(factory.LastServerSession);
        await serverSession.CloseAsync();
        Assert.True(await ClientHostTestData.WaitUntilAsync(
            () => build.Exit(nodeId) is { State: ClientRuntimeState.Unavailable, Health: ExitHealth.Unhealthy },
            TimeSpan.FromSeconds(15)), nodeId + " did not become unavailable; last status: " + build.Exit(nodeId));
    }

    private static EntryFlowRequest TcpRequest(int port) => new(
        EntryProtocol.Socks5Connect,
        EntryTransportProtocol.Tcp,
        EntryDestination.FromAddress(
            IPAddress.Parse(ClientHostTestData.TestDestination),
            ClientHostTestData.TestDestinationPort),
        new IPEndPoint(IPAddress.Loopback, 41000),
        new IPEndPoint(IPAddress.Loopback, port));

    private static async Task ExchangeTcpAsync(RuntimeHealthHost build)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        IEntryTcpFlow flow = await build.Host.DispatchTcpAsync(TcpRequest(build.Port), timeout.Token);
        try
        {
            byte[] payload = ClientHostWireClient.CreatePayload(257);
            await flow.WriteAsync(payload, timeout.Token);
            byte[] echoed = new byte[payload.Length];
            int offset = 0;
            while (offset < echoed.Length)
            {
                int read = await flow.ReadAsync(echoed.AsMemory(offset), timeout.Token);
                Assert.True(read > 0, "The selected TS1 flow closed before echoing the payload.");
                offset += read;
            }
            Assert.Equal(payload, echoed);
        }
        finally
        {
            await flow.DisposeAsync();
        }
    }

    private static async Task<EntryFlowDispatchException> DispatchFailureAsync(RuntimeHealthHost build)
    {
        return await Assert.ThrowsAsync<EntryFlowDispatchException>(async () =>
        {
            await build.Host.DispatchTcpAsync(TcpRequest(build.Port), CancellationToken.None);
        });
    }
}

internal sealed class RuntimeHealthHost : IAsyncDisposable
{
    public required ClientHost Host { get; init; }
    public required int Port { get; init; }
    public required Dictionary<string, TestOnlyCarrierFactory> Factories { get; init; }

    public TestOnlyCarrierFactory Factory(string nodeId) => Factories[nodeId];

    public ClientHostExitStatus Exit(string nodeId) =>
        Host.Status.Exits.Single(exit => string.Equals(exit.NodeId, nodeId, StringComparison.Ordinal));

    public async ValueTask DisposeAsync()
    {
        try
        {
            await Host.DisposeAsync();
        }
        finally
        {
            foreach (TestOnlyCarrierFactory factory in Factories.Values)
                await factory.DisposeAsync();
        }
    }
}
