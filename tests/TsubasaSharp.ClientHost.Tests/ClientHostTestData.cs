using System.Globalization;
using System.Net;
using System.Net.Sockets;
using TsubasaSharp.TS1;
using TsubasaSharp.Nodes;
using TsubasaSharp.Policy;
using TsubasaSharp.Session;

namespace TsubasaSharp.ClientHost.Tests;

internal enum TestPolicyKind
{
    RouteAll,
    DirectAll,
    BlockAll,
}

internal sealed class HostBuild : IAsyncDisposable
{
    public required ClientHost Host { get; init; }
    public required TestOnlyCarrierFactory Factory { get; init; }
    public required TestOnlyAuthenticationGate Gate { get; init; }
    public required TestOnlySecretResolver Resolver { get; init; }
    public required ClientHostSecrets Secrets { get; init; }
    public required ClientHostPlan Plan { get; init; }
    public required int Port { get; init; }

    public async ValueTask DisposeAsync()
    {
        await Host.DisposeAsync();
        await Factory.DisposeAsync();
    }
}

internal static class ClientHostTestData
{
    public const string NodeId = "edge-a";
    public const string PoolId = "primary";
    public const string TestDestination = "203.0.113.10";
    public const int TestDestinationPort = 443;
    public const string SyntheticReferenceName = "clienthost_synthetic_reference";

    public static string CreateSyntheticToken()
    {
        Span<byte> bytes = stackalloc byte[32];
        for (int i = 0; i < bytes.Length; i++)
            bytes[i] = (byte)(i + 1);
        return Ts1TokenFormat.Encode(bytes);
    }

    public static int ReserveLoopbackPort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            return ((IPEndPoint)listener.LocalEndpoint).Port;
        }
        finally
        {
            listener.Stop();
        }
    }

    public static string Json(int port, bool withCredential = true, string extraSections = "", string bind = "127.0.0.1")
    {
        string credential = withCredential
            ? ",\n      \"credential\": { \"kind\": \"environment\", \"name\": \"" + SyntheticReferenceName + "\" }\n"
            : "\n";
        string extra = extraSections.Length == 0 ? string.Empty : ",\n  " + extraSections;
        return "{\n"
            + "  \"version\": 1,\n"
            + "  \"localProxy\": { \"bind\": \"" + bind + "\", \"port\": " + port.ToString(CultureInfo.InvariantCulture) + " },\n"
            + "  \"nodes\": [\n"
            + "    {\n"
            + "      \"id\": \"edge-a\",\n"
            + "      \"name\": \"Edge A\",\n"
            + "      \"endpoint\": \"https://edge-a.example.com:8443/ts1\",\n"
            + "      \"serverName\": \"edge-a.example.com\"" + credential
            + "    }\n"
            + "  ],\n"
            + "  \"pools\": [\n"
            + "    { \"id\": \"primary\", \"members\": [\"edge-a\"], \"selector\": \"auto\" }\n"
            + "  ],\n"
            + "  \"policy\": { \"defaultPool\": \"primary\", \"ruleSetIds\": [\"baseline\"] }" + extra + "\n"
            + "}\n";
    }

    public static ClientHostPlan LoadPlan(int port, string bind = "127.0.0.1")
    {
        ClientHostConfigResult result = ClientHostConfigLoader.Parse(Json(port, bind: bind));
        Assert.True(result.IsValid, "Unexpected config diagnostics: " + string.Join(" | ", result.Diagnostics));
        return result.GetPlanOrThrow();
    }

    public static Ts1SessionOptions CreateSessionOptions() => new()
    {
        PingIdleMs = 600_000,
        PingTimeoutMs = 600_000,
    };

    public static ClientRuntimeOptions CreateRuntimeOptions() => new()
    {
        TickIntervalMs = 10,
        NoProgressTimeoutMs = 60_000,
        ConnectTimeoutMs = 5_000,
        InitialBackoffMs = 100,
        MaxBackoffMs = 400,
        MaxConnectRounds = 3,
        StableConnectionMs = 600_000,
    };

    public static Ts1SessionRuntimeOptions CreateLegacyRuntimeOptions(ClientRuntimeOptions options, Ts1SessionOptions? sessionOptions = null) => new()
    {
        PreferredCarrier = options.PreferredCarrier is { } kind ? (Ts1CarrierKind)(int)kind : null,
        SessionOptions = sessionOptions ?? CreateSessionOptions(),
        TickIntervalMs = options.TickIntervalMs,
        NoProgressTimeoutMs = options.NoProgressTimeoutMs,
        SwitchWindowMs = options.SwitchWindowMs,
        MaxSwitchesPerWindow = options.MaxSwitchesPerWindow,
        MaxConnectRounds = options.MaxConnectRounds,
        InitialBackoffMs = options.InitialBackoffMs,
        MaxBackoffMs = options.MaxBackoffMs,
        StableConnectionMs = options.StableConnectionMs,
        ConnectTimeoutMs = options.ConnectTimeoutMs,
    };

    public static PolicyEvaluationContext HealthyContext() => new()
    {
        Health = new ExitHealthSnapshot([
            new ExitObservation(NodeId, ExitHealth.Healthy, TimeSpan.FromMilliseconds(5), 1.0),
        ]),
    };

    public static ClientHostOptions CreateOptions(
        PolicyEvaluationContext? context = null,
        TimeSpan? flowEstablishTimeout = null,
        TimeSpan? handshakeTimeout = null,
        Ts1SessionOptions? sessionOptions = null,
        IClientHostDomainResolver? domainResolver = null) => new()
    {
        PolicyContext = context ?? HealthyContext(),
        RuntimeOptions = CreateRuntimeOptions(),
        LegacyRuntimeOptions = CreateLegacyRuntimeOptions(CreateRuntimeOptions(), sessionOptions),
        FlowEstablishTimeout = flowEstablishTimeout ?? TimeSpan.FromSeconds(5),
        RelayPollInterval = TimeSpan.FromMilliseconds(5),
        RelayBufferSize = 4096,
        MaxConnections = 16,
        MaxConnectionsPerSource = 8,
        HandshakeTimeout = handshakeTimeout ?? TimeSpan.FromSeconds(5),
        DomainResolver = domainResolver,
    };

    public static CompiledPolicySnapshot CompilePolicy(TestPolicyKind kind)
    {
        PolicyActionDefinition action = kind switch
        {
            TestPolicyKind.RouteAll => PolicyActionDefinition.Route("route-primary"),
            TestPolicyKind.DirectAll => PolicyActionDefinition.Direct(),
            TestPolicyKind.BlockAll => PolicyActionDefinition.Block(),
            _ => throw new ArgumentOutOfRangeException(nameof(kind)),
        };
        var document = new PolicyDocument
        {
            Id = "clienthost-test-policy",
            Rules = [new PolicyRuleDefinition(PolicyMatcher.MatchAll(), action, "match-all")],
            ExitPools = [new ExitPoolDefinition(PoolId, [new ExitCandidateDefinition(NodeId)])],
            RoutePolicies = [new RoutePolicyDefinition("route-primary", PoolId, ExitSelector.Auto())],
        };
        PolicyCompilationResult compiled = PolicyCompiler.Compile(document);
        Assert.True(compiled.Succeeded, "Policy compilation failed: " + string.Join(" | ", compiled.Diagnostics));
        return compiled.Snapshot!;
    }

    public static async Task<HostBuild> CreateHostAsync(
        TestPolicyKind policyKind = TestPolicyKind.RouteAll, ClientHostOptions? options = null)
    {
        int port = ReserveLoopbackPort();
        ClientHostPlan plan = LoadPlan(port);
        var resolver = new TestOnlySecretResolver();
        ClientHostSecretResult secretResult = await ClientHostSecretLoader.ResolveAsync(plan, resolver);
        Assert.True(secretResult.IsValid, string.Join(" | ", secretResult.Diagnostics));
        ClientHostSecrets secrets = secretResult.GetSecretsOrThrow();
        var factory = new TestOnlyCarrierFactory();
        var gate = new TestOnlyAuthenticationGate();
        CompiledPolicySnapshot policy = CompilePolicy(policyKind);
        ClientHost host = ClientHost.Create(
            plan,
            policy,
            [new ClientHostExit(NodeId, [factory], gate)],
            secrets,
            options ?? CreateOptions());
        return new HostBuild
        {
            Host = host,
            Factory = factory,
            Gate = gate,
            Resolver = resolver,
            Secrets = secrets,
            Plan = plan,
            Port = port,
        };
    }

    public static async Task<bool> WaitUntilAsync(Func<bool> condition, TimeSpan timeout)
    {
        long deadline = Environment.TickCount64 + (long)timeout.TotalMilliseconds;
        while (Environment.TickCount64 < deadline)
        {
            if (condition())
                return true;
            await Task.Delay(10);
        }
        return condition();
    }

    public static void AssertLoopbackPortAvailable(int port)
    {
        var listener = new TcpListener(IPAddress.Loopback, port);
        listener.Start();
        listener.Stop();
    }

    public static string DescribeDiagnostics(IEnumerable<ClientHostDiagnostic> diagnostics) =>
        string.Join(" | ", diagnostics.Select(d => d.ToString()));
}
