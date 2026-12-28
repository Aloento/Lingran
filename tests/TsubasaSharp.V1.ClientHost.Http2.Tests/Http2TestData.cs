using System.Net;
using System.Reflection;
using TsubasaSharp.TS1;
using TsubasaSharp.V1.Config;
using TsubasaSharp.V1.HttpLane;
using TsubasaSharp.V1.HttpLane.Hosting;
using TsubasaSharp.V1.Nodes;
using TsubasaSharp.V1.Policy;
using TsubasaSharp.V1.Session;
using ExitSelectorKind = TsubasaSharp.V1.Config.ExitSelectorKind;

namespace TsubasaSharp.V1.ClientHost.Http2.Tests;

internal sealed class ManualTimeProvider(DateTimeOffset utcNow) : TimeProvider
{
    private DateTimeOffset _utcNow = utcNow;

    public override DateTimeOffset GetUtcNow() => _utcNow;

    public void Advance(TimeSpan duration) => _utcNow = _utcNow.Add(duration);
}

internal sealed class OrderedTokenResolver(params string[] tokens) : IClientSecretResolver
{
    private readonly Queue<string> _tokens = new(tokens);

    public int Calls { get; private set; }

    public ValueTask<Secret?> ResolveAsync(SecretReference reference, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Calls++;
        if (_tokens.Count == 0)
            throw new InvalidOperationException("No synthetic credential remains for this resolver.");
        return ValueTask.FromResult<Secret?>(Secret.FromString(_tokens.Dequeue()));
    }
}

internal static class Http2TestData
{
    public const string NodeA = "edge-a";
    public const string NodeB = "edge-b";
    public const string PoolId = "primary";
    public const string PolicyId = "clienthost-http2-test-policy";
    public const string DefaultEndpoint = "https://edge-a.example.com:8443/ts1";
    public const string DefaultServerName = "edge-a.example.com";

    public static string SyntheticToken(int seed = 1)
    {
        Span<byte> bytes = stackalloc byte[32];
        for (int i = 0; i < bytes.Length; i++)
            bytes[i] = (byte)(seed + i);
        return Ts1TokenFormat.Encode(bytes);
    }

    public static SecretReference Reference(string name) =>
        new(SecretReferenceKind.Environment, new SecretValue("synthetic_clienthost_http2_" + name));

    public static ClientHostNode Node(
        string id,
        string endpoint = DefaultEndpoint,
        string? serverName = DefaultServerName,
        SecretReference? credential = null) =>
        Node(id, new Uri(endpoint, UriKind.Absolute), serverName, credential);

    public static ClientHostNode Node(
        string id,
        Uri endpoint,
        string? serverName = null,
        SecretReference? credential = null) =>
        new(id, "Synthetic node", endpoint, serverName, credential ?? Reference(id));

    public static ClientHostPlan Plan(params ClientHostNode[] nodes)
    {
        string[] members = nodes.Select(node => node.Id).ToArray();
        var pool = new ClientHostPool(PoolId, members, ExitSelectorKind.Auto, null);
        return new ClientHostPlan(
            new IPEndPoint(IPAddress.Loopback, 1080), nodes, [pool], PoolId, []);
    }

    public static async Task<ClientHostSecrets> ResolveSecretsAsync(ClientHostPlan plan, params string[] tokens)
    {
        var resolver = new OrderedTokenResolver(tokens);
        ClientHostSecretResult result = await ClientHostSecretLoader.ResolveAsync(plan, resolver);
        Assert.True(result.IsValid, string.Join(" | ", result.Diagnostics));
        Assert.Equal(tokens.Length, resolver.Calls);
        return result.GetSecretsOrThrow();
    }

    public static ClientHostSecrets CreateSecrets(
        params (string NodeId, string Token, DateTimeOffset? ExpiresAt)[] entries)
    {
        ConstructorInfo? ctor = typeof(ClientHostSecrets).GetConstructor(
            BindingFlags.Instance | BindingFlags.NonPublic,
            binder: null,
            [typeof(Dictionary<string, Ts1Credential>)],
            modifiers: null);
        Assert.NotNull(ctor);
        var credentials = new Dictionary<string, Ts1Credential>(StringComparer.Ordinal);
        foreach ((string nodeId, string token, DateTimeOffset? expiresAt) in entries)
        {
            credentials.Add(nodeId, Ts1Credential.FromToken(nodeId, token, expiresAt: expiresAt));
        }
        return (ClientHostSecrets)ctor!.Invoke([credentials]);
    }

    public static HttpLaneClientOptions LaneOptions(HttpLaneCarrierFactory factory)
    {
        FieldInfo? field = typeof(HttpLaneCarrierFactory).GetField(
            "_options", BindingFlags.Instance | BindingFlags.NonPublic);
        Assert.NotNull(field);
        HttpLaneClientOptions? options = field!.GetValue(factory) as HttpLaneClientOptions;
        Assert.NotNull(options);
        return options!;
    }

    public static bool HasCallerHttpClient(HttpLaneCarrierFactory factory)
    {
        FieldInfo? field = typeof(HttpLaneCarrierFactory).GetField(
            "_httpClient", BindingFlags.Instance | BindingFlags.NonPublic);
        Assert.NotNull(field);
        return field!.GetValue(factory) is not null;
    }

    public static CompiledPolicySnapshot CompilePolicy(params string[] nodeIds)
    {
        string[] candidates = nodeIds.Length == 0 ? [NodeA] : nodeIds;
        var document = new PolicyDocument
        {
            Id = PolicyId,
            Rules = [new PolicyRuleDefinition(PolicyMatcher.MatchAll(), PolicyActionDefinition.Route("route-primary"), "match-all")],
            ExitPools = [new ExitPoolDefinition(PoolId, candidates.Select(id => new ExitCandidateDefinition(id)).ToArray())],
            RoutePolicies = [new RoutePolicyDefinition("route-primary", PoolId, ExitSelector.Auto())],
        };
        PolicyCompilationResult compiled = PolicyCompiler.Compile(document);
        Assert.True(compiled.Succeeded, "Policy compilation failed: " + string.Join(" | ", compiled.Diagnostics));
        return compiled.Snapshot!;
    }

    public static Ts1AuthenticationContext AuthenticationContext() =>
        new(Ts1CarrierKind.T1TlsHttp2, 1, 1);
}
