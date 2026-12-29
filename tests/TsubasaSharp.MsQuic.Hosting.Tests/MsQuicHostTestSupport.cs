using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using TsubasaSharp.ClientHost;
using TsubasaSharp.Config;
using TsubasaSharp.Nodes;
using TsubasaSharp.Policy;
using TsubasaSharp.Session;
using TsubasaSharp.TS1;
using ExitSelectorKind = TsubasaSharp.Config.ExitSelectorKind;

namespace TsubasaSharp.MsQuic.Hosting.Tests;

[AttributeUsage(AttributeTargets.Method)]
internal sealed class MsQuicHostFactAttribute : FactAttribute
{
    public const string EnableEnvironmentVariable = "TSUBASHARP_MSQUIC_INTEGRATION";

    public MsQuicHostFactAttribute()
    {
        if (!string.Equals(Environment.GetEnvironmentVariable(EnableEnvironmentVariable), "1", StringComparison.Ordinal))
        {
            Skip = "Native MsQuic host loopback test. Set " + EnableEnvironmentVariable +
                   "=1 and build with -p:MsQuicNativeDll=<path-to-MsQuic-2.6.5-msquic.dll> to run.";
        }
    }
}

[CollectionDefinition("Direct MsQuic host loopback", DisableParallelization = true)]
public sealed class MsQuicHostCollection
{
    public const string Name = "Direct MsQuic host loopback";
}

/// <summary>Synthetic test CA and leaf certificate generated in-memory per run. Not a production trust anchor.</summary>
internal sealed class SyntheticCertFixture : IDisposable
{
    public required X509Certificate2 Root { get; init; }
    public required X509Certificate2 Leaf { get; init; }
    public required string Hostname { get; init; }
    public required string LeafSha256 { get; init; }

    public static SyntheticCertFixture Create(string hostname = "localhost")
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootReq = new CertificateRequest("CN=Direct MsQuic Hosting Synthetic Root", rootKey, HashAlgorithmName.SHA256);
        rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
        rootReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootReq.PublicKey, false));
        using X509Certificate2 rootWithKey = rootReq.CreateSelfSigned(now.AddDays(-1), now.AddDays(14));
        X509Certificate2 rootPublic = X509CertificateLoader.LoadCertificate(rootWithKey.Export(X509ContentType.Cert));

        using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafReq = new CertificateRequest("CN=" + hostname, leafKey, HashAlgorithmName.SHA256);
        leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(hostname);
        leafReq.CertificateExtensions.Add(san.Build());
        leafReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
        leafReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(leafReq.PublicKey, false));
        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        using X509Certificate2 leafPublic = leafReq.Create(rootWithKey, now.AddMinutes(-5), now.AddDays(2), serial);
        using X509Certificate2 leafWithKeyRaw = leafPublic.CopyWithPrivateKey(leafKey);
        byte[] pfx = leafWithKeyRaw.Export(X509ContentType.Pkcs12);
        X509Certificate2 leaf = X509CertificateLoader.LoadPkcs12(pfx, password: null, X509KeyStorageFlags.Exportable);
        CryptographicOperations.ZeroMemory(pfx);
        return new SyntheticCertFixture
        {
            Root = rootPublic,
            Leaf = leaf,
            Hostname = hostname,
            LeafSha256 = Convert.ToHexString(SHA256.HashData(leaf.RawData)),
        };
    }

    public void Dispose()
    {
        Leaf.Dispose();
        Root.Dispose();
    }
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

internal static class MsQuicHostTestData
{
    public const string NodeA = "edge-a";
    public const string NodeB = "edge-b";
    public const string PoolId = "primary";
    public const string PolicyId = "clienthost-msquic-host-test-policy";

    public static string SyntheticToken(int seed = 1)
    {
        Span<byte> bytes = stackalloc byte[32];
        for (int i = 0; i < bytes.Length; i++) bytes[i] = (byte)(seed + i);
        return Ts1TokenFormat.Encode(bytes);
    }

    public static SecretReference Reference(string name) =>
        new(SecretReferenceKind.Environment, new SecretValue("synthetic_clienthost_msquic_host_" + name));

    public static ClientHostNode Node(string id, Uri endpoint, string? serverName = null) =>
        new(id, "Synthetic direct node", endpoint, serverName ?? "edge.invalid", Reference(id));

    public static ClientHostPlan Plan(params ClientHostNode[] nodes)
    {
        string[] members = nodes.Select(node => node.Id).ToArray();
        var pool = new ClientHostPool(PoolId, members, ExitSelectorKind.Auto, null);
        return new ClientHostPlan(new IPEndPoint(IPAddress.Loopback, 1080), nodes, [pool], PoolId, []);
    }

    public static async Task<ClientHostSecrets> ResolveSecretsAsync(ClientHostPlan plan, params string[] tokens)
    {
        var resolver = new OrderedTokenResolver(tokens);
        ClientHostSecretResult result = await ClientHostSecretLoader.ResolveAsync(plan, resolver);
        Assert.True(result.IsValid, string.Join(" | ", result.Diagnostics));
        Assert.Equal(tokens.Length, resolver.Calls);
        return result.GetSecretsOrThrow();
    }

    public static ClientHostSecrets CreateSecrets(params (string NodeId, string Token, DateTimeOffset? ExpiresAt)[] entries)
    {
        ConstructorInfo? ctor = typeof(ClientHostSecrets).GetConstructor(
            BindingFlags.Instance | BindingFlags.NonPublic, binder: null,
            [typeof(Dictionary<string, Ts1Credential>)], modifiers: null);
        Assert.NotNull(ctor);
        var credentials = new Dictionary<string, Ts1Credential>(StringComparer.Ordinal);
        foreach ((string nodeId, string token, DateTimeOffset? expiresAt) in entries)
            credentials.Add(nodeId, Ts1Credential.FromToken(nodeId, token, expiresAt: expiresAt));
        return (ClientHostSecrets)ctor!.Invoke([credentials]);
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

    public static PolicyEvaluationContext HealthyContext() => new()
    {
        Health = new ExitHealthSnapshot([
            new ExitObservation(NodeA, ExitHealth.Healthy, TimeSpan.FromMilliseconds(5), 1.0),
        ]),
    };

    public static ClientHostOptions ClientHostOptions() => new()
    {
        PolicyContext = HealthyContext(),
        RuntimeOptions = new ClientRuntimeOptions
        {
            TickIntervalMs = 10,
            NoProgressTimeoutMs = 60_000,
            ConnectTimeoutMs = 5_000,
            InitialBackoffMs = 100,
            MaxBackoffMs = 400,
            MaxConnectRounds = 3,
            StableConnectionMs = 600_000,
        },
        LegacyRuntimeOptions = new Ts1SessionRuntimeOptions
        {
            TickIntervalMs = 10,
            NoProgressTimeoutMs = 60_000,
            ConnectTimeoutMs = 5_000,
            InitialBackoffMs = 100,
            MaxBackoffMs = 400,
            MaxConnectRounds = 3,
            StableConnectionMs = 600_000,
            SessionOptions = new Ts1SessionOptions { PingIdleMs = 600_000, PingTimeoutMs = 600_000 },
        },
        FlowEstablishTimeout = TimeSpan.FromSeconds(10),
        RelayPollInterval = TimeSpan.FromMilliseconds(5),
        RelayBufferSize = 4096,
        MaxConnections = 16,
        MaxConnectionsPerSource = 8,
        HandshakeTimeout = TimeSpan.FromSeconds(15),
    };

    public static Ts1AuthenticationContext AuthenticationContext() => new(Ts1CarrierKind.QuicNative, 1, 1);

    public static ServerConfig ServerConfig(string pfxPath, string hostname)
    {
        var document = new JsonObject
        {
            ["version"] = 1,
            ["domains"] = new JsonArray { hostname },
            ["listeners"] = new JsonArray
            {
                new JsonObject { ["id"] = "primary", ["bind"] = "127.0.0.1", ["port"] = 18443 },
            },
            ["certificate"] = new JsonObject
            {
                ["kind"] = "manualPfx",
                ["file"] = new JsonObject { ["path"] = pfxPath },
            },
            ["cover"] = new JsonObject
            {
                ["mode"] = "welcome",
                ["welcome"] = new JsonObject { ["brandName"] = "Direct MsQuic Host Test" },
            },
        };
        ConfigResult<ServerConfig> result = ConfigCodec.ParseServer(document.ToJsonString());
        Assert.True(result.IsValid, string.Join(" | ", result.Diagnostics.Select(static d => d.ToString())));
        return result.GetDocumentOrThrow();
    }

    public static async Task<bool> WaitUntilAsync(Func<bool> condition, TimeSpan timeout)
    {
        long deadline = Environment.TickCount64 + (long)timeout.TotalMilliseconds;
        while (Environment.TickCount64 < deadline)
        {
            if (condition()) return true;
            await Task.Delay(10);
        }
        return condition();
    }

    public static int ReserveLoopbackPort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try { return ((IPEndPoint)listener.LocalEndpoint).Port; }
        finally { listener.Stop(); }
    }
}