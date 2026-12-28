using System.Net;
using TsubasaSharp.Config;

namespace TsubasaSharp.ClientHost;

/// <summary>A safe, caller-facing diagnostic. Messages never contain credential material.</summary>
public sealed record ClientHostDiagnostic(string Code, string Path, string Message)
{
    public override string ToString() => $"{Code} at {Path}: {Message}";
}

/// <summary>Thrown when a validated plan or a resolved secret set cannot be produced.</summary>
public sealed class ClientHostConfigException : Exception
{
    public ClientHostConfigException(IReadOnlyList<ClientHostDiagnostic> diagnostics)
        : base("The client host configuration is invalid: " + string.Join("; ", diagnostics.Select(d => d.ToString())))
    {
        Diagnostics = diagnostics.ToArray();
    }

    public IReadOnlyList<ClientHostDiagnostic> Diagnostics { get; }
}

/// <summary>One mapped node. <see cref="Credential"/> is a reference, never a secret value.</summary>
public sealed class ClientHostNode
{
    public ClientHostNode(string id, string? name, Uri endpoint, string? serverName, SecretReference? credential)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(id);
        ArgumentNullException.ThrowIfNull(endpoint);
        Id = id;
        Name = name;
        Endpoint = endpoint;
        ServerName = serverName;
        Credential = credential;
    }

    public string Id { get; }
    public string? Name { get; }
    public Uri Endpoint { get; }
    public string? ServerName { get; }
    public SecretReference? Credential { get; }

    public override string ToString() => $"client host node {Id}";
}

/// <summary>One configured exit pool, retained as data and enforced when a policy selects an exit.</summary>
public sealed class ClientHostPool
{
    public ClientHostPool(string id, IReadOnlyList<string> members, ExitSelectorKind selector, string? manualNodeId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(id);
        ArgumentNullException.ThrowIfNull(members);
        Id = id;
        Members = members.ToArray();
        Selector = selector;
        ManualNodeId = manualNodeId;
    }

    public string Id { get; }
    public IReadOnlyList<string> Members { get; }
    public ExitSelectorKind Selector { get; }
    public string? ManualNodeId { get; }

    public override string ToString() => $"client host pool {Id}";
}

/// <summary>Host-facing mapping of a validated ClientConfig. It contains no credential values.</summary>
public sealed class ClientHostPlan
{
    public ClientHostPlan(
        IPEndPoint localProxyEndPoint,
        IReadOnlyList<ClientHostNode> nodes,
        IReadOnlyList<ClientHostPool> pools,
        string defaultPoolId,
        IReadOnlyList<string> ruleSetIds,
        IReadOnlyList<ClientPolicyRuleConfig>? rules = null)
    {
        ArgumentNullException.ThrowIfNull(localProxyEndPoint);
        ArgumentNullException.ThrowIfNull(nodes);
        ArgumentNullException.ThrowIfNull(pools);
        ArgumentException.ThrowIfNullOrWhiteSpace(defaultPoolId);
        ArgumentNullException.ThrowIfNull(ruleSetIds);
        LocalProxyEndPoint = localProxyEndPoint;
        Nodes = nodes.ToArray();
        Pools = pools.ToArray();
        DefaultPoolId = defaultPoolId;
        RuleSetIds = ruleSetIds.ToArray();
        Rules = rules is null ? [] : rules.ToArray();
    }

    public IPEndPoint LocalProxyEndPoint { get; }
    public IReadOnlyList<ClientHostNode> Nodes { get; }
    public IReadOnlyList<ClientHostPool> Pools { get; }
    public string DefaultPoolId { get; }
    /// <summary>Names from the document only; rule-set data is owned by the client policy.</summary>
    public IReadOnlyList<string> RuleSetIds { get; }

    /// <summary>Ordered client rules validated and compiled by the CLI policy bridge; empty for default routing.</summary>
    public IReadOnlyList<ClientPolicyRuleConfig> Rules { get; }

    public override string ToString() => $"client host plan ({Nodes.Count} nodes, {Pools.Count} pools)";
}

/// <summary>Result of mapping config to a host plan, with safe diagnostics on failure.</summary>
public sealed class ClientHostConfigResult
{
    private ClientHostConfigResult(ClientHostPlan? plan, IReadOnlyList<ClientHostDiagnostic> diagnostics)
    {
        Plan = plan;
        Diagnostics = diagnostics;
    }

    public ClientHostPlan? Plan { get; }
    public IReadOnlyList<ClientHostDiagnostic> Diagnostics { get; }
    public bool IsValid => Plan is not null;

    public ClientHostPlan GetPlanOrThrow() =>
        Plan ?? throw new ClientHostConfigException(Diagnostics);

    internal static ClientHostConfigResult Success(ClientHostPlan plan) =>
        new(plan, Array.Empty<ClientHostDiagnostic>());

    internal static ClientHostConfigResult Failure(IReadOnlyList<ClientHostDiagnostic> diagnostics) =>
        new(null, diagnostics.ToArray());

    internal static ClientHostConfigResult FromConfigDiagnostics(IReadOnlyList<ConfigDiagnostic> diagnostics) =>
        Failure(diagnostics.Select(d => new ClientHostDiagnostic(d.Code, d.Path, d.Message)).ToArray());
}

/// <summary>
/// Maps a config document that has already been parsed and validated by V1.Config. This class
/// deliberately does not parse JSON. Unsupported runtime features are rejected instead of
/// being accepted and ignored.
/// </summary>
public static class ClientHostConfigLoader
{
    public const string UnsupportedCapabilityCode = "client_host.unsupported_capability";
    public const string MissingCredReferenceCode = "client_host.credential_reference_missing";

    public static ClientHostConfigResult Parse(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        ConfigResult<ClientConfig> parsed = ConfigCodec.ParseClient(json);
        return parsed.IsValid
            ? FromClientConfig(parsed.GetDocumentOrThrow())
            : ClientHostConfigResult.FromConfigDiagnostics(parsed.Diagnostics);
    }

    public static ClientHostConfigResult ParseUtf8(ReadOnlySpan<byte> utf8)
    {
        ConfigResult<ClientConfig> parsed = ConfigCodec.ParseClient(utf8);
        return parsed.IsValid
            ? FromClientConfig(parsed.GetDocumentOrThrow())
            : ClientHostConfigResult.FromConfigDiagnostics(parsed.Diagnostics);
    }

    /// <summary>Reads at most the Config document limit; I/O errors are reported without exception text.</summary>
    public static ClientHostConfigResult LoadFile(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, FileOptions.SequentialScan);
            if (stream.Length > ConfigLimits.MaxDocumentBytes)
                return TooLarge();
            byte[] buffer = new byte[ConfigLimits.MaxDocumentBytes + 1];
            int total = 0;
            while (total < buffer.Length)
            {
                int read = stream.Read(buffer, total, buffer.Length - total);
                if (read == 0)
                    break;
                total += read;
            }
            if (total > ConfigLimits.MaxDocumentBytes)
                return TooLarge();
            return ParseUtf8(buffer.AsSpan(0, total));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException or System.Security.SecurityException)
        {
            return ClientHostConfigResult.Failure([new ClientHostDiagnostic(
                "client_host.config_file_unreadable", "$", "The client configuration file could not be read.")]);
        }
    }

    public static ClientHostConfigResult FromClientConfig(ClientConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        IReadOnlyList<ConfigDiagnostic> validation = ConfigValidator.Validate(config);
        if (validation.Count != 0)
            return ClientHostConfigResult.FromConfigDiagnostics(validation);

        var diagnostics = new List<ClientHostDiagnostic>();
        GateCapabilities(config, diagnostics);
        for (int i = 0; i < config.Nodes.Length; i++)
        {
            if (config.Nodes[i].Credential is null)
            {
                diagnostics.Add(new ClientHostDiagnostic(
                    MissingCredReferenceCode,
                    $"$.nodes[{i}].credential",
                    "Every configured node requires a credential reference for the client host."));
            }
        }

        if (diagnostics.Count != 0)
            return ClientHostConfigResult.Failure(diagnostics);

        IPEndPoint localProxy;
        try
        {
            localProxy = new IPEndPoint(IPAddress.Parse(config.LocalProxy.Bind), config.LocalProxy.Port);
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException or ArgumentOutOfRangeException)
        {
            return ClientHostConfigResult.Failure([new ClientHostDiagnostic(
                "client_host.invalid_local_proxy", "$.localProxy", "The local proxy endpoint is invalid.")]);
        }

        var nodes = new List<ClientHostNode>(config.Nodes.Length);
        for (int i = 0; i < config.Nodes.Length; i++)
        {
            NodeConfig node = config.Nodes[i];
            if (!Uri.TryCreate(node.Endpoint, UriKind.Absolute, out Uri? endpoint))
            {
                diagnostics.Add(new ClientHostDiagnostic(
                    "client_host.invalid_node_endpoint", $"$.nodes[{i}].endpoint", "The node endpoint is not an absolute URI."));
                continue;
            }

            nodes.Add(new ClientHostNode(node.Id, node.Name, endpoint, node.ServerName, node.Credential));
        }

        if (diagnostics.Count != 0)
            return ClientHostConfigResult.Failure(diagnostics);

        var pools = new List<ClientHostPool>(config.Pools.Length);
        foreach (ExitPoolConfig pool in config.Pools)
        {
            pools.Add(new ClientHostPool(pool.Id, pool.Members, pool.Selector, pool.ManualNodeId));
        }

        return ClientHostConfigResult.Success(new ClientHostPlan(
            localProxy, nodes, pools, config.Policy.DefaultPool, config.Policy.RuleSetIds, config.Policy.Rules));
    }

    private static void GateCapabilities(ClientConfig config, List<ClientHostDiagnostic> diagnostics)
    {
        void Unsupported(string path, string message) =>
            diagnostics.Add(new ClientHostDiagnostic(UnsupportedCapabilityCode, path, message));

        if (config.Dns.Mode != DnsMode.System)
            Unsupported("$.dns.mode", "Custom DNS is not implemented by the client host slice.");
        if (config.Dns.Pools.Length != 0)
            Unsupported("$.dns.pools", "DNS pools are not implemented by the client host slice.");
        if (config.Dns.DefaultPool is not null)
            Unsupported("$.dns.defaultPool", "DNS pool selection is not implemented by the client host slice.");
        if (config.Dns.FakeIp.Enabled || config.Dns.FakeIp.Prefixes.Length != 0)
            Unsupported("$.dns.fakeIp", "DNS Fake-IP is not implemented by the client host slice.");
        if (config.Tun.Mode != TunMode.Disabled || config.Tun.IncludeIpv6 || config.Tun.Routes.Length != 0)
            Unsupported("$.tun", "TUN capture is not implemented by the client host slice.");
        if (config.SystemProxy.Enabled)
            Unsupported("$.systemProxy.enabled", "System proxy configuration is not implemented by the client host slice.");
        if (config.LanShare.Enabled)
            Unsupported("$.lanShare.enabled", "LAN sharing is not implemented by the client host slice.");
    }

    private static ClientHostConfigResult TooLarge() =>
        ClientHostConfigResult.Failure([new ClientHostDiagnostic(
            "client_host.config_file_too_large", "$", "The client configuration exceeds the maximum document size.")]);
}
