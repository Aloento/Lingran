using Lingran.Config;
using Lingran.Desktop.Runtime;

namespace Lingran.Desktop.Core.Services;

/// <summary>A non-secret summary of a validated client configuration.</summary>
public sealed record ClientConfigSummary(
    int NodeCount,
    int PoolCount,
    string DefaultPool,
    IReadOnlyList<string> RuleSetIds,
    string LocalProxyBind,
    int LocalProxyPort,
    TunMode TunMode,
    bool TunIncludeIpv6,
    IReadOnlyList<string> TunRoutes,
    DnsMode DnsMode,
    int DnsPoolCount,
    bool FakeIpEnabled,
    IReadOnlyList<string> FakeIpPrefixes,
    bool SystemProxyEnabled,
    bool LanShareEnabled,
    string LanShareBind,
    int LanSharePort,
    LanShareAuthentication LanAuthentication,
    bool LanUnsafeAcknowledged,
    IReadOnlyList<string> LanAllowedSources,
    int LanMaxConnections,
    long? LanMaxBytesPerSecond,
    IReadOnlyList<ClientPoolSummary> Pools)
{
    /// <summary>The configured carrier plan derived from quicStream, with Config defaults and no secret values.</summary>
    public DesktopRuntimeCarrierPlan Carrier { get; init; } = DesktopRuntimeCarrierPlan.From(null);

    /// <summary>Builds a summary from an already validated configuration.</summary>
    public static ClientConfigSummary From(ClientConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        return new ClientConfigSummary(
            NodeCount: config.Nodes.Length,
            PoolCount: config.Pools.Length,
            DefaultPool: config.Policy.DefaultPool,
            RuleSetIds: config.Policy.RuleSetIds.ToArray(),
            LocalProxyBind: config.LocalProxy.Bind,
            LocalProxyPort: config.LocalProxy.Port,
            TunMode: config.Tun.Mode,
            TunIncludeIpv6: config.Tun.IncludeIpv6,
            TunRoutes: config.Tun.Routes.ToArray(),
            DnsMode: config.Dns.Mode,
            DnsPoolCount: config.Dns.Pools.Length,
            FakeIpEnabled: config.Dns.FakeIp.Enabled,
            FakeIpPrefixes: config.Dns.FakeIp.Prefixes.ToArray(),
            SystemProxyEnabled: config.SystemProxy.Enabled,
            LanShareEnabled: config.LanShare.Enabled,
            LanShareBind: config.LanShare.Bind,
            LanSharePort: config.LanShare.Port,
            LanAuthentication: config.LanShare.Authentication,
            LanUnsafeAcknowledged: config.LanShare.AcknowledgeUnauthenticatedRisk,
            LanAllowedSources: config.LanShare.AllowedSources.ToArray(),
            LanMaxConnections: config.LanShare.MaxConnections,
            LanMaxBytesPerSecond: config.LanShare.MaxBytesPerSecond,
            Pools: config.Pools.Select(pool => new ClientPoolSummary(
                pool.Id, pool.Selector, pool.ManualNodeId, pool.Members.ToArray())).ToArray())
        {
            Carrier = DesktopRuntimeCarrierPlan.From(config.QuicStream),
        };
    }
}

/// <summary>One declared exit pool in the validated summary.</summary>
public sealed record ClientPoolSummary(
    string Id,
    ExitSelectorKind Selector,
    string? ManualNodeId,
    IReadOnlyList<string> Members);

/// <summary>The outcome of strict local validation. A rejected document never replaces the workspace summary.</summary>
public sealed record ClientConfigValidation(
    bool IsValid,
    IReadOnlyList<ConfigDiagnostic> Diagnostics,
    ClientConfigSummary? Summary,
    string? RedactedJson)
{
    /// <summary>Creates a rejected outcome.</summary>
    public static ClientConfigValidation Invalid(IReadOnlyList<ConfigDiagnostic> diagnostics) =>
        new(false, diagnostics, null, null);

    /// <summary>Creates a valid outcome with its non-secret summary and redacted document.</summary>
    public static ClientConfigValidation Valid(
        IReadOnlyList<ConfigDiagnostic> diagnostics,
        ClientConfigSummary summary,
        string redactedJson) =>
        new(true, diagnostics, summary, redactedJson);
}

/// <summary>Port for strict local validation of a client configuration document.</summary>
public interface IClientConfigValidationService
{
    /// <summary>Validates a JSON document without applying or persisting it.</summary>
    ClientConfigValidation Validate(string json);
}

/// <summary>Uses the v1 Config codec; performs no I/O and never echoes input values in diagnostics.</summary>
public sealed class ClientConfigValidationService : IClientConfigValidationService
{
    /// <inheritdoc />
    public ClientConfigValidation Validate(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        ConfigResult<ClientConfig> parsed = ConfigCodec.ParseClient(json);
        if (!parsed.IsValid)
        {
            return ClientConfigValidation.Invalid(parsed.Diagnostics.ToArray());
        }

        ClientConfig document = parsed.Document
            ?? throw new InvalidOperationException("A valid parse must contain a document.");
        return ClientConfigValidation.Valid(
            parsed.Diagnostics.ToArray(),
            ClientConfigSummary.From(document),
            ConfigCodec.SerializeRedacted(document));
    }
}
