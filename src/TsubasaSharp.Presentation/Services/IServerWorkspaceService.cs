using TsubasaSharp.Client.Core;

namespace TsubasaSharp.Presentation;

/// <summary>Lifecycle of the local server process managed by the desktop workspace.</summary>
public enum ServerProcessState
{
    Stopped,
    Starting,
    Running,
    Failed,
}

/// <summary>One captured stdout/stderr line from the local server process.</summary>
public sealed record ServerLogEntry(long Sequence, string Source, string Text);

/// <summary>An editor snapshot of a v6 server configuration. Values stay textual so validation can report field errors.</summary>
public sealed record ServerConfigDraft
{
    public required string Name { get; init; }
    public required bool UseSharedPassword { get; init; }
    public required string Password { get; init; }
    public required string AdvertiseHost { get; init; }
    public required string AdvertisePort { get; init; }
    public required string ListenHost { get; init; }
    public required string ListenPort { get; init; }
    public required string ListenPortEnd { get; init; }
    public required string Transport { get; init; }
    public required bool Streams { get; init; }
    public required string FecGeneration { get; init; }
    public required string FecRepairs { get; init; }
    public required bool Harq { get; init; }
    public required bool Reorder { get; init; }
    /// <summary>Linux nftables anti-flood opt-out; preserved as an optional value on older configs.</summary>
    public bool Firewall { get; init; } = true;
    /// <summary>Shared transport tuning; null is the legacy default object.</summary>
    public TuningOptions? Tuning { get; init; }
    public required IReadOnlyList<ServerPeerDraft> Peers { get; init; }
    public required ServerGatewayDraft Gateway { get; init; }
}

public sealed record ServerPeerDraft
{
    public required string Name { get; init; }
    public required string Password { get; init; }
    public required IReadOnlyList<string> AllowedClientPrefixes { get; init; }
}

public sealed record ServerGatewayDraft
{
    public required IReadOnlyList<string> AllowedNetworks { get; init; }
    public required IReadOnlyList<string> ClientNetworks { get; init; }
    public required IReadOnlyList<string> LocalAddresses { get; init; }
    public required IReadOnlyList<string> DnsUpstream { get; init; }
    public required string MaxPacketBytes { get; init; }
    public required string MaxSessions { get; init; }
    public required string MaxDeclaredPrefixesPerClient { get; init; }
    public required bool EnableIpv6 { get; init; }
    public required bool ClientToClient { get; init; }
    /// <summary>Saved gateway backend: userspace, kernel or auto.</summary>
    public string Mode { get; init; } = "userspace";
    /// <summary>Linux kernel gateway settings, also preserved while userspace is selected.</summary>
    public ServerGatewayKernelDraft Kernel { get; init; } = new();
}

/// <summary>Textual editor snapshot of the Linux kernel gateway settings.</summary>
public sealed record ServerGatewayKernelDraft
{
    public string InterfaceName { get; init; } = "tsubasa0";
    public string RouteTable { get; init; } = "65000";
    public string RulePriority { get; init; } = "100";
    public string JournalPath { get; init; } = "/var/lib/tsubasa-sharp/kernel-gateway.journal.json";
    public bool UdpFullCone { get; init; }
}

/// <summary>Runtime-only serve overrides. Inherit leaves the saved configuration or CLI default in effect.</summary>
public sealed record ServerRunOverrides
{
    public bool? CongestionControl { get; init; }
    public bool? Firewall { get; init; }
    public bool? TailRepair { get; init; }
    public ServerGatewayModeOverride GatewayMode { get; init; }
    public string? MaxRate { get; init; }
    public string? ControlAddress { get; init; }
    public static ServerRunOverrides Default { get; } = new();
}

public enum ServerGatewayModeOverride
{
    Inherit,
    Userspace,
    Kernel,
    Auto,
}

/// <summary>Captured output and outcome of a non-mutating serve --check preflight.</summary>
public sealed record ServerReadinessResult(bool Passed, int? ExitCode, string Output);

/// <summary>Real state and bounded log tail of the local server process.</summary>
public sealed record ServerWorkspaceSnapshot
{
    public required ServerProcessState State { get; init; }
    public string? ConfigPath { get; init; }
    public string? Message { get; init; }
    public int? ExitCode { get; init; }
    public required IReadOnlyList<ServerLogEntry> Logs { get; init; }
}

/// <summary>
/// Desktop-provided server configuration and process service. Implementations delegate validation
/// and persistence to the CLI's v6 server configuration and run the real <c>serve</c> command.
/// </summary>
public interface IServerWorkspaceService : IDisposable
{
    ServerConfigDraft CreateDefault();
    ServerConfigDraft Load(string path);
    void Validate(ServerConfigDraft draft);
    void Save(string path, ServerConfigDraft draft, bool overwrite);
    Task StartAsync(string configPath, CancellationToken cancellationToken = default);
    Task StartAsync(string configPath, ServerRunOverrides overrides, CancellationToken cancellationToken = default);
    Task<ServerReadinessResult> CheckReadinessAsync(string configPath, ServerRunOverrides overrides, CancellationToken cancellationToken = default);
    Task StopAsync(CancellationToken cancellationToken = default);
    ServerWorkspaceSnapshot Snapshot { get; }
    event EventHandler? Changed;
}
