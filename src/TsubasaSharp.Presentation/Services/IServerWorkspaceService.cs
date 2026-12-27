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
}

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
    Task StopAsync(CancellationToken cancellationToken = default);
    ServerWorkspaceSnapshot Snapshot { get; }
    event EventHandler? Changed;
}
