using TsubasaSharp.RelayPaths;

namespace TsubasaSharp.RelayRuntime;

public enum RelayReceiveError
{
    None,
    ShortPacket,
    WrongSession,
    InvalidPath,
    KeyUnavailable,
    AuthenticationFailed,
    ReplayDuplicate,
    ReplayTooOld,
    MalformedFrame,
}

/// <summary>Outcome for one incoming sealed relay datagram. Rejected results have no path/control side effects.</summary>
public sealed class RelayReceiveResult
{
    public RelayReceiveError Error { get; internal set; }
    public bool Accepted => Error == RelayReceiveError.None;
    public OpenedRelayPacket? Packet { get; internal set; }
    public DecodedRelayFrame? Frame { get; internal set; }
    public int Path { get; internal set; }
    public RelayPathUpdate PathUpdate { get; internal set; }
    public bool WantsReport { get; internal set; }
    public byte[]? StreamPayload { get; internal set; }
    public uint StreamToken { get; internal set; }
    public bool StreamIsShort { get; internal set; }
    public bool Fresh { get; internal set; }
    public bool Repeat { get; internal set; }
    public bool ReplySent { get; internal set; }
    public List<RelayControlEvent> ControlEvents { get; } = [];
    public List<RelayRuntimeEvent> Events { get; } = [];
}

public sealed class RelayTickResult
{
    public List<RelayRuntimeEvent> Events { get; } = [];
    public int DatagramsSent { get; internal set; }
}

/// <summary>Immutable view of one path's runtime liveness, routes, sends and latest peer report.</summary>
public sealed record RelayPathRuntimeSnapshot(
    int Path,
    RelayEndpoint? Local,
    RelayEndpoint? Remote,
    int SourceSocket,
    bool HasRoute,
    bool IsDead,
    bool HasAuthenticated,
    TimeSpan? LastAuthenticatedAt,
    TimeSpan? LastTransmittedAt,
    TimeSpan? LastPeerReportAt,
    RelayPathMovement LastMovement,
    ulong SentPackets,
    ulong SentBytes,
    PathReport? PeerReport,
    RelayPathSnapshot Receive);
