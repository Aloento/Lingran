using TsubasaSharp.V1.Auth;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.ServerHost;

/// <summary>Application exit for one authenticated HTTP/3 TS1 carrier and its runtime session.</summary>
public delegate ValueTask ServerHostH3SessionHandler(
    Ts1Session session, ServerHostH3LaneContext lane, CancellationToken cancellationToken);

/// <summary>Identity and carrier facts already verified by the local HTTP/3 sidecar and .NET introspection.</summary>
public sealed record ServerHostH3LaneContext(string LaneId, string Subject, string TokenId, int MaxDatagramPayload);

/// <summary>Explicit settings for the optional Go quic-go HTTP/3 listener. All fields except defaults are required.</summary>
public sealed class ServerHostH3Options
{
    /// <summary>Absolute path to the externally built h3-edge executable. Never accepts a command line or shell fragment.</summary>
    public string EdgeExecutablePath { get; init; } = string.Empty;
    /// <summary>Exact id of one configured public HTTPS listener whose certificate and bind address are reused.</summary>
    public string ListenerId { get; init; } = string.Empty;
    /// <summary>UDP port. Zero reuses the bound TCP port of ListenerId; nonzero selects a distinct fixed UDP port.</summary>
    public int Port { get; init; }
    /// <summary>Application handler for each admitted TS1 session. Required for a live listener.</summary>
    public ServerHostH3SessionHandler? Handler { get; init; }
    /// <summary>Caller-owned token store shared by the sidecar introspection endpoint. Required; never disposed here.</summary>
    public IBearerTokenStore? BearerTokenStore { get; init; }
    public int MaxConnections { get; init; } = 64;
    public int MaxConcurrentLanes { get; init; } = 32;
    public int MaxDatagramPayload { get; init; } = 1200;
    public TimeSpan RevalidateInterval { get; init; } = TimeSpan.FromSeconds(1);
}