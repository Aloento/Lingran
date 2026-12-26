using TsubasaSharp.RelayPaths;

namespace TsubasaSharp.RelayRuntime;

public enum RelayRuntimeRole
{
    Client,
    Relay,
    Server,
}

/// <summary>
/// Policy and identity for one latest relay session. Keys never live here; the caller installs
/// them on the session cipher through <see cref='RelayPathSession.InstallKeys'/>.
/// </summary>
public sealed class RelayRuntimeOptions
{
    /// <summary>Non-zero session id authenticated by every wire datagram.</summary>
    public required uint SessionId { get; init; }

    public RelayRuntimeRole Role { get; init; } = RelayRuntimeRole.Client;

    /// <summary>Handshake round trip used by declaration retell backoff before an ack is measured.</summary>
    public TimeSpan HandshakeRtt { get; init; } = TimeSpan.FromMilliseconds(50);

    /// <summary>Largest complete sealed datagram this endpoint may send.</summary>
    public int MaxDatagramBytes { get; init; } = 1200;

    /// <summary>Selects the 8-byte short data header on this link instead of the 12-byte long header.</summary>
    public bool ShortHeaders { get; init; }

    /// <summary>Trade every path as dead after this long without authenticated inbound progress, once it has been used or probed.</summary>
    public TimeSpan PathDeadAfter { get; init; } = TimeSpan.FromSeconds(6);

    /// <summary>Interval between path keepalive/report questions (including for dead paths).</summary>
    public TimeSpan ProbeEvery { get; init; } = TimeSpan.FromSeconds(1);

    /// <summary>When set, enables periodic reports at this interval through the Every declaration.</summary>
    public TimeSpan? ReportInterval { get; init; }

    /// <summary>Send periodic keepalive/report questions on idle or dead paths from Tick.</summary>
    public bool ProbeIdlePaths { get; init; } = true;

    /// <summary>Answer an authenticated frame's WantReport flag immediately with a report on that path.</summary>
    public bool AnswerWantReport { get; init; } = true;

    /// <summary>Initial most paths carrying ordinary traffic (zero means no local limit).</summary>
    public int ActivePathLimit { get; init; }

    /// <summary>Learn new path endpoints from authenticated newer packets. Servers normally enable this; clients retain configured routes.</summary>
    public bool? LearnRemoteRoutes { get; init; }

    /// <summary>Connection token placed in full STREAM frames.</summary>
    public uint StreamToken { get; init; }

    /// <summary>Use the Cap312 short STREAM body (0x13, token u8, packet) for sends when the token fits one byte.</summary>
    public bool UseShortStreamFrames { get; init; }

    internal bool LearnsRemoteRoutes => LearnRemoteRoutes ?? Role != RelayRuntimeRole.Client;
}
