namespace TsubasaSharp.Telemetry.Report;

/// <summary>One path of a session at one look, as the link's account reports it.</summary>
public readonly record struct PathSample
{
    /// <summary>Path identifier within the session (only the low eight bits participate).</summary>
    public byte Id { get; init; }

    /// <summary>Whether the path carries this end's traffic.</summary>
    public bool Active { get; init; }

    /// <summary>Whether the path also carries the peer's traffic.</summary>
    public bool CarriesIn { get; init; }

    /// <summary>The path's own round trip, without this end's queue on it.</summary>
    public TimeSpan MinRtt { get; init; }

    /// <summary>Smoothed round-trip time measured on the path.</summary>
    public TimeSpan Srtt { get; init; }

    /// <summary>Round-trip time variation measured on the path.</summary>
    public TimeSpan RttVar { get; init; }

    /// <summary>This end's own queue on the way out, by the last report.</summary>
    public TimeSpan Queue { get; init; }

    /// <summary>Bytes a second: measured with the path full when <see cref="Pressed"/>, else the most seen carried.</summary>
    public double Rate { get; init; }

    /// <summary>Whether the rate was measured while the path was full.</summary>
    public bool Pressed { get; init; }

    /// <summary>Loss of what this end sent on the path before repair, when <see cref="OutKnown"/>.</summary>
    public double LossOut { get; init; }

    /// <summary>Whether the outgoing loss is known for this sample.</summary>
    public bool OutKnown { get; init; }

    /// <summary>Loss of what the peer sent on the path before repair, when <see cref="InKnown"/>.</summary>
    public double LossIn { get; init; }

    /// <summary>Whether the incoming loss is known for this sample.</summary>
    public bool InKnown { get; init; }

    /// <summary>Bytes received on the path, in all.</summary>
    public ulong Came { get; init; }

    /// <summary>Bytes of this end's that the peer counted on the path, in all.</summary>
    public ulong Went { get; init; }
}

/// <summary>The session at one look.</summary>
public readonly record struct ReportSample
{
    /// <summary>When the look was taken.</summary>
    public DateTimeOffset At { get; init; }

    /// <summary>The paths observed at this look; may be empty.</summary>
    public IReadOnlyList<PathSample>? Paths { get; init; }

    /// <summary>Whether every way to the peer asked and got no answer: nothing gets through.</summary>
    public bool Silent { get; init; }

    /// <summary>Datagrams the peer has sent, in all; streams resend what they lose and are not counted.</summary>
    public ulong Sent { get; init; }

    /// <summary>Of those datagrams, how many reached this end.</summary>
    public ulong Delivered { get; init; }

    /// <summary>Of those that reached this end, how many repair rebuilt.</summary>
    public ulong Recovered { get; init; }

    /// <summary>The current drop window.</summary>
    public WindowRange Window { get; init; }
}

/// <summary>One chain segment's measured quality at one look (hop 0 is the client's own segment).</summary>
public readonly record struct HopSample
{
    /// <summary>Zero-based chain position.</summary>
    public int Hop { get; init; }

    /// <summary>Minimum round trip seen on the segment.</summary>
    public TimeSpan MinRtt { get; init; }

    /// <summary>Loss ratio in 0..1 seen on the segment.</summary>
    public double Loss { get; init; }

    /// <summary>Bottleneck bandwidth in bytes per second seen on the segment.</summary>
    public double BottleneckBytesPerSecond { get; init; }

    /// <summary>The wire window the segment shapes to.</summary>
    public WindowRange Window { get; init; }
}
