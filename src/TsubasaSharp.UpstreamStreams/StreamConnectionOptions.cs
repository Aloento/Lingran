namespace TsubasaSharp.UpstreamStreams;

/// <summary>
/// Configuration for one upstream stream connection. Local defaults are a 32 MiB stream
/// window, 64 MiB connection window, 32 MiB application send buffer, 1200-byte packets, and
/// 4096 streams. These are local policy and are negotiated on the wire through MAXDATA/WINDOWS;
/// they do not advertise a new capability. Buffers grow on demand rather than preallocating
/// the whole window per stream.
/// </summary>
public sealed class StreamConnectionOptions
{
    public bool IsClient { get; init; } = true;
    public ulong StreamWindow { get; init; } = StreamProtocol.DefaultStreamWindow;
    public ulong ConnectionWindow { get; init; } = StreamProtocol.DefaultConnectionWindow;
    public int MaxPacketSize { get; init; } = StreamProtocol.DefaultMaxPacketSize;
    public int MaxStreams { get; init; } = StreamProtocol.DefaultMaxStreams;
    public int SendBuffer { get; init; } = StreamProtocol.DefaultSendBuffer;
    public int RetransmitMilliseconds { get; init; } = 200;

    /// <summary>
    /// Proactively repair closed or quiet stripes from the measured loss rate. Disabling this
    /// keeps report-driven repairs only. The default matches the latest stream layer.
    /// </summary>
    public bool TailRepairEnabled { get; init; } = true;

    /// <summary>
    /// Compatibility switch for the old timer-driven resend path. New connections rely on
    /// FEC repairs and receiver reports instead; enabling this restores retransmission on Tick.
    /// </summary>
    public bool LegacyRetransmitEnabled { get; init; }

    /// <summary>Testing and diagnostics hook: use two-half FEC coding from the first stripe.</summary>
    internal bool ForceHalfRepairs { get; init; }

    /// <summary>
    /// True when the peer negotiated Cap312 and reads the latest compact stream-layer forms:
    /// LAST/MEMBER tails, LREPAIR, brief member/repair forms, and WAYS trail reports.
    /// The caller derives this from the session's negotiated capabilities; it is not advertised here.
    /// </summary>
    public bool Reads312 { get; init; }

    /// <summary>
    /// True when the peer reads the Cap310 report extensions: TALLY may name more than 32
    /// stripes when there is room, and AGAIN follows each TALLY. Cap312 implies this.
    /// The caller derives this from the session's negotiated capabilities.
    /// </summary>
    public bool Reads310 { get; init; }

    /// <summary>Optional monotonic millisecond clock (defaults to Environment.TickCount64); used by Tick to age unacknowledged packets.</summary>
    public Func<long>? NowMilliseconds { get; init; }

    /// <summary>
    /// Optional send scheduler supplied for this connection. The default is a bounded latency-first
    /// scheduler. Do not share a scheduler instance between connections if their path ids are unrelated.
    /// </summary>
    public IStreamSendScheduler? SendScheduler { get; init; }

    /// <summary>
    /// Optional provider of the routes currently offered to the connection. It is read at each
    /// send/tick turn and may return an empty list during an outage. Each id is in 0..15 and
    /// unique within a snapshot. When unset, the constructor send callback is path 0.
    /// </summary>
    public Func<IReadOnlyList<StreamPathEndpoint>>? PathProvider { get; init; }

    /// <summary>
    /// Optional CapDatagramPacket sender. When enabled, stream datagrams go directly to this
    /// callback as outer application data rather than into the stream layer's DATAGRAM frames.
    /// </summary>
    public Action<ulong, ReadOnlyMemory<byte>>? PacketDatagramSender { get; init; }

    /// <summary>
    /// Optional runtime gate for PacketDatagramSender. Negotiation may complete after this connection
    /// is constructed, so the caller can consult its current session capabilities on each send.
    /// When unset, a supplied sender is enabled.
    /// </summary>
    public Func<bool>? PacketDatagramEnabled { get; init; }

    /// <summary>Largest datagram accepted when PacketDatagramSender is enabled (defaults to the IPv4 UDP payload limit).</summary>
    public int PacketDatagramMaxSize { get; init; } = 65507;

    /// <summary>Maximum alternative paths that may carry a COPY of a short-lived numbered packet. Zero disables copying.</summary>
    public int MaxPacketCopies { get; init; } = 2;

    /// <summary>Previously captured adaptive path roles and restart rates for resuming a path set.</summary>
    public StreamPathMemory? PathMemory { get; init; }

    /// <summary>Tuning for adaptive main-path selection, trials, shared-line yield, and restart learning.</summary>
    public AdaptivePathPolicyOptions? AdaptivePathPolicy { get; init; }

    /// <summary>
    /// Optional asynchronous batch transport. When set, built stream packets are grouped by path
    /// and handed to this sender; the default remains the synchronous per-packet send callback.
    /// </summary>
    public IStreamPacketBatchSender? BatchSender { get; init; }

    /// <summary>Maximum handed batches awaiting asynchronous completion; further handoffs wait for a slot.</summary>
    public int MaximumInFlightBatches { get; init; } = 3;

    internal void Validate()
    {
        if (StreamWindow == 0) throw new ArgumentOutOfRangeException(nameof(StreamWindow), "the stream window must be positive");
        if (ConnectionWindow == 0) throw new ArgumentOutOfRangeException(nameof(ConnectionWindow), "the connection window must be positive");
        if (MaxPacketSize < 128 || MaxPacketSize > ushort.MaxValue)
            throw new ArgumentOutOfRangeException(nameof(MaxPacketSize), "packet size must be in 128..65535");
        if (MaxStreams < 1) throw new ArgumentOutOfRangeException(nameof(MaxStreams), "at least one stream must be allowed");
        if (SendBuffer < 1) throw new ArgumentOutOfRangeException(nameof(SendBuffer), "the send buffer must be positive");
        if (RetransmitMilliseconds < 1) throw new ArgumentOutOfRangeException(nameof(RetransmitMilliseconds), "the retransmit interval must be positive");
        if (MaxPacketCopies < 0) throw new ArgumentOutOfRangeException(nameof(MaxPacketCopies), "the packet copy limit cannot be negative");
        if (MaximumInFlightBatches < 1)
            throw new ArgumentOutOfRangeException(nameof(MaximumInFlightBatches), "at least one batch must be allowed in flight");
        if (PacketDatagramMaxSize < 1 || PacketDatagramMaxSize > ushort.MaxValue)
            throw new ArgumentOutOfRangeException(nameof(PacketDatagramMaxSize), "packet datagram size must be in 1..65535");
    }
}
