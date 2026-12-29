using TsubasaSharp.TS1.Wire;

namespace TsubasaSharp.TS1;

/// <summary>
/// Tunable TS1 session policy. The hard wire limits in <see cref="Ts1Limits"/> can never be exceeded.
/// Defaults keep the 32 MiB reliable-flow window and matching send budgets inside the session
/// 32 MiB send / 64 MiB receive ceilings. They are admission budgets, not eager allocations.
/// Receive budgets charge retained payload and repair bytes plus deterministic metadata weights.
/// Repair admission projects cumulative decoder allocations (including row padding growth,
/// seeded sources, solution arrays and decoded insertions) before mutation. These weights
/// are conservative accounting units, not an exact CLR heap measurement.
/// </summary>
public sealed record Ts1SessionOptions
{
    internal const int DefaultReliableWindowBytes = 32 * 1024 * 1024;
    // One extra unit covers the full byte window at the maximum 1200-byte symbol size.
    internal const int DefaultReliableWindowUnits = (DefaultReliableWindowBytes + 1199) / 1200;

    /// <summary>Initiator allocates even flow_id values, responder odd ones (spec §6.1).</summary>
    public bool IsInitiator { get; init; } = true;

    /// <summary>Advertised receive parameters for reliable flows; null selects a size derived from MPS.</summary>
    public FlowReceiveParameters? ReliableReceiveParameters { get; init; }

    /// <summary>Advertised receive parameters for unreliable-message flows; null selects 64 KiB / 2000 ms.</summary>
    public FlowReceiveParameters? UnreliableReceiveParameters { get; init; }

    public byte DefaultPriority { get; init; } = 4;

    public int MaxLiveFlows { get; init; } = 1024;
    public int MaxPendingAccepts { get; init; } = 64;
    public int MaxTombstones { get; init; } = 1024;
    /// <summary>Hard bound on session-level records waiting to be sent (spec §9.3 placeholder 256).</summary>
    public int MaxPendingControlRecords { get; init; } = 256;
    /// <summary>Hard bound on queued control records per flow, including coalesced retransmissions and reports.</summary>
    public int MaxPendingFlowControlRecords { get; init; } = 8;
    public int MaxUnreliableAssembliesPerFlow { get; init; } = 64;
    public int MaxUnreliableMessageHistory { get; init; } = 1024;
    public int MaxUnreliableTxQueueMessages { get; init; } = 256;
    public int MaxUnreliableRxQueueMessages { get; init; } = 256;

    /// <summary>Session-wide admitted-but-unacknowledged outbound bytes; the default bounds one full reliable flow window.</summary>
    public long SessionSendBufferBytes { get; init; } = 32L * 1024 * 1024;
    /// <summary>Per-flow admitted-but-unacknowledged bytes. Buffers grow only as data is accepted, never from this budget up front.</summary>
    public long FlowSendBufferBytes { get; init; } = DefaultReliableWindowBytes;
    /// <summary>Per-flow outbound unit cap matching the default window at 1200-byte symbols; bounds metadata for tiny units.</summary>
    public int FlowSendBufferUnits { get; init; } = DefaultReliableWindowUnits;
    /// <summary>
    /// Session-wide receive-budget ceiling shared by retained payload, pending repair bytes, and
    /// deterministic metadata charges for known lengths, reordered units and repair state.
    /// The default covers two full 32 MiB flow windows.
    /// </summary>
    public long SessionReceiveBufferBytes { get; init; } = 64L * 1024 * 1024;
    /// <summary>Per-flow repair ceiling shared by retained repair bytes and decoder/equation metadata charges.</summary>
    public long FlowRepairBufferBytes { get; init; } = 4L * 1024 * 1024;
    public long MaxUnreliableAssemblyBytesPerFlow { get; init; } = 1024 * 1024;
    public long MaxUnreliableAssemblyBytesPerSession { get; init; } = 8L * 1024 * 1024;
    public long MaxUnreliableTxQueueBytes { get; init; } = 1024 * 1024;
    public long MaxUnreliableRxQueueBytes { get; init; } = 4L * 1024 * 1024;

    public int OpenTimeoutMs { get; init; } = 5000;
    public int OpenInitialRtoMs { get; init; } = 250;
    public int OpenMaxRetransmits { get; init; } = 4;
    public int AcceptTimeoutMs { get; init; } = 5000;
    public int AcceptInitialRtoMs { get; init; } = 250;
    public int AcceptMaxRetransmits { get; init; } = 4;
    public int FinishTimeoutMs { get; init; } = 30000;
    public int FinishInitialRtoMs { get; init; } = 250;
    public int FinishMaxRetransmits { get; init; } = 8;
    /// <summary>0 disables the optional data-activity idle timer; when enabled it must be at least 120 s.</summary>
    public int FlowIdleTimeoutMs { get; init; } = 0;
    public int DrainTimeoutMs { get; init; } = 30000;
    /// <summary>0 disables the optional session idle timer; PING liveness remains active.</summary>
    public int SessionIdleTimeoutMs { get; init; } = 0;
    public int ReportIntervalMs { get; init; } = 50;
    public int TombstoneLifetimeMs { get; init; } = 30000;
    public int PingIdleMs { get; init; } = 2000;
    public int PingTimeoutMs { get; init; } = 2000;
    public int PingMaxRetries { get; init; } = 3;

    public int MaxUnitRetransmits { get; init; } = 16;
    public int RetryWindowMs { get; init; } = 30000;
    public int GapThreshold { get; init; } = 3;
    public int InitialSrtoMs { get; init; } = 500;
    public int MinSrtoMs { get; init; } = 250;
    public int MaxSrtoMs { get; init; } = 5000;

    /// <summary>Proactive Vandermonde repair symbols per completed block; 0 means ARQ-only sending.</summary>
    public int ProactiveRepairSymbolsPerBlock { get; init; } = 0;

    /// <summary>WDRR base quantum in wire bytes (spec §9.4).</summary>
    public int WdrrQuantumBytes { get; init; } = 1500;

    /// <summary>Maximum number of retransmission records a single unit may emit before TIMEOUT.</summary>
    public int MaxRetransmitQueuedRecords { get; init; } = 32;
}
