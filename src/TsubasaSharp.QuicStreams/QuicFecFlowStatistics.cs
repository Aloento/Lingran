namespace TsubasaSharp.QuicStreams;

/// <summary>Point-in-time runtime counters for one live QUIC-FEC/1 TCP flow direction pair.</summary>
public sealed record QuicFecFlowStatistics
{
    /// <summary>Flow identifier (QUIC control stream id).</summary>
    public uint FlowId { get; init; }

    /// <summary>Sender's current measured smoothed RTT in milliseconds.</summary>
    public int CurrentRttMs { get; init; }

    /// <summary>Sender's current bounded raw block-loss estimate.</summary>
    public double LossEstimate { get; init; }

    /// <summary>Sender blocks awaiting loss settlement.</summary>
    public int UnackedBlocks { get; init; }

    /// <summary>DATA symbols emitted by the sender.</summary>
    public long DataSymbolsSent { get; init; }

    /// <summary>Total parity/repair symbols emitted by the sender.</summary>
    public long RepairSymbolsSent { get; init; }

    /// <summary>Initial (pre-feedback) parity symbols emitted.</summary>
    public long InitialRepairSymbolsSent { get; init; }

    /// <summary>Feedback-triggered incremental parity symbols emitted.</summary>
    public long HarqRepairSymbolsSent { get; init; }

    /// <summary>Feedback-triggered incremental parity rounds.</summary>
    public long HarqRounds { get; init; }

    /// <summary>DATA symbols retransmitted directly.</summary>
    public long DirectRetransmits { get; init; }

    /// <summary>Direct-retransmission rounds attempted.</summary>
    public long DirectRetransmitRounds { get; init; }

    /// <summary>Largest total parity emission for any block.</summary>
    public int MaxParitySentPerBlock { get; init; }

    /// <summary>Initial parity planned for the most recently closed block.</summary>
    public int LastPlannedParity { get; init; }

    /// <summary>Whether the last block's residual target was feasible.</summary>
    public bool LastPlannedTargetMet { get; init; }

    /// <summary>Blocks whose residual target could not be met within limits.</summary>
    public long TargetMisses { get; init; }

    /// <summary>Report control frames accepted/processed by the sender.</summary>
    public long ReportsReceived { get; init; }

    /// <summary>Entry rows carried by accepted reports.</summary>
    public long ReportEntriesReceived { get; init; }

    /// <summary>Reports accepted as fresh by sender echo-age checks.</summary>
    public long FreshReportsAccepted { get; init; }

    /// <summary>Reports carrying live entries rejected as stale by sender echo-age checks. Raw-only frames carry their capture-time echo and are not counted here.</summary>
    public long StaleReportsRejected { get; init; }

    /// <summary>Echo-less reports that released credit/cumulative delivery only.</summary>
    public long EchoLessReportsRejected { get; init; }

    /// <summary>Age in milliseconds of the latest observed report echo.</summary>
    public long LastReportAgeMs { get; init; }

    /// <summary>Unbiased block loss samples observed.</summary>
    public long LossSamplesObserved { get; init; }

    /// <summary>Lost symbol count of the latest loss sample.</summary>
    public int LastObservedLost { get; init; }

    /// <summary>Total symbol count of the latest loss sample.</summary>
    public int LastObservedTotal { get; init; }

    /// <summary>Loss ratio of the latest sample.</summary>
    public double LastObservedLoss { get; init; }

    /// <summary>Lost symbols in the estimator observation window.</summary>
    public long LossWindowLost { get; init; }

    /// <summary>Total symbols in the estimator observation window.</summary>
    public long LossWindowTotal { get; init; }

    /// <summary>Current burst-guard component of the estimator.</summary>
    public double LossBurstGuard { get; init; }

    /// <summary>Loss samples sourced from live report entries.</summary>
    public long LiveEntrySamples { get; init; }

    /// <summary>Loss samples sourced from completed raw-sample entries.</summary>
    public long CompletedEntrySamples { get; init; }

    /// <summary>Loss samples inferred from block absence in a fresh report.</summary>
    public long AbsenceSamples { get; init; }

    /// <summary>Completed raw block samples processed by the sender.</summary>
    public long CompletedRawSamplesProcessed { get; init; }

    /// <summary>Raw pre-decode samples recorded by the receiver.</summary>
    public long CompletedRawSamplesRecorded { get; init; }

    /// <summary>Sender SYNCHRONIZE frames processed by the receiver.</summary>
    public long SyncFramesReceived { get; init; }

    /// <summary>Receiver blocks delivered in order.</summary>
    public long BlocksCompleted { get; init; }

    /// <summary>Receiver blocks reconstructed by FEC.</summary>
    public long BlocksDecoded { get; init; }

    /// <summary>DATA symbols received.</summary>
    public long DataSymbolsReceived { get; init; }

    /// <summary>REPAIR symbols received (including duplicates counted only on first raw receipt).</summary>
    public long ParitySymbolsReceived { get; init; }

    /// <summary>Report frames sent by the receiver.</summary>
    public long ReportCount { get; init; }

    /// <summary>Receive bytes currently retained in block state.</summary>
    public long RetainedReceiveBytes { get; init; }

    /// <summary>Connection receive ledger bytes currently in use.</summary>
    public long ReceiveCreditUsed { get; init; }

    /// <summary>Datagrams dropped because the receiver memory ledger could not allocate block state.</summary>
    public long MemoryDrops { get; init; }

    /// <summary>Datagrams dropped outside the receiver block window.</summary>
    public long OutOfWindowDrops { get; init; }

    /// <summary>Duplicate DATA/REPAIR symbols ignored by the receiver.</summary>
    public long DuplicateDrops { get; init; }

    /// <summary>Receiver decode attempts that did not produce a solution.</summary>
    public long DecodeFailures { get; init; }

    /// <summary>Bytes currently queued for the local application and charged to the receive ledger.</summary>
    public long QueuedReceiveReservedBytes { get; init; }

    /// <summary>Receiver delivery cursor (first block not yet delivered in order).</summary>
    public uint NextDeliverBlockId { get; init; }

    /// <summary>Next sender block id to allocate.</summary>
    public uint NextBlockId { get; init; }

    /// <summary>Number of receiver block states currently retained.</summary>
    public int RetainedBlockCount { get; init; }
}
