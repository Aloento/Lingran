using System.Text.Json;
using System.Text.Json.Serialization;

namespace Lingran.UdpCarrier;

/// <summary>Serializable result row shared by the virtual-time simulator and the real-socket loopback runner.</summary>
public sealed class LucRunResult
{
    public string Schema { get; set; } = "lingran-udp-carrier.luc1.result.v1";
    public string Label { get; set; } = "";
    public string Mode { get; set; } = "";
    public string StartedAtUtc { get; set; } = "";
    public string? Commit { get; set; }
    /// <summary>Exact command-line arguments of the process (after the executable/assembly path).</summary>
    public string? Arguments { get; set; }
    public string? HostOs { get; set; }
    public string? Framework { get; set; }
    public string? ProcessArchitecture { get; set; }
    public int ProcessorCount { get; set; }
    public string? HostCpuModel { get; set; }
    public string MeasurementBoundary { get; set; } = "";
    public bool IsNetworkResult { get; set; }
    public bool IsProcessCpuMeasured { get; set; }

    // Configuration
    public string Protector { get; set; } = "null";
    public string CcMode { get; set; } = "auto";
    public string FlowKind { get; set; } = "Datagram";
    public bool Echo { get; set; } = true;
    public bool FecEnabled { get; set; } = true;
    public int BlockK { get; set; }
    public int SymbolBytes { get; set; }
    public int DatagramBytes { get; set; }
    public double LinkMbps { get; set; }
    public double RttMs { get; set; }
    public double LossPercent { get; set; }
    public int Seed { get; set; }
    public double WarmupMs { get; set; }
    public double MeasureMs { get; set; }
    public double DrainMs { get; set; }

    // Primary measurements
    public double AppMbps { get; set; }
    public double ForwardAppMbps { get; set; }
    public double OfferedAppMbps { get; set; }
    public double DeliveryRatioBytes { get; set; }
    public double DeliveryRatioUnits { get; set; }
    public double ForwardDeliveryRatioBytes { get; set; }
    public long OfferedUnits { get; set; }
    public long DeliveredUnits { get; set; }
    public long DeliveredBytes { get; set; }
    public long ForwardDeliveredUnits { get; set; }
    public long CorruptedUnits { get; set; }
    public long DuplicateUnits { get; set; }
    public long OfferedUnitsTotalRun { get; set; }
    public long AcceptedBytesTotalRun { get; set; }
    public long CorruptedUnitsTotalRun { get; set; }
    public long DuplicateUnitsTotalRun { get; set; }

    // Efficiency and recovery
    public double ProtocolWireAppRatio { get; set; }
    public double LinkL3WireAppRatio { get; set; }
    public double FecSymbolOverheadRatio { get; set; }
    public double FecLossEstimate { get; set; }
    public double FecLossEstimateAtMeasureEnd { get; set; }
    public double FecLossRawObservedAtMeasureEnd { get; set; }
    public double FecLossRawObserved { get; set; }
    public long DataFramesSent { get; set; }
    public long ParityFramesSent { get; set; }
    public long RetransmitFramesSent { get; set; }
    public long DataFramesReceived { get; set; }
    public long ParityFramesReceived { get; set; }
    public long RetransmitFramesReceived { get; set; }
    public long BlocksSealed { get; set; }
    public long BlocksDecoded { get; set; }
    public long BlocksAllData { get; set; }
    public long BlocksFailed { get; set; }
    public long BlocksSettled { get; set; }
    public long FecRecoveredUnits { get; set; }
    public long FecFailedUnits { get; set; }
    public long FlushedBlocks { get; set; }
    public long SenderBlockTimeouts { get; set; }
    public long BackpressureRejections { get; set; }
    public long EchoBackpressureDrops { get; set; }
    public long EchoBackpressureDropsWindow { get; set; }
    public long NacksSent { get; set; }
    public long NacksReceived { get; set; }
    public long FeedbackSent { get; set; }
    public long FeedbackReceived { get; set; }
    public long SenderBlockReports { get; set; }
    public long HandshakeRetransmits { get; set; }
    public long ControlRetransmits { get; set; }
    public long RekeysSent { get; set; }
    public long RekeysReceived { get; set; }
    public long RekeyRetransmits { get; set; }
    public long RekeyAcksSent { get; set; }
    public long RekeyAcksReceived { get; set; }
    public long FinAckRetransmits { get; set; }
    public long IdleTimeouts { get; set; }
    public long PacketsMalformed { get; set; }
    public long PacketsDroppedAuth { get; set; }
    public long PacketsDroppedReplay { get; set; }
    public long PacketsDroppedSession { get; set; }
    public long PacketsDroppedUnknownFlow { get; set; }
    public long PacketsDroppedOverflow { get; set; }
    public long DuplicateSymbols { get; set; }
    public long LatePackets { get; set; }
    public long AntiAmplificationBlocked { get; set; }
    public long AuthFailures { get; set; }

    // Link model (simulator only; zero for loopback)
    public long LinkFramesOffered { get; set; }
    public long LinkFramesLost { get; set; }
    public long LinkFramesQueueDropped { get; set; }
    public long LinkBytesOfferedL3 { get; set; }
    public long LinkBytesLostL3 { get; set; }
    public long LinkBytesQueueDroppedL3 { get; set; }

    // Congestion control and RTT
    public string CcFinalState { get; set; } = "";
    public double CcBandwidthMbps { get; set; }
    public double CcPacingMbps { get; set; }
    public double CcPacingGain { get; set; }
    public double CcMinRttMs { get; set; }
    public double CcSrttMs { get; set; }
    public double CcCwndBytes { get; set; }
    public long CcRounds { get; set; }
    public long CcRateSamples { get; set; }
    public double RttP50Ms { get; set; }
    public double RttP95Ms { get; set; }
    public double RttP99Ms { get; set; }
    public long RttSamples { get; set; }

    // Resource accounting (loopback only unless noted)
    public double? StrictCpuSecondsPerGb { get; set; }
    public double? ProcessCpuSeconds { get; set; }
    public double? MeasureWallSeconds { get; set; }
    public double? ProcessAllocatedBytesPerGb { get; set; }
    public long EffectiveSendBufferBytes { get; set; }
    public long EffectiveReceiveBufferBytes { get; set; }
    public long SocketSendWouldBlockDrops { get; set; }
    // Loopback UDP I/O backend and batch counters (sum of both endpoints unless noted)
    public string IoRequestedMode { get; set; } = "";
    public string IoEffectiveMode { get; set; } = "";
    public bool IoNativeBatchAvailable { get; set; }
    public int IoBatchSize { get; set; }
    public long IoSendCalls { get; set; }
    public long IoSendMessages { get; set; }
    public long IoRecvCalls { get; set; }
    public long IoRecvMessages { get; set; }
    public long IoPartialSendCalls { get; set; }
    public long IoSendWouldBlock { get; set; }
    public long IoSendRetries { get; set; }
    public long IoSendQueueDrops { get; set; }
    public long IoTruncatedDatagrams { get; set; }
    public bool PerByteVerified { get; set; }
    public string? Error { get; set; }

    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    public string ToJson() => JsonSerializer.Serialize(this, JsonOptions);
}

public static class LucResultMath
{
    public static double Percentile(List<long> samples, double percentile)
    {
        if (samples.Count == 0) return 0;
        long[] copy = samples.ToArray();
        Array.Sort(copy);
        double index = Math.Clamp(percentile, 0, 1) * (copy.Length - 1);
        int lo = (int)Math.Floor(index);
        int hi = (int)Math.Ceiling(index);
        if (lo == hi) return copy[lo] / 1000.0;
        double value = copy[lo] + (copy[hi] - copy[lo]) * (index - lo);
        return value / 1000.0;
    }
}
