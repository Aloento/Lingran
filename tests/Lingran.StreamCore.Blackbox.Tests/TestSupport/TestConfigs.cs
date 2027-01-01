using Lingran.StreamCore;

namespace Lingran.StreamCore.Blackbox.Tests;

internal static class TestConfigs
{
    public static ProtocolConfig Small(
        int k = 8,
        int symbolBytes = 128,
        bool adaptiveParity = false,
        int baseParityRows = 2,
        int maxExtraRepairRows = 2,
        int tailFlushMs = 2,
        int reportIntervalMs = 1,
        int repairMinIntervalMs = 1,
        int repairMaxPerReport = 4,
        int maxDataRepairsBeforeParity = 2,
        int repairBytesPerReport = 0,
        int repairBytesPerSecond = 0,
        int maxRepairQueueBytes = 0,
        int maxRepairQueueItems = 0,
        int closeTimeoutMs = 1000,
        int keepAliveIntervalMs = 20,
        int warmupDurationMs = 0)
    {
        int packetWire = StreamCoreWire.HeaderBytes + symbolBytes;
        var config = new ProtocolConfig
        {
            K = k,
            SymbolBytes = symbolBytes,
            MtuBytes = Math.Max(576, packetWire + 28),
            // Blackbox wire-injection/capture helpers craft raw v2 frames (40-byte header, payload length in the
            // header); keep these harnesses on the v2 fallback. WireV3Tests covers the compact v3 path.
            EnableWireV3 = false,
            BaseParityRows = baseParityRows,
            MaxExtraRepairRows = maxExtraRepairRows,
            AdaptiveParity = adaptiveParity,
            TailFlushMs = tailFlushMs,
            ReportIntervalMs = reportIntervalMs,
            RepairMinIntervalMs = repairMinIntervalMs,
            RepairMaxPerReport = repairMaxPerReport,
            MaxDataRepairsBeforeParity = maxDataRepairsBeforeParity,
            MaxRepairQueueItems = maxRepairQueueItems > 0 ? maxRepairQueueItems : 64,
            MaxRepairQueueBytes = maxRepairQueueBytes > 0 ? maxRepairQueueBytes : Math.Max(packetWire * 8, 16 * 1024),
            RepairBytesPerReport = repairBytesPerReport > 0 ? repairBytesPerReport : Math.Max(packetWire * 4, 4096),
            RepairBytesPerSecond = repairBytesPerSecond > 0 ? repairBytesPerSecond : Math.Max(packetWire * 64, 64 * 1024),
            CloseTimeoutMs = closeTimeoutMs,
            KeepAliveIntervalMs = keepAliveIntervalMs,
            WarmupDurationMs = warmupDurationMs,
            InitialRateMbps = 100.0,
            FloorMbps = 1.0,
            PacingMargin = 0.01,
            RoundMs = 5,
            FlowWindowBytes = 4L << 20,
            MaxSendBufferBytes = 4 << 20,
            MaxReceiveBufferBytes = 4 << 20,
        };
        config.Validate();
        return config;
    }

    public static ProtocolConfig Medium()
    {
        var config = new ProtocolConfig
        {
            K = 16,
            SymbolBytes = 512,
            MtuBytes = 600,
            EnableWireV3 = false,
            BaseParityRows = 4,
            MaxExtraRepairRows = 4,
            AdaptiveParity = false,
            TailFlushMs = 2,
            ReportIntervalMs = 2,
            RepairMinIntervalMs = 2,
            RepairMaxPerReport = 8,
            MaxDataRepairsBeforeParity = 4,
            MaxRepairQueueItems = 128,
            MaxRepairQueueBytes = 256 * 1024,
            RepairBytesPerReport = 8192,
            RepairBytesPerSecond = 2 << 20,
            CloseTimeoutMs = 1500,
            KeepAliveIntervalMs = 20,
            WarmupDurationMs = 0,
            InitialRateMbps = 100.0,
            FloorMbps = 1.0,
            PacingMargin = 0.01,
            RoundMs = 5,
            FlowWindowBytes = 4L << 20,
            MaxSendBufferBytes = 4 << 20,
            MaxReceiveBufferBytes = 4 << 20,
        };
        config.Validate();
        return config;
    }

    public static ProtocolConfig DefaultQuiet()
    {
        var config = new ProtocolConfig
        {
            WarmupDurationMs = 0,
            KeepAliveIntervalMs = 0,
            EnableWireV3 = false,
            CloseTimeoutMs = 500,
        };
        config.Validate();
        return config;
    }

    public static ProtocolConfig ReportCap()
    {
        int packetWire = StreamCoreWire.HeaderBytes + 128;
        return Small(
            k: 8,
            symbolBytes: 128,
            adaptiveParity: false,
            baseParityRows: 1,
            maxExtraRepairRows: 0,
            tailFlushMs: 2,
            reportIntervalMs: 1,
            repairMinIntervalMs: 25,
            repairMaxPerReport: 1,
            maxDataRepairsBeforeParity: 1,
            repairBytesPerReport: packetWire,
            repairBytesPerSecond: packetWire * 16,
            maxRepairQueueBytes: packetWire * 4,
            maxRepairQueueItems: 4,
            closeTimeoutMs: 500);
    }
}
