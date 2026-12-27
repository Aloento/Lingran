namespace TsubasaSharp.TS1;

/// <summary>Wire and resource limits defined by the TS1 v1 specification.</summary>
public static class Ts1Limits
{
    public const byte ProtocolVersion = 0x01;
    public const int PacketHeaderSize = 8;
    public const int RecordHeaderSize = 4;
    public const int MaxRecordsPerPacket = 256;
    public const int MinMps = 64;

    /// <summary>64 MiB hard upper bound for a reliable receive window (spec §5.1.1).</summary>
    public const int MaxWindowBytes = 64 * 1024 * 1024;
    public const uint MaxWindowUnits = 1_048_576;

    public const int MinSymbolSize = 8;
    public const int MaxSymbolSize = 4096;
    public const int MinBlockSymbols = 1;
    public const int MaxBlockSymbols = 255;

    public const int MinMaxMessageSize = 1;
    public const int MaxMessageSize = 128 * 1024;
    public const int MinMessageTtlMs = 1;
    public const int MaxMessageTtlMs = 60_000;

    public const int MaxPriority = 7;
    public const int MaxReportRanges = 32;
    public const int MaxRecordBodySize = ushort.MaxValue;
    public const byte RepairCodecGf256Explicit = 0x01;
}
