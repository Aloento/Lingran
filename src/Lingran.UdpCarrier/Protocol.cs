namespace Lingran.UdpCarrier;

/// <summary>
/// LUC/1 — experimental Lingran UDP Carrier, version 1. Constants are deliberately separate
/// from the product TS1/TS1Q/ts1-*/TSB_* profiles; LUC/1 is an opt-in experiment and never a
/// silent fallback for QUIC-STREAM.
/// </summary>
public static class LucProtocol
{
    /// <summary>Experimental profile name used in reports and future opt-in config.</summary>
    public const string Name = "luc/1";
    public const byte Version = 1;
    public const int HeaderLength = 24;
    public const int HandshakeTagLength = 16;
    public const int AeadTagLength = 16;
    public const int MaxBlockK = 64;
    public const int MaxParityR = 32;
    public const int MaxSymbolBytes = 1400;
    public const int MinSymbolBytes = 32;
    public const int IpUdpOverheadBytes = 28;
    public const int MaxFlowsPerSession = 256;
    public const int MaxPendingBlockEntries = 32;
    public const int MaxFeedbackEntriesPerFrame = 24;
    public const int DefaultReceiveCreditWindowBytes = 32 * 1024 * 1024;
    public const int MaxFrameBodyBytes = 65535;
    /// <summary>QUIC-style anti-amplification factor before the address is validated by Confirm.</summary>
    public const int AntiAmplificationFactor = 3;
}

/// <summary>Wire frame types carried in the low nibble of header byte 0.</summary>
public enum LucFrameType : byte
{
    Hello = 1,
    Accept = 2,
    Confirm = 3,
    Open = 4,
    OpenAck = 5,
    Data = 6,
    Parity = 7,
    Feedback = 8,
    Nack = 9,
    Ping = 10,
    Pong = 11,
    Fin = 12,
    Reset = 13,
    Close = 14,
    /// <summary>Authenticated key-rotation control frame (body: epoch uint32 LE; Flags=RekeyAck marks an acknowledgement).</summary>
    Rekey = 15,
}

public enum LucFlowKind : byte
{
    /// <summary>Best-effort, unordered datagrams with optional adaptive block FEC; no retransmission.</summary>
    Datagram = 0,
    /// <summary>Reliable ordered byte stream (segmented), FEC plus deadline NACK retransmission.</summary>
    Stream = 1,
}

public enum LucFlowOpenStatus : byte
{
    Ok = 0,
    Denied = 1,
    LimitExceeded = 2,
    InvalidRequest = 3,
}

public static class LucFrameFlags
{
    public const byte None = 0;
    public const byte DataRetransmit = 0x01;
    public const byte OpenStream = 0x01;
    public const byte FinAck = 0x01;
    /// <summary>Rekey frame flag: body is the acknowledged epoch (uint32 LE) rather than a rotation request.</summary>
    public const byte RekeyAck = 0x01;
}

/// <summary>Raised on protocol/authentication violations that make a datagram invalid (never on ordinary loss).</summary>
public sealed class LucProtocolException : Exception
{
    public LucProtocolException(string message) : base(message) { }
}

/// <summary>Per-flow admission decision used as the integration seam for exit authorizers (default deny).</summary>
public readonly record struct LucFlowOpenRequest(uint FlowId, LucFlowKind Kind, uint RequestedMaxUnitBytes, uint RequestedReceiveWindowBytes, bool FromClient);
