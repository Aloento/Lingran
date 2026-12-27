namespace TsubasaSharp.TS1.Wire;

/// <summary>Flow kinds defined by TS1 v1 (spec §5.1).</summary>
public enum FlowKind : byte
{
    ReliableIpPackets = 1,
    ReliableBytes = 2,
    UnreliableMessages = 3,
}

/// <summary>Record type byte values (spec §4.3).</summary>
public enum RecordType : byte
{
    Padding = 0x00,
    FlowOpen = 0x01,
    FlowAccept = 0x02,
    FlowRefuse = 0x03,
    FlowFinish = 0x04,
    FlowReset = 0x05,
    FlowReport = 0x06,
    SessionClose = 0x07,
    Ping = 0x08,
    Pong = 0x09,
    Error = 0x0A,
    DataReliable = 0x10,
    RepairReliable = 0x11,
    DataMessage = 0x20,
}

/// <summary>Receive-direction parameters carried by FLOW_OPEN / FLOW_ACCEPT (spec §5.1).</summary>
public readonly record struct FlowReceiveParameters(
    uint WindowBytes,
    uint WindowUnits,
    ushort SymbolSize,
    ushort BlockSymbols,
    uint MaxMessageSize,
    ushort MessageTtlMs);

/// <summary>A half-open range of unit sequence numbers [StartUnit, EndUnit).</summary>
public readonly record struct UnitRange(ulong StartUnit, ulong EndUnit);

/// <summary>Result of validating flow parameters (spec §5.1.1).</summary>
public enum FlowParameterValidation
{
    Ok = 0,
    UnsupportedFlowType = 1,
    Invalid = 2,
}
