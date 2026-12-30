namespace TsubasaSharp.ClientHost;

/// <summary>Lifecycle state of an injected client exit transport.</summary>
public enum ClientRuntimeState
{
    Idle = 0,
    Connecting = 1,
    Connected = 2,
    Reconnecting = 3,
    Unavailable = 4,
    Faulted = 5,
    Closed = 6,
}

/// <summary>Transport family bound to a configured client exit. QUIC-STREAM/1 is the only v1 carrier.</summary>
public enum ClientCarrierKind
{
    QuicStream = 0,
}
