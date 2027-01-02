namespace Lingran.ClientHost;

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

/// <summary>
/// Transport family bound to a configured client exit. Values are append-only so existing
/// serialized values stay stable; a new carrier is selected explicitly by its owning host adapter.
/// </summary>
public enum ClientCarrierKind
{
    /// <summary>StreamCore carrier over UDP/TLS with native UDP and ICMP datagram lanes.</summary>
    StreamCore = 1,

    /// <summary>TLS-TCP carrier: a real TCP connection secured by TLS 1.3 carrying multiplexed TCP flows and bounded UDP/ICMP message streams.</summary>
    TlsTcp = 2,

    /// <summary>FastTCP raw carrier carrying TCP flows plus native unreliable UDP and ICMP datagrams over the FastTCP appearance transport.</summary>
    FastTcpRaw = 3,
}
