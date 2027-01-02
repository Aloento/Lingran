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
/// Transport family bound to a configured client exit. Values are append-only so the default
/// <see cref="QuicStream"/> keeps ordinal 0 for existing consumers; a new carrier must be
/// selected explicitly by its owning host adapter and never silently mapped to QUIC-STREAM/1.
/// </summary>
public enum ClientCarrierKind
{
    QuicStream = 0,

    /// <summary>
    /// Explicit StreamCoreV1 carrier (independent StreamCore+TLS session per proxied TCP flow,
    /// no UDP exit/DATAGRAM/FEC). Appended so <see cref="QuicStream"/> keeps its serialized
    /// ordinal 0; host adapters must branch explicitly rather than treating it as QUIC-STREAM/1.
    /// </summary>
    StreamCore = 1,

    /// <summary>
    /// Explicit T1 carrier: one real TCP connection secured by TLS 1.3 (ALPN <c>ts1-tls-tcp/1</c>) carrying
    /// TS1Q admission and length-framed, credit-windowed multiplexed TCP exit flows. Appended so existing
    /// serialized values are unchanged; this carrier never carries UDP and never silently maps to QUIC.
    /// </summary>
    TlsTcp = 2,

    /// <summary>Raw-packet FastTCP carrier: TUN/WinDivert raw IP packets carrying the OS-shaped appearance
    /// transport and StreamCore+TLS 1.3+TS1Q per TCP flow. Appended so existing serialized values are unchanged.</summary>
    FastTcpRaw = 3,
}
