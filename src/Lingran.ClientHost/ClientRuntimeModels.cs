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
    /// <summary>Explicit HTTP/3 exit (cover) carrier.</summary>
    QuicStream = 0,

    /// <summary>
    /// Explicit StreamCore carrier (independent StreamCore+TLS session per proxied TCP flow,
    /// no UDP exit/DATAGRAM/FEC).
    /// </summary>
    StreamCore = 1,

    /// <summary>
    /// Explicit TLS-TCP carrier: one real TCP connection secured by TLS 1.3 (standard ALPN <c>h2</c>) carrying
    /// StreamCore admission and length-framed, credit-windowed multiplexed TCP exit flows. Appended so existing
    /// serialized values are unchanged; this carrier never carries UDP and never silently maps to QUIC.
    /// </summary>
    TlsTcp = 2,

    /// <summary>Raw-packet FastTCP carrier: TUN/WinDivert raw IP packets carrying the OS-shaped appearance
    /// transport and StreamCore+TLS 1.3+StreamCore admission per TCP flow. Appended so existing serialized values are unchanged.</summary>
    FastTcpRaw = 3,
}
