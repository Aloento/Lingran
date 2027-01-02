using System.Net;
using System.Net.Sockets;

namespace Lingran.StreamCore.Carrier;

/// <summary>Recognizes a native datagram frame handled outside the StreamCore packet format.</summary>
public delegate bool StreamCoreNativeDatagramMatcher(ReadOnlySpan<byte> datagram);

/// <summary>Handles one native datagram received on the shared StreamCore UDP listener.</summary>
public delegate ValueTask StreamCoreNativeDatagramHandler(
    ReadOnlyMemory<byte> datagram,
    IPEndPoint remoteEndPoint,
    Func<IPEndPoint, ReadOnlyMemory<byte>, CancellationToken, ValueTask> sendAsync,
    CancellationToken cancellationToken);

/// <summary>Configuration for <see cref="StreamCoreUdpServer"/>. One listener owns exactly one unconnected UDP socket.</summary>
public sealed class StreamCoreUdpServerOptions
{
    /// <summary>Local bind address. IPv4 is the default; an IPv6 address binds an IPv6-only socket (DualMode is never enabled implicitly).</summary>
    public IPAddress BindAddress { get; init; } = IPAddress.Any;

    /// <summary>Local UDP port. 0 lets the OS choose an ephemeral port (exposed through <see cref="StreamCoreUdpServer.LocalEndPoint"/>).</summary>
    public int Port { get; init; }

    /// <summary>Optional OS socket receive buffer size in bytes; 0 keeps the OS default.</summary>
    public int SocketReceiveBufferBytes { get; init; } = 8 << 20;

    /// <summary>Optional OS socket send buffer size in bytes; 0 keeps the OS default.</summary>
    public int SocketSendBufferBytes { get; init; } = 4 << 20;

    /// <summary>Maximum number of established sessions. Must be in 1..1024.</summary>
    public int MaxSessions { get; init; } = 64;

    /// <summary>Maximum number of pre-accept handshake reservations. Must be in 1..1024.</summary>
    public int MaxPendingSessions { get; init; } = 256;

    /// <summary>Maximum established sessions per remote IP address. Effective cap is min(this, MaxSessions).</summary>
    public int MaxSessionsPerIp { get; init; } = 16;

    /// <summary>Maximum pre-accept handshake reservations per remote IP address. Effective cap is min(this, MaxPendingSessions).</summary>
    public int MaxPendingPerIp { get; init; } = 16;

    /// <summary>Lifetime of a pre-accept handshake reservation, measured from the first Retry. Must be in 100..600000 ms.</summary>
    public int PendingHandshakeTimeoutMs { get; init; } = 5000;

    /// <summary>Cadence of the background sweep that removes expired handshake reservations. Must be in 10..60000 ms.</summary>
    public int PendingSweepIntervalMs { get; init; } = 500;

    /// <summary>Per-session inbound queue packet cap. Datagrams that would exceed it are dropped and counted, never awaited.</summary>
    public int InboundQueueMaxDatagrams { get; init; } = 256;

    /// <summary>Per-session inbound queue byte cap, accounting datagram bytes. Datagrams that would exceed it are dropped and counted.</summary>
    public int InboundQueueMaxBytes { get; init; } = 1 << 20;

    /// <summary>
    /// Per-session outbound queue datagram cap (queued plus in-flight). Data-plane datagrams reserve headroom for control
    /// datagrams and wait for capacity when the queue is full; callers are never silently dropped.
    /// </summary>
    public int OutboundQueueMaxDatagrams { get; init; } = 256;

    /// <summary>Per-session outbound queue byte cap (queued plus in-flight), accounting datagram bytes.</summary>
    public int OutboundQueueMaxBytes { get; init; } = 1 << 20;

    /// <summary>Total shutdown budget: waiting for loop exit, session callbacks to drain, then forced cleanup.</summary>
    public int ShutdownTimeoutMs { get; init; } = 10_000;

    /// <summary>
    /// Automatic Linux shared-socket fast path: when true (default), Linux hosts with a verified libc ABI use
    /// recvmmsg for receive and per-session sendmmsg batches; every other host or any probe failure keeps the
    /// existing managed Socket path. Set false to force the managed path for comparison or troubleshooting.
    /// </summary>
    public bool EnableLinuxUdpFastPath { get; init; } = true;

    /// <summary>
    /// Explicit opt-in (default false) for UDP_SEGMENT (GSO) batched sends and UDP_GRO coalesced receives on the
    /// shared Linux fast path. Every coalesced payload is split into individual datagrams before demux/protocol
    /// processing. If the kernel rejects either option the listener falls back to recvmmsg/sendmmsg or managed I/O.
    /// </summary>
    public bool EnableLinuxUdpOffload { get; init; }

    /// <summary>Required upper-layer session callback (TLS/admission/exit ownership).</summary>
    public StreamCoreSessionHandler SessionHandler { get; init; } = null!;

    /// <summary>Optional matcher for native datagram frames that bypass the StreamCore packet session engine.</summary>
    public StreamCoreNativeDatagramMatcher? NativeDatagramMatcher { get; init; }

    /// <summary>Optional handler receiving datagrams accepted by <see cref="NativeDatagramMatcher"/>.</summary>
    public StreamCoreNativeDatagramHandler? NativeDatagramHandler { get; init; }

    /// <summary>Options for the built-in <see cref="StreamCoreHandshakeServer"/> when <see cref="HandshakeProcessor"/> is null.</summary>
    public StreamCoreHandshakeServerOptions? HandshakeOptions { get; init; }

    /// <summary>
    /// Optional handshake processor override (primarily for deterministic tests). The server takes ownership and
    /// disposes it exactly once during shutdown. When null, a real <see cref="StreamCoreHandshakeServer"/> is used.
    /// </summary>
    public IStreamCoreHandshakeProcessor? HandshakeProcessor { get; init; }

    public void Validate()
    {
        ArgumentNullException.ThrowIfNull(BindAddress);
        if (BindAddress.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw new ArgumentOutOfRangeException(nameof(BindAddress), "BindAddress must be IPv4 or IPv6.");
        if (Port < 0 || Port > 65535) throw new ArgumentOutOfRangeException(nameof(Port));
        if (SocketReceiveBufferBytes < 0 || SocketReceiveBufferBytes > 1 << 30) throw new ArgumentOutOfRangeException(nameof(SocketReceiveBufferBytes));
        if (SocketSendBufferBytes < 0 || SocketSendBufferBytes > 1 << 30) throw new ArgumentOutOfRangeException(nameof(SocketSendBufferBytes));
        if (MaxSessions < 1 || MaxSessions > 1024) throw new ArgumentOutOfRangeException(nameof(MaxSessions), "MaxSessions must be in 1..1024.");
        if (MaxPendingSessions < 1 || MaxPendingSessions > 1024) throw new ArgumentOutOfRangeException(nameof(MaxPendingSessions), "MaxPendingSessions must be in 1..1024.");
        if (MaxSessionsPerIp < 1 || MaxSessionsPerIp > 1024) throw new ArgumentOutOfRangeException(nameof(MaxSessionsPerIp), "MaxSessionsPerIp must be in 1..1024.");
        if (MaxPendingPerIp < 1 || MaxPendingPerIp > 1024) throw new ArgumentOutOfRangeException(nameof(MaxPendingPerIp), "MaxPendingPerIp must be in 1..1024.");
        if (PendingHandshakeTimeoutMs < 100 || PendingHandshakeTimeoutMs > 600_000) throw new ArgumentOutOfRangeException(nameof(PendingHandshakeTimeoutMs), "PendingHandshakeTimeoutMs must be in 100..600000.");
        if (PendingSweepIntervalMs < 10 || PendingSweepIntervalMs > 60_000) throw new ArgumentOutOfRangeException(nameof(PendingSweepIntervalMs), "PendingSweepIntervalMs must be in 10..60000.");
        if (InboundQueueMaxDatagrams < 1 || InboundQueueMaxDatagrams > 65_536) throw new ArgumentOutOfRangeException(nameof(InboundQueueMaxDatagrams));
        if (InboundQueueMaxBytes < 1 || InboundQueueMaxBytes > 256 << 20) throw new ArgumentOutOfRangeException(nameof(InboundQueueMaxBytes));
        if (OutboundQueueMaxDatagrams < 1 || OutboundQueueMaxDatagrams > 65_536) throw new ArgumentOutOfRangeException(nameof(OutboundQueueMaxDatagrams));
        if (OutboundQueueMaxBytes < 1 || OutboundQueueMaxBytes > 256 << 20) throw new ArgumentOutOfRangeException(nameof(OutboundQueueMaxBytes));
        if (ShutdownTimeoutMs < 1 || ShutdownTimeoutMs > 120_000) throw new ArgumentOutOfRangeException(nameof(ShutdownTimeoutMs));
        if (SessionHandler is null) throw new ArgumentException("SessionHandler is required.", nameof(SessionHandler));
        if ((NativeDatagramMatcher is null) != (NativeDatagramHandler is null))
            throw new ArgumentException("NativeDatagramMatcher and NativeDatagramHandler must be supplied together.");
    }
}
