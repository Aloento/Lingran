using System.Security.Cryptography.X509Certificates;
using Lingran.StreamCore.Security;

namespace Lingran.StreamCore.Client;

/// <summary>Action when a native association's bounded outbound datagram queue is full.</summary>
public enum StreamCoreDatagramOverflowPolicy
{
    /// <summary>Wait asynchronously for bounded queue space; the association's own sender is backpressured.</summary>
    Backpressure = 0,
    /// <summary>Drop the new datagram when the bounded send queue is full.</summary>
    DropNewest = 1,
}

/// <summary>
/// Options for the StreamCore client (standard ALPN <c>h3</c>, TLS 1.3 only with explicit
/// trust roots, SNI from the configured node server name, StreamCore bearer admission inside TLS). Each
/// proxied TCP flow or native UDP/ICMP association opens its own connected UDP socket and independent
/// StreamCore+TLS control session; user datagrams travel as encrypted LRUD packets, never as reliable stream data,
/// with bounded queues per association. ICMP echo flows reuse a bounded per-destination association cache; UDP
/// associations are owned by their flow. FEC and implicit system trust are not supported.
/// </summary>
public sealed class StreamCoreClientOptions
{
    /// <summary>Maximum number of caller-supplied trust-root certificates in one bundle.</summary>
    public const int MaxTrustRoots = 64;

    /// <summary>Required caller-owned trust roots for the strict certificate validator (1..64 anchors).</summary>
    public IReadOnlyList<X509Certificate2> TrustRoots { get; init; } = [];

    /// <summary>Deadline for the StreamCore cookie handshake and, separately, for the TLS 1.3 handshake. Default 10 seconds.</summary>
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Deadline for the StreamCore admission request/response admission exchange inside TLS. Default 10 seconds.</summary>
    public TimeSpan AdmissionTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Clock used for credential expiry checks and certificate validity checks.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>Optional StreamCore pacing/congestion strategy for every flow opened by this client. Null keeps the
    /// protocol defaults (Fate). Set <see cref="ProtocolConfig.RateControlMode"/> explicitly to opt in to Brutal or BBR.</summary>
    public ProtocolConfig? ProtocolConfig { get; init; }

    /// <summary>
    /// TLS 1.3 backend for every StreamCore flow. Default <see cref="StreamCoreTlsBackend.Auto"/>: native SslStream
    /// where the platform supports TLS 1.3, portable pure C# TLS 1.3 on Windows 10. No backend ever negotiates TLS 1.2.
    /// </summary>
    public StreamCoreTlsBackend TlsBackend { get; init; } = StreamCoreTlsBackend.Auto;

    /// <summary>Requested UDP receive buffer per flow socket in bytes; 0 leaves the OS default. Defaults to 4 MiB so
    /// paced bursts are not dropped by a small platform default before the managed receive loop drains them.</summary>
    public int SocketReceiveBufferBytes { get; init; } = 4 << 20;

    /// <summary>Requested UDP send buffer per flow socket in bytes; 0 leaves the OS default. Defaults to 4 MiB.</summary>
    public int SocketSendBufferBytes { get; init; } = 4 << 20;

    /// <summary>Bounded outbound datagram queue per native UDP/ICMP association (8..65536). Default 512 frames.</summary>
    public int DatagramSendQueueCapacity { get; init; } = 512;

    /// <summary>Bounded inbound UDP datagram queue per association (8..65536). Default 512 datagrams.</summary>
    public int DatagramReceiveQueueCapacity { get; init; } = 512;

    /// <summary>Action when the bounded per-association send queue is full. Default asynchronously backpressures the sender.</summary>
    public StreamCoreDatagramOverflowPolicy DatagramSendOverflowPolicy { get; init; } = StreamCoreDatagramOverflowPolicy.Backpressure;

    /// <summary>Deadline for one native ICMP echo reply (1 ms..5 minutes). Default two seconds.</summary>
    public TimeSpan IcmpEchoTimeout { get; init; } = TimeSpan.FromSeconds(2);

    /// <summary>Maximum concurrently pending ICMP echoes per association (1..4096). Default 64.</summary>
    public int MaxPendingIcmpEchoes { get; init; } = 64;

    /// <summary>Idle time after which a cached ICMP echo association is closed (100 ms..5 minutes). Default three seconds.
    /// Cached associations are also closed on a capacity eviction and on session close.</summary>
    public TimeSpan IcmpAssociationIdleTimeout { get; init; } = TimeSpan.FromSeconds(3);

    /// <summary>Maximum number of cached ICMP echo associations per session (1..64). Default eight. Leases that are
    /// still in use are retired instead of closed and are released to the bound once they finish.</summary>
    public int MaxCachedIcmpAssociations { get; init; } = 8;

    /// <summary>Report interval for the StreamCore control session of native UDP/ICMP associations when
    /// <see cref="ProtocolConfig"/> is null (1..1000 ms). Default 20 ms; the control session carries only setup and
    /// lifetime signals, so a relaxed cadence avoids continuous small control datagrams without affecting user
    /// datagrams. An explicit <see cref="ProtocolConfig"/> is used as-is for those control sessions.</summary>
    public int NativeControlReportIntervalMs { get; init; } = 20;

    /// <summary>Validates trust roots, timeouts, the clock and the TLS backend.</summary>
    public void Validate()
    {
        if (TrustRoots is null || TrustRoots.Count is < 1 or > MaxTrustRoots || TrustRoots.Any(static root => root is null))
            throw new ArgumentException("At least one and at most 64 caller-supplied trust root certificates are required for the StreamCore client.", nameof(TrustRoots));
        if (HandshakeTimeout <= TimeSpan.Zero || HandshakeTimeout > TimeSpan.FromMinutes(5))
            throw new ArgumentOutOfRangeException(nameof(HandshakeTimeout), HandshakeTimeout, "HandshakeTimeout must be positive and at most five minutes.");
        if (AdmissionTimeout <= TimeSpan.Zero || AdmissionTimeout > TimeSpan.FromMinutes(5))
            throw new ArgumentOutOfRangeException(nameof(AdmissionTimeout), AdmissionTimeout, "AdmissionTimeout must be positive and at most five minutes.");
        if (TimeProvider is null)
            throw new ArgumentException("A time provider is required.", nameof(TimeProvider));
        if (!Enum.IsDefined(TlsBackend))
            throw new ArgumentOutOfRangeException(nameof(TlsBackend), TlsBackend, "TlsBackend must be Auto, Platform or Portable.");
        if (SocketReceiveBufferBytes < 0 || SocketReceiveBufferBytes > 1 << 30)
            throw new ArgumentOutOfRangeException(nameof(SocketReceiveBufferBytes), SocketReceiveBufferBytes, "SocketReceiveBufferBytes must be in 0..1073741824.");
        if (SocketSendBufferBytes < 0 || SocketSendBufferBytes > 1 << 30)
            throw new ArgumentOutOfRangeException(nameof(SocketSendBufferBytes), SocketSendBufferBytes, "SocketSendBufferBytes must be in 0..1073741824.");
        if (DatagramSendQueueCapacity is < 8 or > 65536)
            throw new ArgumentOutOfRangeException(nameof(DatagramSendQueueCapacity), DatagramSendQueueCapacity, "DatagramSendQueueCapacity must be in 8..65536.");
        if (DatagramReceiveQueueCapacity is < 8 or > 65536)
            throw new ArgumentOutOfRangeException(nameof(DatagramReceiveQueueCapacity), DatagramReceiveQueueCapacity, "DatagramReceiveQueueCapacity must be in 8..65536.");
        if (!Enum.IsDefined(DatagramSendOverflowPolicy))
            throw new ArgumentOutOfRangeException(nameof(DatagramSendOverflowPolicy), DatagramSendOverflowPolicy, "DatagramSendOverflowPolicy must be Backpressure or DropNewest.");
        if (IcmpEchoTimeout < TimeSpan.FromMilliseconds(1) || IcmpEchoTimeout > TimeSpan.FromMinutes(5))
            throw new ArgumentOutOfRangeException(nameof(IcmpEchoTimeout), IcmpEchoTimeout, "IcmpEchoTimeout must be between 1 millisecond and 5 minutes.");
        if (MaxPendingIcmpEchoes is < 1 or > 4096)
            throw new ArgumentOutOfRangeException(nameof(MaxPendingIcmpEchoes), MaxPendingIcmpEchoes, "MaxPendingIcmpEchoes must be in 1..4096.");
        if (IcmpAssociationIdleTimeout < TimeSpan.FromMilliseconds(100) || IcmpAssociationIdleTimeout > TimeSpan.FromMinutes(5))
            throw new ArgumentOutOfRangeException(nameof(IcmpAssociationIdleTimeout), IcmpAssociationIdleTimeout, "IcmpAssociationIdleTimeout must be between 100 milliseconds and 5 minutes.");
        if (MaxCachedIcmpAssociations is < 1 or > 64)
            throw new ArgumentOutOfRangeException(nameof(MaxCachedIcmpAssociations), MaxCachedIcmpAssociations, "MaxCachedIcmpAssociations must be in 1..64.");
        if (NativeControlReportIntervalMs is < 1 or > 1000)
            throw new ArgumentOutOfRangeException(nameof(NativeControlReportIntervalMs), NativeControlReportIntervalMs, "NativeControlReportIntervalMs must be in 1..1000.");
        ProtocolConfig?.Validate();
    }
}