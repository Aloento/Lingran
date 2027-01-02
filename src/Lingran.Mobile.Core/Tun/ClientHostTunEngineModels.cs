using System.Net;
using Lingran.L3;

namespace Lingran.Mobile.Core.Tun;

/// <summary>Lifecycle state of a <see cref="ClientHostTunEngine"/>.</summary>
public enum ClientHostTunEngineState
{
    /// <summary>Constructed and ready to process packets; the run loop has not started.</summary>
    Created,
    /// <summary>The run loop is reading packets from the platform TUN device.</summary>
    Running,
    /// <summary>Stopped normally; all UDP flows have been released.</summary>
    Stopped,
    /// <summary>The run loop or a TUN write failed; all UDP flows have been released.</summary>
    Faulted,
    /// <summary>Disposed; the engine cannot process more packets.</summary>
    Disposed,
}

/// <summary>Machine-readable reason a TUN packet was not forwarded or answered.</summary>
public enum ClientHostTunDropReason
{
    None,
    UnsupportedVersion,
    Malformed,
    PacketTooLarge,
    LengthMismatch,
    FamilyDisabled,
    NonUnicast,
    BadIpChecksum,
    Fragmented,
    TcpUnsupported,
    UnsupportedProtocol,
    UnsupportedIcmp,
    BadTransportChecksum,
    InvalidPort,
    FlowTableFull,
    Denied,
    Unavailable,
    Timeout,
    InvalidTarget,
    Failed,
    ReplyTooLarge,
    NoReply,
    FlowClosed,
}

/// <summary>Non-secret engine tuning. Defaults match the mobile full-capture L3 offer range.</summary>
public sealed record ClientHostTunEngineOptions
{
    /// <summary>Maximum IP packet size accepted or written to the TUN device (1280..1500).</summary>
    public int Mtu { get; init; } = L3Protocol.DefaultMtu;

    /// <summary>Whether IPv4 packets are accepted; IPv4 must remain enabled for mobile full capture.</summary>
    public bool CaptureIpv4 { get; init; } = true;

    /// <summary>Whether IPv6 packets are accepted; IPv6 must remain enabled for mobile full capture.</summary>
    public bool CaptureIpv6 { get; init; } = true;

    /// <summary>Upper bound on concurrently mapped UDP 5-tuples; new flows fail closed when full.</summary>
    public int MaxUdpFlows { get; init; } = 256;

    /// <summary>Idle UDP flows older than this are pruned when a new flow needs a slot.</summary>
    public TimeSpan UdpFlowIdleTimeout { get; init; } = TimeSpan.FromMinutes(2);

    /// <summary>Hop limit / TTL written in generated reply packets.</summary>
    public byte ReplyHopLimit { get; init; } = 64;

    /// <summary>Validates every option and returns this instance, or throws <see cref="ArgumentException"/>.</summary>
    public ClientHostTunEngineOptions Validate()
    {
        if (Mtu is < L3Protocol.MinMtu or > L3Protocol.MaxMtu)
            throw new ArgumentException("The TUN engine MTU must be between 1280 and 1500.", nameof(Mtu));
        if (!CaptureIpv4 && !CaptureIpv6)
            throw new ArgumentException("At least one address family must be captured.", nameof(CaptureIpv4));
        if (MaxUdpFlows is < 1 or > 65536)
            throw new ArgumentException("MaxUdpFlows must be between 1 and 65536.", nameof(MaxUdpFlows));
        if (UdpFlowIdleTimeout <= TimeSpan.Zero)
            throw new ArgumentException("The UDP flow idle timeout must be positive.", nameof(UdpFlowIdleTimeout));
        if (ReplyHopLimit == 0)
            throw new ArgumentException("The reply hop limit must be greater than zero.", nameof(ReplyHopLimit));
        return this;
    }
}

/// <summary>Result of processing one TUN packet. <see cref="Accepted"/> is false exactly when a drop reason is set.</summary>
public readonly record struct ClientHostTunPacketResult(
    bool Accepted,
    ClientHostTunDropReason DropReason,
    bool ReplyWritten)
{
    public static ClientHostTunPacketResult Dropped(ClientHostTunDropReason reason) => new(false, reason, false);
}

/// <summary>Immutable non-secret engine snapshot safe to publish to UI/status readers.</summary>
public sealed record ClientHostTunEngineStatus(
    ClientHostTunEngineState State,
    string? Message,
    long PacketsReceived,
    long PacketsWritten,
    long PacketsDropped,
    long UdpFlowsOpened,
    long UdpFlowsClosed,
    int ActiveUdpFlows,
    long IcmpEchoReplies,
    long IcmpNoReplies,
    IReadOnlyDictionary<ClientHostTunDropReason, long> DroppedByReason);
