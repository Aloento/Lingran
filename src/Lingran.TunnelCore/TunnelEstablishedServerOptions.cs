using Lingran.Exit;

namespace Lingran.TunnelCore;

/// <summary>
/// Bounded options for a server engine that only accepts sessions already authenticated (TLS 1.3, ALPN and StreamCore admission)
/// by the StreamCore security layer. Exit authorization, connecting, relay buffers, limits and counters are shared
/// with the raw-transport server path.
/// </summary>
public sealed class TunnelEstablishedServerOptions
{
    public required ITcpExitAuthorizer Authorizer { get; init; }
    public required ITcpExitConnector Connector { get; init; }
    /// <summary>UDP destination policy hook; defaults to deny-all.</summary>
    public IUdpExitAuthorizer UdpAuthorizer { get; init; } = DenyAllUdpExitAuthorizer.Instance;
    /// <summary>UDP upstream socket connector; null fails closed with ConnectFailed.</summary>
    public IUdpExitConnector? UdpConnector { get; init; }
    /// <summary>ICMP/ICMPv6 echo destination policy hook; defaults to deny-all.</summary>
    public IIcmpExitAuthorizer IcmpAuthorizer { get; init; } = DenyAllIcmpExitAuthorizer.Instance;
    /// <summary>ICMP/ICMPv6 echo upstream connector; null fails closed with ConnectFailed.</summary>
    public IIcmpExitConnector? IcmpConnector { get; init; }
    public TimeSpan DatagramFlowIdleTimeout { get; init; } = TimeSpan.FromSeconds(120);
    public TimeSpan DatagramFlowLifetimeTimeout { get; init; } = TimeSpan.FromMinutes(10);
    public TimeSpan IcmpEchoTimeout { get; init; } = TimeSpan.FromSeconds(5);
    public int IcmpMaxConcurrentEchoes { get; init; } = 64;
    public TimeSpan IcmpMinEchoInterval { get; init; } = TimeSpan.FromMilliseconds(50);
    public required TunnelFlowMuxOptions MuxOptions { get; init; }
    public int MaxConcurrentSessions { get; init; } = 4;
    /// <summary>Global concurrent-flow limit across all admitted sessions of this server engine.</summary>
    public int MaxConcurrentFlows { get; init; } = 64;
    public int RelayBufferSize { get; init; } = 256 * 1024;
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(10);

    public void Validate()
    {
        if (Authorizer is null) throw new ArgumentNullException(nameof(Authorizer));
        if (Connector is null) throw new ArgumentNullException(nameof(Connector));
        if (UdpAuthorizer is null) throw new ArgumentNullException(nameof(UdpAuthorizer));
        if (IcmpAuthorizer is null) throw new ArgumentNullException(nameof(IcmpAuthorizer));
        if (DatagramFlowIdleTimeout <= TimeSpan.Zero || DatagramFlowIdleTimeout > TimeSpan.FromHours(1))
            throw new ArgumentOutOfRangeException(nameof(DatagramFlowIdleTimeout));
        if (DatagramFlowLifetimeTimeout <= TimeSpan.Zero || DatagramFlowLifetimeTimeout > TimeSpan.FromHours(24))
            throw new ArgumentOutOfRangeException(nameof(DatagramFlowLifetimeTimeout));
        if (IcmpEchoTimeout <= TimeSpan.Zero || IcmpEchoTimeout > TimeSpan.FromSeconds(60))
            throw new ArgumentOutOfRangeException(nameof(IcmpEchoTimeout));
        if (IcmpMaxConcurrentEchoes is < 1 or > 1024) throw new ArgumentOutOfRangeException(nameof(IcmpMaxConcurrentEchoes));
        if (IcmpMinEchoInterval < TimeSpan.Zero || IcmpMinEchoInterval > TimeSpan.FromSeconds(5))
            throw new ArgumentOutOfRangeException(nameof(IcmpMinEchoInterval));
        if (MuxOptions is null) throw new ArgumentNullException(nameof(MuxOptions));
        MuxOptions.Validate();
        if (MaxConcurrentSessions is < 1 or > 1024) throw new ArgumentOutOfRangeException(nameof(MaxConcurrentSessions));
        if (MaxConcurrentFlows is < 1 or > 65536) throw new ArgumentOutOfRangeException(nameof(MaxConcurrentFlows));
        if (RelayBufferSize is < 512 or > 1024 * 1024) throw new ArgumentOutOfRangeException(nameof(RelayBufferSize));
        TunnelClientSessionOptions.ValidateTimeout(ConnectTimeout, nameof(ConnectTimeout));
    }
}
