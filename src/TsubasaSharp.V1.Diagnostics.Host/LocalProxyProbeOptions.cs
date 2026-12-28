using System.Net;

namespace TsubasaSharp.V1.Diagnostics.Host;

public enum LocalProxyProtocol
{
    Socks5,
    Http,
}

/// <summary>Explicit loopback-only endpoint and finite budgets for the local proxy readiness probe.</summary>
public sealed record LocalProxyProbeOptions
{
    public static readonly TimeSpan HardMaxStageTimeout = TimeSpan.FromSeconds(30);
    public static readonly TimeSpan HardMaxTotalTimeout = TimeSpan.FromSeconds(60);

    /// <summary>Numeric loopback IPv4 (127.0.0.0/8) or IPv6 (::1) endpoint; hostnames are not accepted.</summary>
    public required IPAddress Address { get; init; }

    public required int Port { get; init; }

    public LocalProxyProtocol Protocol { get; init; } = LocalProxyProtocol.Socks5;

    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(3);
    public TimeSpan ResponseTimeout { get; init; } = TimeSpan.FromSeconds(3);
    public TimeSpan TotalTimeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Maximum bytes read from the first response line (or SOCKS reply).</summary>
    public int MaxResponseBytes { get; init; } = 1024;

    internal void Validate()
    {
        if (Address is null || !NetworkAddressPolicy.IsLoopback(Address))
            throw new ArgumentException("Address must be a numeric loopback IPv4 or IPv6 endpoint.", nameof(Address));
        if (Port is < 1 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(Port), Port, "Port must be between 1 and 65535.");
        if (!Enum.IsDefined(Protocol))
            throw new ArgumentOutOfRangeException(nameof(Protocol), Protocol, "Protocol must be Socks5 or Http.");
        TcpTlsProbeOptions.ValidateTimeout(ConnectTimeout, nameof(ConnectTimeout), HardMaxStageTimeout);
        TcpTlsProbeOptions.ValidateTimeout(ResponseTimeout, nameof(ResponseTimeout), HardMaxStageTimeout);
        TcpTlsProbeOptions.ValidateTimeout(TotalTimeout, nameof(TotalTimeout), HardMaxTotalTimeout);
        if (MaxResponseBytes is < 1 or > 8192)
            throw new ArgumentOutOfRangeException(nameof(MaxResponseBytes), MaxResponseBytes, "MaxResponseBytes must be between 1 and 8192.");
    }
}
