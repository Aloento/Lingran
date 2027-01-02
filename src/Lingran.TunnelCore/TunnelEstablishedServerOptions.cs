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
        if (MuxOptions is null) throw new ArgumentNullException(nameof(MuxOptions));
        MuxOptions.Validate();
        if (MaxConcurrentSessions is < 1 or > 1024) throw new ArgumentOutOfRangeException(nameof(MaxConcurrentSessions));
        if (MaxConcurrentFlows is < 1 or > 65536) throw new ArgumentOutOfRangeException(nameof(MaxConcurrentFlows));
        if (RelayBufferSize is < 512 or > 1024 * 1024) throw new ArgumentOutOfRangeException(nameof(RelayBufferSize));
        TunnelClientSessionOptions.ValidateTimeout(ConnectTimeout, nameof(ConnectTimeout));
    }
}
