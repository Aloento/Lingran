using Lingran.Exit;

namespace Lingran.QuicStreams;

/// <summary>
/// Bounds and deadlines for the optional QUIC-STREAM/1 UDP DATAGRAM exit. Defaults preserve the
/// retired UdpExitServiceOptions semantics: 512 pending datagrams per flow, 5 s open/authorization
/// and cleanup deadlines, 10 s connect, 60 s idle and 5 min maximum association lifetime.
/// Concurrency is bounded by the shared QuicStreamServerOptions per-connection and global flow caps.
/// </summary>
public sealed record QuicStreamUdpOptions
{
    /// <summary>Default bound on pending datagrams buffered per association (512 datagrams, sized to absorb scheduler/burst jitter while keeping queueing delay bounded).</summary>
    public const int DefaultMaxPendingDatagramsPerFlow = 512;

    /// <summary>Largest UDP payload accepted or emitted on one DATAGRAM frame. Default 65507.</summary>
    public int MaxDatagramPayloadBytes { get; init; } = UdpExitProtocol.MaxDatagramPayloadBytes;

    /// <summary>Bounded per-flow receive queue; excess datagrams are discarded, never split. Default 512.</summary>
    public int MaxPendingDatagramsPerFlow { get; init; } = DefaultMaxPendingDatagramsPerFlow;

    /// <summary>Deadline for a UDP control stream to deliver its complete open header. Default 5 seconds.</summary>
    public TimeSpan OpenTimeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Deadline for the UDP authorizer before the open is denied. Default 5 seconds.</summary>
    public TimeSpan AuthorizationTimeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Deadline for the UDP connector to create the upstream socket. Default 10 seconds.</summary>
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Idle lifetime of an established association without successful datagram activity. Default 60 seconds.</summary>
    public TimeSpan IdleTimeout { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary>Absolute maximum lifetime of an association. Default 5 minutes.</summary>
    public TimeSpan MaxFlowLifetime { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>Bounded deadline for status delivery and association cleanup. Default 5 seconds.</summary>
    public TimeSpan CleanupTimeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Validates the UDP payload, queue and timeout bounds.</summary>
    public void Validate()
    {
        if (MaxDatagramPayloadBytes is < 1 or > UdpExitProtocol.MaxDatagramPayloadBytes)
            throw new ArgumentOutOfRangeException(nameof(MaxDatagramPayloadBytes), MaxDatagramPayloadBytes, "MaxDatagramPayloadBytes must be between 1 and 65507.");
        if (MaxPendingDatagramsPerFlow is < 1 or > 1024)
            throw new ArgumentOutOfRangeException(nameof(MaxPendingDatagramsPerFlow), MaxPendingDatagramsPerFlow, "MaxPendingDatagramsPerFlow must be between 1 and 1024.");
        Lingran.MsQuic.Hosting.MsQuicHostTimeouts.RequireBoundedPositive(OpenTimeout, nameof(OpenTimeout));
        Lingran.MsQuic.Hosting.MsQuicHostTimeouts.RequireBoundedPositive(AuthorizationTimeout, nameof(AuthorizationTimeout));
        Lingran.MsQuic.Hosting.MsQuicHostTimeouts.RequireBoundedPositive(ConnectTimeout, nameof(ConnectTimeout));
        Lingran.MsQuic.Hosting.MsQuicHostTimeouts.RequireBoundedPositive(IdleTimeout, nameof(IdleTimeout));
        Lingran.MsQuic.Hosting.MsQuicHostTimeouts.RequireBoundedPositive(MaxFlowLifetime, nameof(MaxFlowLifetime));
        Lingran.MsQuic.Hosting.MsQuicHostTimeouts.RequireBoundedPositive(CleanupTimeout, nameof(CleanupTimeout));
    }
}
