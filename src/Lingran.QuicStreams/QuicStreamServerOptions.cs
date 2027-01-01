using System.Net;
using Lingran.Auth;
using Lingran.Config;
using Lingran.Exit;
using Lingran.MsQuic.Hosting;

namespace Lingran.QuicStreams;

/// <summary>
/// Explicit options for the opt-in HTTP/3 cover/anti-detection tunnel handler embedded in the
/// public cover listener. Kestrel owns the QUIC transport, so this type carries only admission,
/// authorization, connector and capacity/timeout settings. It is never the default data plane.
/// </summary>
public sealed record QuicStreamServerOptions
{
    /// <summary>Wire profile. Must be <see cref="QuicStreamProfile.Http3Exit"/>; defaults to it.</summary>
    public QuicStreamProfile Profile { get; init; } = QuicStreamProfile.Http3Exit;

    /// <summary>Endpoint used for configuration/listener matching. No dedicated QUIC listener is started by this type.</summary>
    public IPEndPoint ListenEndPoint { get; init; } = new(IPAddress.Loopback, 0);

    /// <summary>Existing bearer token service used for HTTP/3 tunnel admission. Required.</summary>
    public BearerTokenService? Authenticator { get; init; }

    /// <summary>Existing per-destination authorizer consulted before every connector call. Default deny-all.</summary>
    public ITcpExitAuthorizer Authorizer { get; init; } = DenyAllTcpExitAuthorizer.Instance;

    /// <summary>Existing TCP exit connector used after authorization. Default plain TCP socket connector.</summary>
    public ITcpExitConnector Connector { get; init; } = new SocketTcpExitConnector();

    /// <summary>Bound on unauthenticated plus active admission slots. Defaults to 4; valid range 1..32.</summary>
    public int MaxConcurrentSessions { get; init; } = ConfigDefaults.QuicStreamMaxConcurrentSessions;

    /// <summary>Application live-flow bound per connection. Defaults to 64; valid range 1..256.</summary>
    public int MaxConcurrentFlowsPerConnection { get; init; } = ConfigDefaults.QuicStreamMaxConcurrentFlowsPerConnection;

    /// <summary>Global live-flow bound across connections. Defaults to 64; valid range 1..4096.</summary>
    public int MaxConcurrentFlows { get; init; } = ConfigDefaults.QuicStreamMaxConcurrentFlows;

    /// <summary>Deadline for the injected connector to establish the destination connection. Default 10 seconds.</summary>
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Per-flow per-direction relay buffer size. Default 16 KiB; 16 KiB through 1 MiB.</summary>
    public int StreamBufferSize { get; init; } = 16 * 1024;

    /// <summary>Validates the HTTP/3 tunnel options. No dedicated listener certificate is required because the cover host owns TLS.</summary>
    public void Validate() => Validate(requireCertificate: false);

    internal void Validate(bool requireCertificate)
    {
        _ = requireCertificate;
        if (Profile != QuicStreamProfile.Http3Exit)
            throw new ArgumentException("The QUIC-STREAM/1 MsQuic data plane has been removed. QuicStreamServerOptions only supports the explicit http3Exit cover/anti-detection profile; use StreamCoreServerHost or TlsTcpServerHost for product carriers.", nameof(Profile));
        ArgumentNullException.ThrowIfNull(ListenEndPoint);
        if (Authenticator is null) throw new ArgumentException("A real BearerTokenService authenticator is required.", nameof(Authenticator));
        if (Authorizer is null) throw new ArgumentException("A TCP exit authorizer is required.", nameof(Authorizer));
        if (Connector is null) throw new ArgumentException("A TCP exit connector is required.", nameof(Connector));
        if (MaxConcurrentSessions is < 1 or > 32)
            throw new ArgumentOutOfRangeException(nameof(MaxConcurrentSessions), MaxConcurrentSessions, "MaxConcurrentSessions must be between 1 and 32.");
        if (MaxConcurrentFlowsPerConnection is < 1 or > 256)
            throw new ArgumentOutOfRangeException(nameof(MaxConcurrentFlowsPerConnection), MaxConcurrentFlowsPerConnection, "MaxConcurrentFlowsPerConnection must be between 1 and 256.");
        if (MaxConcurrentFlows is < 1 or > 4096)
            throw new ArgumentOutOfRangeException(nameof(MaxConcurrentFlows), MaxConcurrentFlows, "MaxConcurrentFlows must be between 1 and 4096.");
        MsQuicHostTimeouts.RequireBoundedPositive(ConnectTimeout, nameof(ConnectTimeout));
        if (StreamBufferSize is < 16 * 1024 or > 1024 * 1024)
            throw new ArgumentOutOfRangeException(nameof(StreamBufferSize), StreamBufferSize, "StreamBufferSize must be between 16384 and 1048576 bytes.");
    }
}
