using System.Net;
using Lingran.Auth;
using Lingran.Config;
using Lingran.Exit;
using Lingran.TlsTcp;

namespace Lingran.ServerHost;

/// <summary>Validated, value-free mapping of the explicit tlsTcpV1 quicStream profile into host-owned services.</summary>
internal sealed class TlsTcpServerSettings
{
    internal required IPAddress BindAddress { get; init; }
    internal required int Port { get; init; }
    internal required int MaxConcurrentSessions { get; init; }
    internal required int MaxConcurrentFlowsPerConnection { get; init; }
    internal required int MaxConcurrentFlows { get; init; }
    internal required int FlowReceiveWindowBytes { get; init; }
    internal required BearerTokenService Authenticator { get; init; }
    internal required ITcpExitAuthorizer Authorizer { get; init; }
    internal required ITcpExitConnector Connector { get; init; }
    internal TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(10);
    internal TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(10);
    internal TimeSpan AdmissionTimeout { get; init; } = TimeSpan.FromSeconds(10);
    internal TimeSpan IdleTimeout { get; init; } = TimeSpan.FromSeconds(120);
    internal int RelayBufferSize { get; init; } = 16 * 1024;
}

internal sealed record TlsTcpConfiguredSettings(
    TlsTcpServerSettings? Settings, IReadOnlyList<HostDiagnostic> Diagnostics)
{
    internal bool Succeeded => Settings is not null && Diagnostics.Count == 0;

    internal static TlsTcpConfiguredSettings Fail(string code, string path, string message)
        => new(null, [new HostDiagnostic(code, path, message)]);
}

/// <summary>
/// Maps the explicit server quicStream profile tlsTcpV1 to the real TCP/TLS 1.3 T1 listener. The token store
/// must already exist and be readable; TS1Q bearer admission, destination allow-list and TCP exit connector are
/// the existing unchanged services. UDP exit, QUIC-FEC/1, QUIC-UDP-FEC/1, TLS 1.2 compatibility and QUIC-only
/// tuning are rejected fail-closed. T1 carries TCP exit flows only and exposes no UDP data plane.
/// </summary>
internal static class TlsTcpServerConfiguration
{
    internal const string CarrierName = "T1/TLS-TCP";
    internal const string AlpnText = TlsTcpProtocol.Alpn;

    internal static async Task<TlsTcpConfiguredSettings> CreateAsync(
        ServerConfig configuration, ServerHostOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(options);
        ServerQuicStreamConfig? configured = configuration.QuicStream;
        if (configured is null)
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream", "A quicStream server configuration section is required.");
        if (configured.Profile != QuicStreamProfile.TlsTcpV1)
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.profile", "The T1 server configuration requires quicStream.profile=tlsTcpV1.");
        if (options.AllowTls12Compatibility)
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamTls12Conflict, "$.quicStream", "T1/TLS-TCP requires TLS 1.3; disable AllowTls12Compatibility or omit quicStream.");
        if (options.EnableQuicFec is not null || options.QuicFec is not null || options.UdpFec is not null)
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream", "QUIC-FEC/QUIC-UDP-FEC flags or overrides are not supported with the tlsTcpV1 profile.");
        if (configured.UdpExit is not null)
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.udpExit", "T1 carries TCP exit flows only; quicStream.udpExit is not allowed.");
        if (!Equals(configured.Fec, new QuicStreamFecConfig()))
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.fec", "T1 does not use QUIC-FEC/1; quicStream.fec must keep its defaults.");
        if (!Equals(configured.UdpFec, new QuicStreamUdpFecConfig()))
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.udpFec", "T1 does not use QUIC-UDP-FEC/1; quicStream.udpFec must keep its defaults.");
        if (configured.StreamReceiveWindowBytes != ConfigDefaults.QuicStreamStreamReceiveWindowBytes)
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.streamReceiveWindowBytes", "T1 uses kernel TCP flow control; quicStream.streamReceiveWindowBytes must keep its default.");
        if (configured.ConnectionFlowControlWindowBytes != ConfigDefaults.QuicStreamConnectionFlowControlWindowBytes)
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.connectionFlowControlWindowBytes", "T1 uses kernel TCP flow control; quicStream.connectionFlowControlWindowBytes must keep its default.");
        if (configured.CongestionControl != QuicStreamCongestionControl.Cubic)
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.congestionControl", "T1 uses the kernel TCP congestion controller; quicStream.congestionControl must keep its default.");
        if (configured.Port is < 1 or > 65535)
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.port", "The T1 listener port must be in 1..65535.");
        if (configured.MaxConcurrentSessions is < ConfigLimits.MinQuicStreamConcurrentSessions or > ConfigLimits.MaxQuicStreamConcurrentSessions)
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.maxConcurrentSessions", "The T1 maxConcurrentSessions value is outside the supported range.");
        if (configured.MaxConcurrentFlowsPerConnection is < ConfigLimits.MinQuicStreamFlowsPerConnection or > ConfigLimits.MaxQuicStreamFlowsPerConnection)
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.maxConcurrentFlowsPerConnection", "The T1 maxConcurrentFlowsPerConnection value is outside the supported range.");
        if (configured.MaxConcurrentFlows is < ConfigLimits.MinQuicStreamFlows or > ConfigLimits.MaxQuicStreamFlows)
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.maxConcurrentFlows", "The T1 maxConcurrentFlows value is outside the supported range.");
        if (configured.StreamReceiveBufferBytes != ConfigDefaults.QuicStreamStreamReceiveBufferBytes)
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.streamReceiveBufferBytes", "T1 does not use the QUIC stream receive buffer; set tlsTcpFlowWindowBytes for the T1 flow window.");
        if (configured.TlsTcpFlowWindowBytes is < ConfigLimits.MinTlsTcpFlowWindowBytes or > ConfigLimits.MaxTlsTcpFlowWindowBytes)
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.tlsTcpFlowWindowBytes", "The T1 flow receive window must be in 4096..16777216 bytes.");
        long effectiveFlows = Math.Min(configured.MaxConcurrentFlows, (long)configured.MaxConcurrentSessions * configured.MaxConcurrentFlowsPerConnection);
        if (effectiveFlows * configured.TlsTcpFlowWindowBytes > configured.ReceiveWindowBudgetBytes)
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.receiveWindowBudgetBytes", "The T1 flow receive-window budget is exceeded by max concurrent flows x tlsTcpFlowWindowBytes.");
        JsonFileBearerTokenStore store;
        try
        {
            string directory = configured.TokenStoreDirectory;
            if (!Path.IsPathFullyQualified(directory) || !Directory.Exists(directory))
                return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamCredentialStoreUnavailable, "$.quicStream.tokenStoreDirectory", "The configured bearer credential store directory must already exist; no directory was created.");
            store = new JsonFileBearerTokenStore(directory);
            await store.ListAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception exception)
        {
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamCredentialStoreUnavailable, "$.quicStream.tokenStoreDirectory", "The configured bearer credential store could not be opened or read (" + exception.GetType().Name + ").");
        }
        if (!IPAddress.TryParse(configured.Bind, out IPAddress? address) || address is null)
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.bind", "The T1 listener address must be an IP literal.");
        if (address.AddressFamily is not (System.Net.Sockets.AddressFamily.InterNetwork or System.Net.Sockets.AddressFamily.InterNetworkV6))
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.bind", "The T1 listener address must be IPv4 or IPv6.");
        try
        {
            var settings = new TlsTcpServerSettings
            {
                BindAddress = address,
                Port = options.UseEphemeralPortsForTesting ? 0 : configured.Port,
                MaxConcurrentSessions = configured.MaxConcurrentSessions,
                MaxConcurrentFlowsPerConnection = configured.MaxConcurrentFlowsPerConnection,
                MaxConcurrentFlows = configured.MaxConcurrentFlows,
                FlowReceiveWindowBytes = configured.TlsTcpFlowWindowBytes,
                RelayBufferSize = 256 * 1024,
                Authenticator = new BearerTokenService(store),
                Authorizer = new TcpExitAllowlistAuthorizer(configured.Allow),
                Connector = new SocketTcpExitConnector(),
            };
            return new TlsTcpConfiguredSettings(settings, []);
        }
        catch (Exception exception) when (exception is ArgumentException or InvalidOperationException or NotSupportedException)
        {
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream", "The T1 options were rejected (" + exception.GetType().Name + ").");
        }
    }
}
