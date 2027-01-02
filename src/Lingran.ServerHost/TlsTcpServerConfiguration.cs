using System.Net;
using Lingran.Auth;
using Lingran.Config;
using Lingran.Exit;
using Lingran.TlsTcp;

namespace Lingran.ServerHost;

/// <summary>Validated, value-free mapping of the explicit tlsTcp quicStream profile into host-owned services.</summary>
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
    internal IUdpExitAuthorizer UdpAuthorizer { get; init; } = DenyAllUdpExitAuthorizer.Instance;
    internal IUdpExitConnector? UdpConnector { get; init; }
    internal IIcmpExitAuthorizer IcmpAuthorizer { get; init; } = DenyAllIcmpExitAuthorizer.Instance;
    internal IIcmpExitConnector? IcmpConnector { get; init; }
    internal TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(10);
    internal TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(10);
    internal TimeSpan AdmissionTimeout { get; init; } = TimeSpan.FromSeconds(10);
    internal TimeSpan IdleTimeout { get; init; } = TimeSpan.FromSeconds(120);
    internal int RelayBufferSize { get; init; } = 256 * 1024;
}

internal sealed record TlsTcpConfiguredSettings(
    TlsTcpServerSettings? Settings, IReadOnlyList<HostDiagnostic> Diagnostics)
{
    internal bool Succeeded => Settings is not null && Diagnostics.Count == 0;

    internal static TlsTcpConfiguredSettings Fail(string code, string path, string message)
        => new(null, [new HostDiagnostic(code, path, message)]);
}

/// <summary>
/// Maps the explicit server quicStream profile tlsTcp to the real TCP/TLS 1.3 TLS-TCP listener. The token store
/// must already exist and be readable; StreamCore bearer admission, destination allow-list and TCP exit connector are
/// the existing services. TLS-TCP carries TCP exit flows only and exposes no UDP data plane.
/// </summary>
internal static class TlsTcpServerConfiguration
{
    internal const string CarrierName = "TLS-TCP";
    internal const string AlpnText = TlsTcpProtocol.Alpn;

    internal static async Task<TlsTcpConfiguredSettings> CreateAsync(
        ServerConfig configuration, ServerHostOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(options);
        ServerQuicStreamConfig? configured = configuration.QuicStream;
        if (configured is null)
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream", "A quicStream server configuration section is required.");
        if (configured.Profile != QuicStreamProfile.TlsTcp)
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.profile", "The TLS-TCP server configuration requires quicStream.profile=tlsTcp.");
        if (options.AllowTls12Compatibility)
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamTls12Conflict, "$.quicStream", "TLS-TCP requires TLS 1.3; disable AllowTls12Compatibility or omit quicStream.");
        if (configured.Port is < 1 or > 65535)
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.port", "The TLS-TCP listener port must be in 1..65535.");
        if (configured.MaxConcurrentSessions is < ConfigLimits.MinQuicStreamConcurrentSessions or > ConfigLimits.MaxQuicStreamConcurrentSessions)
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.maxConcurrentSessions", "The TLS-TCP maxConcurrentSessions value is outside the supported range.");
        if (configured.MaxConcurrentFlowsPerConnection is < ConfigLimits.MinQuicStreamFlowsPerConnection or > ConfigLimits.MaxQuicStreamFlowsPerConnection)
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.maxConcurrentFlowsPerConnection", "The TLS-TCP maxConcurrentFlowsPerConnection value is outside the supported range.");
        if (configured.MaxConcurrentFlows is < ConfigLimits.MinQuicStreamFlows or > ConfigLimits.MaxQuicStreamFlows)
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.maxConcurrentFlows", "The TLS-TCP maxConcurrentFlows value is outside the supported range.");
        if (configured.TlsTcpFlowWindowBytes is < ConfigLimits.MinTlsTcpFlowWindowBytes or > ConfigLimits.MaxTlsTcpFlowWindowBytes)
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.tlsTcpFlowWindowBytes", "The TLS-TCP flow receive window must be in 4096..16777216 bytes.");
        long effectiveFlows = Math.Min(configured.MaxConcurrentFlows, (long)configured.MaxConcurrentSessions * configured.MaxConcurrentFlowsPerConnection);
        long tlsTcpBudget = Math.Min(configured.ReceiveWindowBudgetBytes, 256L * 1024 * 1024);
        if (effectiveFlows * configured.TlsTcpFlowWindowBytes > tlsTcpBudget)
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.receiveWindowBudgetBytes", "The TLS-TCP flow receive-window budget is exceeded by max concurrent flows x tlsTcpFlowWindowBytes (TLS-TCP server budget is capped at 256 MiB).");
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
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.bind", "The TLS-TCP listener address must be an IP literal.");
        if (address.AddressFamily is not (System.Net.Sockets.AddressFamily.InterNetwork or System.Net.Sockets.AddressFamily.InterNetworkV6))
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.bind", "The TLS-TCP listener address must be IPv4 or IPv6.");
        try
        {
            var exitAllowlist = new UdpExitAllowlistAuthorizer(configured.Allow);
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
                UdpAuthorizer = exitAllowlist,
                UdpConnector = new SocketUdpExitConnector(),
                IcmpAuthorizer = exitAllowlist,
                IcmpConnector = new SystemIcmpExitConnector(),
            };
            return new TlsTcpConfiguredSettings(settings, []);
        }
        catch (Exception exception) when (exception is ArgumentException or InvalidOperationException or NotSupportedException)
        {
            return TlsTcpConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream", "The TLS-TCP options were rejected (" + exception.GetType().Name + ").");
        }
    }
}
