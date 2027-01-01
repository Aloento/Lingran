using System.Net;
using Lingran.Auth;
using Lingran.Config;
using Lingran.Exit;
using Lingran.QuicStreams;
using Lingran.QuicFec;
using MsQuicAlgorithm = Meziantou.Framework.MsQuic.MsQuicCongestionControlAlgorithm;

namespace Lingran.ServerHost;

/// <summary>Result of mapping the validated server quicStream section into real host options.</summary>
internal sealed record QuicStreamConfiguredOptions(
    QuicStreamServerOptions? Options, IReadOnlyList<HostDiagnostic> Diagnostics)
{
    internal bool Succeeded => Options is not null && Diagnostics.Count == 0;
}

/// <summary>
/// Maps the explicit server quicStream section to the QUIC-STREAM/1 listener options. The token store
/// must already exist and be readable; the bearer authenticator, origin allow-list authorizer and
/// TCP exit connector are the existing unchanged services. Diagnostics are value-free.
/// </summary>
internal static class QuicStreamServerConfiguration
{
    internal const string CarrierName = "QUIC-STREAM/1";
    internal const string AlpnText = "ts1-quic-stream/1";

    internal static async Task<QuicStreamConfiguredOptions> CreateAsync(
        ServerConfig configuration, ServerHostOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(options);
        ServerQuicStreamConfig? configured = configuration.QuicStream;
        if (configured is null)
        {
            return new QuicStreamConfiguredOptions(null, [new HostDiagnostic(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream",
                "A quicStream server configuration section is required.")]);
        }


        if (configured.Profile == QuicStreamProfile.StreamCoreV1)
        {
            return new QuicStreamConfiguredOptions(null, [new HostDiagnostic(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.profile",
                "The streamCoreV1 profile is not served by the QUIC-STREAM/1 MsQuic host; use StreamCoreServerHost.")]);
        }
        if (options.AllowTls12Compatibility)
        {
            return new QuicStreamConfiguredOptions(null, [new HostDiagnostic(HostErrorCodes.QuicStreamTls12Conflict, "$.quicStream",
                "QUIC-STREAM/1 requires TLS 1.3; disable AllowTls12Compatibility or omit quicStream.")]);
        }

        JsonFileBearerTokenStore store;
        try
        {
            string directory = configured.TokenStoreDirectory;
            if (!Path.IsPathFullyQualified(directory) || !Directory.Exists(directory))
            {
                return new QuicStreamConfiguredOptions(null, [new HostDiagnostic(HostErrorCodes.QuicStreamCredentialStoreUnavailable,
                    "$.quicStream.tokenStoreDirectory",
                    "The configured bearer credential store directory must already exist; no directory was created.")]);
            }
            store = new JsonFileBearerTokenStore(directory);
            await store.ListAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            return new QuicStreamConfiguredOptions(null, [new HostDiagnostic(HostErrorCodes.QuicStreamCredentialStoreUnavailable,
                "$.quicStream.tokenStoreDirectory",
                "The configured bearer credential store could not be opened or read (" + exception.GetType().Name + ").")]);
        }

        try
        {
            if (!IPAddress.TryParse(configured.Bind, out IPAddress? address) || address is null)
            {
                return new QuicStreamConfiguredOptions(null, [new HostDiagnostic(HostErrorCodes.QuicStreamOptionsInvalid,
                    "$.quicStream.bind", "The QUIC-STREAM/1 listener address must be an IP literal.")]);
            }

            var listenPort = options.UseEphemeralPortsForTesting ? 0 : configured.Port;
            QuicFecOptions fecOptions = QuicFecConfiguration.Resolve(configured.Fec, options.EnableQuicFec, options.QuicFec, out string? fecError);
            if (fecError is not null)
            {
                return new QuicStreamConfiguredOptions(null, [new HostDiagnostic(HostErrorCodes.QuicStreamOptionsInvalid,
                    "$.quicStream.fec", "The QUIC-FEC/1 options were rejected: " + fecError)]);
            }
            Lingran.QuicFec.UdpFecOptions udpFecOptions = UdpFecConfiguration.Resolve(configured.UdpFec, options.UdpFec, out string? udpFecError);
            if (udpFecError is not null)
            {
                return new QuicStreamConfiguredOptions(null, [new HostDiagnostic(HostErrorCodes.QuicStreamOptionsInvalid,
                    "$.quicStream.udpFec", "The QUIC-UDP-FEC/1 options were rejected: " + udpFecError)]);
            }
            if (udpFecOptions.Enabled && configured.Profile == QuicStreamProfile.Http3Exit)
            {
                return new QuicStreamConfiguredOptions(null, [new HostDiagnostic(HostErrorCodes.QuicStreamOptionsInvalid,
                    "$.quicStream.udpFec", "QUIC-UDP-FEC/1 is not supported with the http3Exit profile.")]);
            }
            if (fecOptions.Enabled && udpFecOptions.Enabled)
            {
                return new QuicStreamConfiguredOptions(null, [new HostDiagnostic(HostErrorCodes.QuicStreamOptionsInvalid,
                    "$.quicStream.udpFec", "QUIC-FEC/1 and QUIC-UDP-FEC/1 cannot be enabled together.")]);
            }
            var thinOptions = new QuicStreamServerOptions
            {
                Profile = configured.Profile,
                TcpFallback = configured.TcpFallback,
                ListenEndPoint = new IPEndPoint(address, listenPort),
                Authenticator = new BearerTokenService(store),
                Authorizer = new TcpExitAllowlistAuthorizer(configured.Allow),
                Connector = new SocketTcpExitConnector(),
                EnableDatagrams = configured.UdpExit is not null,
                Fec = fecOptions,
                UdpFec = udpFecOptions,
                UdpAuthorizer = configured.UdpExit is null
                    ? DenyAllUdpExitAuthorizer.Instance
                    : new UdpExitAllowlistAuthorizer(configured.UdpExit.Allow),
                UdpConnector = new SocketUdpExitConnector(configured.UdpExit?.SocketReceiveBufferBytes
                    ?? SocketUdpExitConnector.DefaultSocketReceiveBufferBytes),
                StreamReceiveWindowBytes = configured.StreamReceiveWindowBytes,
                StreamReceiveBufferBytes = configured.StreamReceiveBufferBytes,
                TlsTcpFlowWindowBytes = configured.TlsTcpFlowWindowBytes,
                ConnectionFlowControlWindowBytes = configured.ConnectionFlowControlWindowBytes,
                ReceiveWindowBudgetBytes = configured.ReceiveWindowBudgetBytes,
                CongestionControlAlgorithm = configured.CongestionControl == QuicStreamCongestionControl.Bbr
                    ? MsQuicAlgorithm.Bbr : MsQuicAlgorithm.Cubic,
                BbrInflightGain = configured.BbrInflightGain,
                MaxConcurrentSessions = configured.MaxConcurrentSessions,
                MaxConcurrentFlowsPerConnection = configured.MaxConcurrentFlowsPerConnection,
                MaxConcurrentFlows = configured.MaxConcurrentFlows,
            };
            thinOptions.Validate(requireCertificate: false);
            return new QuicStreamConfiguredOptions(thinOptions, []);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception) when (exception is ArgumentException or InvalidOperationException or NotSupportedException)
        {
            return new QuicStreamConfiguredOptions(null, [new HostDiagnostic(HostErrorCodes.QuicStreamOptionsInvalid,
                "$.quicStream", "The QUIC-STREAM/1 options were rejected (" + exception.GetType().Name + ").")]);
        }
    }
}
