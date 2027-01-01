using System.Net;
using Lingran.Auth;
using Lingran.Config;
using Lingran.Exit;
using Lingran.QuicStreams;

namespace Lingran.ServerHost;

/// <summary>Result of mapping the validated server quicStream section into real host options.</summary>
internal sealed record QuicStreamConfiguredOptions(
    QuicStreamServerOptions? Options, IReadOnlyList<HostDiagnostic> Diagnostics)
{
    internal bool Succeeded => Options is not null && Diagnostics.Count == 0;
}

/// <summary>
/// Maps the explicit server quicStream http3Exit cover profile to the embedded HTTP/3 tunnel handler
/// options. The former QUIC-STREAM/1 listener, BBR/FEC/UDP exit and T1 fallback options have been removed.
/// The token store must already exist and be readable; the bearer authenticator, origin allow-list
/// authorizer and TCP exit connector are the existing unchanged services. Diagnostics are value-free.
/// </summary>
internal static class QuicStreamServerConfiguration
{
    internal const string CarrierName = "HTTP/3 exit (cover profile)";
    internal const string AlpnText = "h3";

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

        if (configured.Profile != QuicStreamProfile.Http3Exit)
        {
            return new QuicStreamConfiguredOptions(null, [new HostDiagnostic(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.profile",
                "Only the explicit http3Exit cover profile is served by QuicStreamServerHost; use StreamCoreServerHost (streamCoreV1) or TlsTcpServerHost (tlsTcpV1) for product carriers.")]);
        }
        if (options.AllowTls12Compatibility)
        {
            return new QuicStreamConfiguredOptions(null, [new HostDiagnostic(HostErrorCodes.QuicStreamTls12Conflict, "$.quicStream",
                "HTTP/3 requires TLS 1.3; disable AllowTls12Compatibility or omit quicStream.")]);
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
                    "$.quicStream.bind", "The HTTP/3 exit listener address must be an IP literal.")]);
            }

            var listenPort = options.UseEphemeralPortsForTesting ? 0 : configured.Port;
            var thinOptions = new QuicStreamServerOptions
            {
                Profile = QuicStreamProfile.Http3Exit,
                ListenEndPoint = new IPEndPoint(address, listenPort),
                Authenticator = new BearerTokenService(store),
                Authorizer = new TcpExitAllowlistAuthorizer(configured.Allow),
                Connector = new SocketTcpExitConnector(),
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
                "$.quicStream", "The HTTP/3 exit cover options were rejected (" + exception.GetType().Name + ").")]);
        }
    }
}
