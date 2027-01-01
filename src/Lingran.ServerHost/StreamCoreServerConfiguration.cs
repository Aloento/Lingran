using System.Net;
using Lingran.Auth;
using Lingran.Config;
using Lingran.Exit;
using Lingran.StreamCore;
using Lingran.StreamCore.Security;

namespace Lingran.ServerHost;

/// <summary>Validated, value-free mapping of the streamCoreV1 quicStream profile into host-owned services.</summary>
internal sealed class StreamCoreServerSettings
{
    internal required IPAddress BindAddress { get; init; }
    internal required int Port { get; init; }
    internal required int MaxConcurrentFlows { get; init; }
    internal required BearerTokenService Authenticator { get; init; }
    internal required ITcpExitAuthorizer Authorizer { get; init; }
    internal required ITcpExitConnector Connector { get; init; }
    internal TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(10);
    internal TimeSpan RequestTimeout { get; init; } = TimeSpan.FromSeconds(10);
    internal TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(10);
    internal TimeSpan AdmissionTimeout { get; init; } = TimeSpan.FromSeconds(10);
    internal int StreamBufferSize { get; init; } = 16 * 1024;
    internal ProtocolConfig ProtocolConfig { get; init; } = new();
    internal StreamCoreTlsBackend TlsBackend { get; init; } = StreamCoreTlsBackend.Auto;
}

internal sealed record StreamCoreConfiguredSettings(
    StreamCoreServerSettings? Settings, IReadOnlyList<HostDiagnostic> Diagnostics)
{
    internal bool Succeeded => Settings is not null && Diagnostics.Count == 0;

    internal static StreamCoreConfiguredSettings Fail(string code, string path, string message)
        => new(null, [new HostDiagnostic(code, path, message)]);
}

/// <summary>
/// Maps the explicit server quicStream profile streamCoreV1 to the shared UDP StreamCore listener. The
/// token store must already exist and be readable; bearer admission, destination allow-list and TCP
/// exit connector are the existing unchanged services. QUIC-only opt-ins (UDP exit, DATAGRAM, QUIC-FEC/1,
/// QUIC-UDP-FEC/1, HTTP/3 cover, u2 look, TLS 1.2) are rejected fail-closed. Diagnostics are value-free.
/// </summary>
internal static class StreamCoreServerConfiguration
{
    internal const string CarrierName = "StreamCoreV1";
    internal const string AlpnText = "ts1-streamcore/1";
    internal const int MaxSessions = 1024;

    internal static async Task<StreamCoreConfiguredSettings> CreateAsync(
        ServerConfig configuration, ServerHostOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(options);
        ServerQuicStreamConfig? configured = configuration.QuicStream;
        if (configured is null)
        {
            return StreamCoreConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream",
                "A quicStream server configuration section is required.");
        }
        if (configured.Profile != QuicStreamProfile.StreamCoreV1)
        {
            return StreamCoreConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.profile",
                "The StreamCoreV1 server configuration requires quicStream.profile=streamCoreV1.");
        }
        if (!Enum.IsDefined(configured.TlsBackend))
        {
            return StreamCoreConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.tlsBackend",
                "The StreamCoreV1 TLS backend must be auto, platform or portable.");
        }
        StreamCoreTlsBackend tlsBackend = configured.TlsBackend switch
        {
            QuicStreamTlsBackend.Auto => StreamCoreTlsBackend.Auto,
            QuicStreamTlsBackend.Platform => StreamCoreTlsBackend.Platform,
            QuicStreamTlsBackend.Portable => StreamCoreTlsBackend.Portable,
            _ => throw new InvalidOperationException("Unknown StreamCoreV1 TLS backend."),
        };
        if (options.AllowTls12Compatibility)
        {
            return StreamCoreConfiguredSettings.Fail(HostErrorCodes.QuicStreamTls12Conflict, "$.quicStream",
                "StreamCoreV1 requires TLS 1.3; disable AllowTls12Compatibility or omit quicStream.");
        }
        if (options.EnableQuicFec is not null || options.QuicFec is not null || options.UdpFec is not null)
        {
            return StreamCoreConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream",
                "QUIC-FEC/QUIC-UDP-FEC flags or overrides are not supported with the streamCoreV1 profile.");
        }
        if (configured.UdpExit is not null)
        {
            return StreamCoreConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.udpExit",
                "StreamCoreV1 has no UDP exit; quicStream.udpExit is not allowed.");
        }
        if (!Equals(configured.Fec, new QuicStreamFecConfig()))
        {
            return StreamCoreConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.fec",
                "StreamCoreV1 does not use QUIC-FEC/1; quicStream.fec must keep its defaults.");
        }
        if (!Equals(configured.UdpFec, new QuicStreamUdpFecConfig()))
        {
            return StreamCoreConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.udpFec",
                "StreamCoreV1 does not use QUIC-UDP-FEC/1; quicStream.udpFec must keep its defaults.");
        }
        if (configured.Port is < 1 or > 65535)
        {
            return StreamCoreConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.port",
                "The StreamCoreV1 listener port must be in 1..65535.");
        }
        if (configured.MaxConcurrentFlows is < 1 or > MaxSessions)
        {
            return StreamCoreConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.maxConcurrentFlows",
                "StreamCoreV1 admits one proxied TCP flow per transport session; maxConcurrentFlows must be in 1..1024.");
        }

        JsonFileBearerTokenStore store;
        try
        {
            string directory = configured.TokenStoreDirectory;
            if (!Path.IsPathFullyQualified(directory) || !Directory.Exists(directory))
            {
                return StreamCoreConfiguredSettings.Fail(HostErrorCodes.QuicStreamCredentialStoreUnavailable,
                    "$.quicStream.tokenStoreDirectory",
                    "The configured bearer credential store directory must already exist; no directory was created.");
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
            return StreamCoreConfiguredSettings.Fail(HostErrorCodes.QuicStreamCredentialStoreUnavailable,
                "$.quicStream.tokenStoreDirectory",
                "The configured bearer credential store could not be opened or read (" + exception.GetType().Name + ").");
        }

        if (!IPAddress.TryParse(configured.Bind, out IPAddress? address) || address is null)
        {
            return StreamCoreConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.bind",
                "The StreamCoreV1 listener address must be an IP literal.");
        }
        try
        {
            RateControlMode rateMode = options.StreamCoreRateControlMode ?? RateControlMode.Fate;
            double brutalRateMbps = rateMode == RateControlMode.Brutal ? options.StreamCoreBrutalRateMbps ?? 0.0 : 0.0;
            if (options.StreamCoreBrutalRateMbps is not null && rateMode != RateControlMode.Brutal)
            {
                return StreamCoreConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.rateControl",
                    "The StreamCoreV1 fixed rate requires rate-control mode brutal.");
            }
            var protocolConfig = new ProtocolConfig
            {
                RateControlMode = rateMode,
                BrutalRateMbps = brutalRateMbps,
            };
            protocolConfig.Validate();
            var settings = new StreamCoreServerSettings
            {
                BindAddress = address,
                Port = options.UseEphemeralPortsForTesting ? 0 : configured.Port,
                MaxConcurrentFlows = configured.MaxConcurrentFlows,
                Authenticator = new BearerTokenService(store),
                Authorizer = new TcpExitAllowlistAuthorizer(configured.Allow),
                Connector = new SocketTcpExitConnector(),
                ProtocolConfig = protocolConfig,
                TlsBackend = tlsBackend,
            };
            if (settings.BindAddress.AddressFamily is not (System.Net.Sockets.AddressFamily.InterNetwork or System.Net.Sockets.AddressFamily.InterNetworkV6))
            {
                return StreamCoreConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.bind",
                    "The StreamCoreV1 listener address must be IPv4 or IPv6.");
            }
            return new StreamCoreConfiguredSettings(settings, []);
        }
        catch (Exception exception) when (exception is ArgumentException or InvalidOperationException or NotSupportedException)
        {
            return StreamCoreConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream",
                "The StreamCoreV1 options were rejected (" + exception.GetType().Name + ").");
        }
    }
}
