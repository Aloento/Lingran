using System.Globalization;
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
    internal int MaxConcurrentSessions { get; init; } = ConfigDefaults.QuicStreamMaxConcurrentSessions;
    internal int MaxConcurrentFlowsPerConnection { get; init; } = ConfigDefaults.QuicStreamMaxConcurrentFlowsPerConnection;
    internal int TlsTcpFlowWindowBytes { get; init; } = ConfigDefaults.TlsTcpFlowWindowBytes;
    internal bool TlsTcpFallbackEnabled { get; init; }
    internal required BearerTokenService Authenticator { get; init; }
    internal required ITcpExitAuthorizer Authorizer { get; init; }
    internal required ITcpExitConnector Connector { get; init; }
    internal IUdpExitAuthorizer UdpAuthorizer { get; init; } = DenyAllUdpExitAuthorizer.Instance;
    internal IUdpExitConnector? UdpConnector { get; init; }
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
/// Maps the server quicStream profile streamCoreV1 to the shared UDP StreamCore listener. The token
/// store must exist and be readable; bearer admission, destination allow-list and TCP exit connector
/// are the existing services. Unsupported options are rejected fail-closed; diagnostics are value-free.
/// </summary>
internal static class StreamCoreServerConfiguration
{
    internal const string CarrierName = "StreamCoreV1";
    internal const string AlpnText = StreamCoreTlsProtocol.AlpnText;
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
        if (configured.TcpFallback == false && configured.TlsTcpFlowWindowBytes != ConfigDefaults.TlsTcpFlowWindowBytes)
        {
            return StreamCoreConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.tlsTcpFlowWindowBytes",
                "tlsTcpFlowWindowBytes is only consumed when streamCoreV1 TCP fallback is enabled.");
        }
        if (configured.MaxConcurrentSessions is < ConfigLimits.MinQuicStreamConcurrentSessions or > ConfigLimits.MaxQuicStreamConcurrentSessions)
        {
            return StreamCoreConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.maxConcurrentSessions",
                "The StreamCoreV1 maxConcurrentSessions value is outside the supported range.");
        }
        if (configured.MaxConcurrentFlowsPerConnection is < ConfigLimits.MinQuicStreamFlowsPerConnection or > ConfigLimits.MaxQuicStreamFlowsPerConnection)
        {
            return StreamCoreConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.maxConcurrentFlowsPerConnection",
                "The StreamCoreV1 maxConcurrentFlowsPerConnection value is outside the supported range.");
        }
        if (configured.TcpFallbackEnabled)
        {
            if (configured.TlsTcpFlowWindowBytes is < ConfigLimits.MinTlsTcpFlowWindowBytes or > ConfigLimits.MaxTlsTcpFlowWindowBytes)
            {
                return StreamCoreConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.tlsTcpFlowWindowBytes",
                    "The T1 fallback flow receive window must be in 4096..16777216 bytes.");
            }
            long effectiveFlows = Math.Min(configured.MaxConcurrentFlows, (long)configured.MaxConcurrentSessions * configured.MaxConcurrentFlowsPerConnection);
            long t1Budget = Math.Min(configured.ReceiveWindowBudgetBytes, 256L * 1024 * 1024);
            if (effectiveFlows * configured.TlsTcpFlowWindowBytes > t1Budget)
            {
                return StreamCoreConfiguredSettings.Fail(HostErrorCodes.QuicStreamOptionsInvalid, "$.quicStream.receiveWindowBudgetBytes",
                    "The T1 fallback flow receive-window budget is exceeded by max concurrent flows x tlsTcpFlowWindowBytes (T1 server budget is capped at 256 MiB).");
            }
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
                // Diagnostic environment overrides; unset reproduces product defaults.
            string? diagSymbolRaw = Environment.GetEnvironmentVariable("LINGRAN_STREAMCORE_DIAG_SYMBOL");
            int? diagSymbol = int.TryParse(diagSymbolRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedSymbol) ? parsedSymbol : null;
            string? diagFactorRaw = Environment.GetEnvironmentVariable("LINGRAN_STREAMCORE_DIAG_FLOW_FACTOR");
            double? diagFactor = double.TryParse(diagFactorRaw, NumberStyles.Float, CultureInfo.InvariantCulture, out double parsedFactor) ? parsedFactor : null;
            string? diagFloorRaw = Environment.GetEnvironmentVariable("LINGRAN_STREAMCORE_DIAG_FLOW_FLOOR_KIB");
            long? diagFloorBytes = long.TryParse(diagFloorRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsedFloor) ? parsedFloor << 10 : null;
            string? diagBurstRaw = Environment.GetEnvironmentVariable("LINGRAN_STREAMCORE_DIAG_BURST");
            int? diagBurst = int.TryParse(diagBurstRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedBurst) ? parsedBurst : null;
            var protocolDefaults = new ProtocolConfig();
            var protocolConfig = new ProtocolConfig
            {
                RateControlMode = rateMode,
                BrutalRateMbps = brutalRateMbps,
                EnableWireV3 = Environment.GetEnvironmentVariable("LINGRAN_STREAMCORE_DIAG_V2") != "1",
                EnableSharedBatchReceive = Environment.GetEnvironmentVariable("LINGRAN_STREAMCORE_DIAG_ASYNC") != "1",
                SymbolBytes = diagSymbol ?? protocolDefaults.SymbolBytes,
                FlowWindowRttFactor = diagFactor ?? protocolDefaults.FlowWindowRttFactor,
                FlowWindowMinBytes = diagFloorBytes ?? protocolDefaults.FlowWindowMinBytes,
                BurstPackets = diagBurst ?? protocolDefaults.BurstPackets,
            };
            protocolConfig.Validate();
            string? diagRelayRaw = Environment.GetEnvironmentVariable("LINGRAN_STREAMCORE_DIAG_RELAY_KIB");
            int relaySocketBufferBytes = int.TryParse(diagRelayRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedRelayKib) && parsedRelayKib is >= 4 and <= 16384
                ? parsedRelayKib * 1024
                : 128 * 1024;
            var settings = new StreamCoreServerSettings
            {
                BindAddress = address,
                Port = options.UseEphemeralPortsForTesting ? 0 : configured.Port,
                MaxConcurrentFlows = configured.MaxConcurrentFlows,
                MaxConcurrentSessions = configured.MaxConcurrentSessions,
                MaxConcurrentFlowsPerConnection = configured.MaxConcurrentFlowsPerConnection,
                TlsTcpFlowWindowBytes = configured.TlsTcpFlowWindowBytes,
                TlsTcpFallbackEnabled = configured.TcpFallbackEnabled,
                Authenticator = new BearerTokenService(store),
                Authorizer = new TcpExitAllowlistAuthorizer(configured.Allow),
                Connector = new SocketTcpExitConnector(relaySocketBufferBytes),
                UdpAuthorizer = new UdpExitAllowlistAuthorizer(configured.Allow),
                UdpConnector = new SocketUdpExitConnector(),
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
