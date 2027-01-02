using System.Buffers;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography.X509Certificates;
using Lingran.Auth;
using Lingran.Config;
using Lingran.Cover;
using Lingran.Cover.Certificates;
using Lingran.Exit;
using Lingran.FastTcp.Appearance;
using Lingran.FastTcp.Raw;
using Lingran.StreamCore;
using Lingran.StreamCore.Carrier;
using Lingran.StreamCore.Security;
using Lingran.TlsTcp;
using Lingran.TlsTcp.Portable;
using ServerHostType = Lingran.ServerHost.ServerHost;

namespace Lingran.ServerHost;

/// <summary>Host-owned view of one authenticated per-flow StreamCore session (TLS in production, in-process in tests).</summary>
internal interface IStreamCoreHostSession : IAsyncDisposable
{
    ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default);
    ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default);
    ValueTask FlushAsync(CancellationToken cancellationToken = default);
    ValueTask CompleteWritingAsync(CancellationToken cancellationToken = default);
}

internal sealed class StreamCoreTlsHostSession : IStreamCoreHostSession
{
    private readonly StreamCoreTlsSession _session;

    internal StreamCoreTlsHostSession(StreamCoreTlsSession session) => _session = session;

    public ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        => _session.ReadAsync(buffer, cancellationToken);

    public ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        => _session.WriteAsync(buffer, cancellationToken);

    public async ValueTask FlushAsync(CancellationToken cancellationToken = default)
        => await _session.FlushAsync(cancellationToken).ConfigureAwait(false);

    public async ValueTask CompleteWritingAsync(CancellationToken cancellationToken = default)
        => await _session.CompleteWritingAsync(cancellationToken).ConfigureAwait(false);

    public ValueTask DisposeAsync() => _session.DisposeAsync();
}

/// <summary>One cloned cover-server certificate plus its supplied chain and handshake context, owned until disposed.</summary>
internal sealed class StreamCoreServerCertificate : IDisposable
{
    private readonly X509Certificate2 _certificate;
    private readonly IReadOnlyList<X509Certificate2> _chain;

    internal StreamCoreServerCertificate(X509Certificate2 certificate, IReadOnlyList<X509Certificate2> chain,
        SslStreamCertificateContext context, string fingerprint)
    {
        _certificate = certificate;
        _chain = chain;
        Context = context;
        Fingerprint = fingerprint;
    }

    internal X509Certificate2 Certificate => _certificate;
    internal IReadOnlyList<X509Certificate2> Chain => _chain;
    internal SslStreamCertificateContext Context { get; }
    internal string Fingerprint { get; }

    public void Dispose()
    {
        try { _certificate.Dispose(); } catch (Exception) { }
        foreach (X509Certificate2 item in _chain)
        {
            try { item.Dispose(); } catch (Exception) { }
        }
    }
}

/// <summary>
/// Lazily clones the cover host's current certificate snapshot for new StreamCore sessions. An unchanged
/// snapshot adds no per-session chain-building work; retired clones stay alive until the listener is disposed
/// so an in-flight TLS handshake never observes a disposed certificate. A cover certificate reload is visible
/// to subsequent StreamCore sessions without restarting the listener; established sessions keep their leaf.
/// <see cref="CurrentFingerprint"/> reports only the clone actually held for StreamCore handshakes (the single
/// authority), so it changes when the next session refreshes the clone rather than when the cover snapshot reloads.
/// </summary>
internal sealed class StreamCoreCoverCertificateSource : IAsyncDisposable
{
    private readonly CoverServer _coverServer;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly List<StreamCoreServerCertificate> _owned = [];
    private StreamCoreServerCertificate? _current;
    private bool _disposed;

    internal StreamCoreCoverCertificateSource(CoverServer coverServer) => _coverServer = coverServer;

    internal string? CurrentFingerprint => Volatile.Read(ref _current)?.Fingerprint;

    internal async ValueTask<StreamCoreServerCertificate> GetCurrentAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            CertificateSnapshot? snapshot = _coverServer.CurrentCertificateSnapshot;
            if (snapshot is null)
            {
                return _current ?? throw new InvalidOperationException(
                    "The cover host has no current server certificate to use for the StreamCore listener.");
            }
            if (_current is not null
                && string.Equals(_current.Fingerprint, snapshot.Sha256Fingerprint, StringComparison.OrdinalIgnoreCase))
            {
                return _current;
            }
            if (!_coverServer.TryCopyCurrentServerCertificate(out X509Certificate2? leaf,
                    out IReadOnlyList<X509Certificate2> chain, out SslStreamCertificateContext? context)
                || leaf is null || context is null)
            {
                return _current ?? throw new InvalidOperationException(
                    "The cover host has no current server certificate to use for the StreamCore listener.");
            }
            StreamCoreServerCertificate candidate;
            try
            {
                candidate = new StreamCoreServerCertificate(leaf, chain, context, snapshot.Sha256Fingerprint);
            }
            catch
            {
                leaf.Dispose();
                foreach (X509Certificate2 item in chain) item.Dispose();
                throw;
            }
            if (_current is not null && string.Equals(_current.Fingerprint, candidate.Fingerprint, StringComparison.Ordinal))
            {
                candidate.Dispose();
                return _current;
            }
            _owned.Add(candidate);
            _current = candidate;
            return candidate;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_disposed) return;
            _disposed = true;
            Interlocked.Exchange(ref _current, null);
            foreach (StreamCoreServerCertificate item in _owned)
            {
                try { item.Dispose(); } catch (Exception) { }
            }
            _owned.Clear();
        }
        finally
        {
            _gate.Release();
            _gate.Dispose();
        }
    }
}

/// <summary>
/// Host composition of <see cref="ServerHostType"/> with a shared-UDP StreamCore TCP-exit listener
/// (standard ALPN <c>h3</c>, TLS 1.3 with StreamCore admission inside TLS). The listener is separate
/// from the cover HTTPS endpoint and starts only when this wrapper is constructed. Each admitted
/// StreamCore session maps to one proxied TCP flow using the existing TcpExit protocol, bearer
/// authentication, destination allow-list and TCP connector.
/// </summary>
public sealed class StreamCoreServerHost : IAsyncDisposable
{
    private readonly StreamCoreCoverCertificateSource _certificateSource;
    private readonly TlsTcpServer? _tlsTcpFallback;
    private readonly TlsTcpCoverCertificateSource? _tlsTcpCertificateSource;
    private readonly FastTcpRawServerRuntime? _fastTcpRaw;
    private readonly StreamCoreUdpAssociationServer _udpAssociations;
    private readonly CancellationTokenSource _stopCts = new();
    private readonly Task _runTask;
    private int _disposed;

    private StreamCoreServerHost(
        ServerHostType host, StreamCoreUdpServer udpServer, StreamCoreCoverCertificateSource certificateSource,
        TlsTcpServer? tlsTcpFallback, TlsTcpCoverCertificateSource? tlsTcpCertificateSource, FastTcpRawServerRuntime? fastTcpRaw,
        StreamCoreUdpAssociationServer udpAssociations)
    {
        Host = host;
        UdpServer = udpServer;
        _udpAssociations = udpAssociations;
        _certificateSource = certificateSource;
        _tlsTcpFallback = tlsTcpFallback;
        _tlsTcpCertificateSource = tlsTcpCertificateSource;
        _fastTcpRaw = fastTcpRaw;
        _runTask = udpServer.RunAsync(_stopCts.Token);
    }

    /// <summary>The real cover-composed server host started by <see cref="StartAsync"/>.</summary>
    public ServerHostType Host { get; }

    /// <summary>The shared-socket StreamCore UDP listener owned by this host.</summary>
    public StreamCoreUdpServer UdpServer { get; }

    /// <summary>The actual bound StreamCore UDP endpoint.</summary>
    public IPEndPoint TunnelEndpoint => UdpServer.LocalEndPoint;

    /// <summary>Whether the TLS-TCP fallback listener is enabled for this host.</summary>
    public bool IsTlsTcpFallbackEnabled => _tlsTcpFallback is not null;

    /// <summary>The TLS-TCP fallback listener, or null when quicStream.tcpFallback=false.</summary>
    public TlsTcpServer? TlsTcpFallbackServer => _tlsTcpFallback;

    /// <summary>The actual bound TLS-TCP fallback endpoint, or null when it is not enabled.</summary>
    public IPEndPoint? TlsTcpFallbackEndpoint => _tlsTcpFallback?.LocalEndPoint;

    /// <summary>Engine-owned TLS-TCP fallback listener and session counters, or null when it is not enabled.</summary>
    public TlsTcpServerStats? GetTlsTcpFallbackStats() => _tlsTcpFallback?.GetStats();

    /// <summary>Whether the explicit raw-packet FastTCP listener is running beside the UDP/TLS-TCP listeners.</summary>
    public bool IsFastTcpRawEnabled => _fastTcpRaw is not null;

    internal FastTcpRawServerRuntime? FastTcpRaw => _fastTcpRaw;

    /// <summary>
    /// Lowercase SHA-256 fingerprint of the StreamCore certificate clone last selected for handshakes. After a cover
    /// certificate reload it keeps reporting that clone until the next StreamCore session refreshes it from the cover snapshot.
    /// </summary>
    public string? CurrentCertificateFingerprint => _certificateSource.CurrentFingerprint;

    /// <summary>Reloads the cover host certificate; the next StreamCore session uses the same new certificate.</summary>
    public Task<CertificateStatus> ReloadCertificateAsync(CancellationToken cancellationToken = default)
        => Host.ReloadCertificateAsync(cancellationToken);

    /// <summary>Engine-owned shared-listener and per-session counters for diagnostics and tests.</summary>
    public StreamCoreUdpServerStats GetStats() => UdpServer.GetStats();

    internal StreamCoreUdpAssociationStats? GetUdpAssociationStats() => _udpAssociations?.GetStats();

    /// <summary>
    /// Validates the explicit streamCore configuration (token store, bind, port, flow limit, rejected
    /// QUIC-only opt-ins), starts the cover host, clones its current certificate snapshot and starts the
    /// shared UDP listener. A failure cleans up both.
    /// </summary>
    public static Task<StreamCoreServerHost> StartAsync(
        ServerConfig configuration, ServerHostOptions? hostOptions = null, CancellationToken cancellationToken = default)
        => StartCoreAsync(configuration, hostOptions, null, null, cancellationToken);

    internal static Task<StreamCoreServerHost> StartAsync(
        ServerConfig configuration, ServerHostOptions hostOptions, IIcmpExitConnector icmpConnectorOverride, CancellationToken cancellationToken = default)
        => StartCoreAsync(configuration, hostOptions, icmpConnectorOverride, null, cancellationToken);

    internal static Task<StreamCoreServerHost> StartAsync(
        ServerConfig configuration, ServerHostOptions hostOptions, IIcmpExitConnector? icmpConnectorOverride,
        StreamCoreUdpAssociationServerOptions? associationOptionsOverride, CancellationToken cancellationToken = default)
        => StartCoreAsync(configuration, hostOptions, icmpConnectorOverride, associationOptionsOverride, cancellationToken);

    private static async Task<StreamCoreServerHost> StartCoreAsync(
        ServerConfig configuration, ServerHostOptions? hostOptions, IIcmpExitConnector? icmpConnectorOverride,
        StreamCoreUdpAssociationServerOptions? associationOptionsOverride, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        hostOptions ??= new ServerHostOptions();
        if (configuration.QuicStream is not { Profile: QuicStreamProfile.StreamCore })
        {
            throw new ArgumentException("The server configuration must contain a quicStream section with profile streamCore.",
                nameof(configuration));
        }
        StreamCoreConfiguredSettings mapped = await StreamCoreServerConfiguration.CreateAsync(
            configuration, hostOptions, cancellationToken, icmpConnectorOverride, associationOptionsOverride).ConfigureAwait(false);
        if (!mapped.Succeeded)
        {
            throw new InvalidOperationException("The StreamCore server configuration was rejected: "
                + string.Join(" | ", mapped.Diagnostics.Select(static d => d.Code + ": " + d.Message)));
        }
        StreamCoreServerSettings settings = mapped.Settings!;

        ServerHostCreateResult result = await ServerHostType.CreateAsync(configuration, hostOptions, cancellationToken).ConfigureAwait(false);
        if (!result.Succeeded)
        {
            throw new InvalidOperationException("The ServerHost configuration was rejected: "
                + string.Join(" | ", result.Diagnostics.Select(static d => d.Code + ": " + d.Message)));
        }

        ServerHostType host = result.Host!;
        ServerHostOptions effectiveOptions = host.Options;
        StreamCoreCoverCertificateSource? certificateSource = null;
        StreamCoreUdpServer? udpServer = null;
        TlsTcpServer? tlsTcpFallback = null;
        TlsTcpCoverCertificateSource? tlsTcpCertificateSource = null;
        FastTcpRawServerRuntime? fastTcpRaw = null;
        StreamCoreUdpAssociationServer? udpAssociations = null;
        try
        {
            await host.StartAsync(cancellationToken).ConfigureAwait(false);
            certificateSource = new StreamCoreCoverCertificateSource(host.CoverServer);
            StreamCoreServerCertificate startupCertificate = await certificateSource.GetCurrentAsync(cancellationToken).ConfigureAwait(false);
            // Fail closed at startup when the selected backend cannot use the loaded server credentials
            // (for example a non-exportable CNG key or an unsupported RSA/ECDSA key on the portable backend).
            // ArgumentException carries the explicit credential error to the caller/CLI.
            StreamCoreTlsSecurity.ValidateServerOptions(SessionProcessor.CreateTlsOptions(settings, startupCertificate));
            udpAssociations = new StreamCoreUdpAssociationServer(
                settings.UdpAuthorizer, settings.UdpConnector,
                settings.IcmpAuthorizer, settings.IcmpConnector, settings.ConnectTimeout, settings.AssociationOptions);
            var processor = new SessionProcessor(settings, certificateSource, effectiveOptions.StreamCoreSessionFactory, udpAssociations);
            if (effectiveOptions.FastTcpRaw is { } rawOptions)
            {
                int rawPort = rawOptions.Port ?? settings.Port;
                if (settings.TlsTcpFallbackEnabled && rawOptions.Port is null)
                {
                    throw new ServerHostStartException(new HostDiagnostic(HostErrorCodes.FastTcpRawOptionsInvalid, "$.fastTcpRaw.port",
                        "Raw FastTCP with quicStream.tcpFallback=true requires an explicit fastTcpRaw.port distinct from quicStream.port; the raw TUN/WinDivert listener and the kernel TLS-TCP/TCP listener cannot share the same TCP port."));
                }
                if (rawOptions.Port is int explicitRawPort && explicitRawPort == settings.Port)
                {
                    throw new ServerHostStartException(new HostDiagnostic(HostErrorCodes.FastTcpRawOptionsInvalid, "$.fastTcpRaw.port",
                        "fastTcpRaw.port must differ from quicStream.port so the raw FastTCP listener and the kernel UDP/TLS-TCP listeners stay separate."));
                }
                if (effectiveOptions.FastTcpBootstrap is null || !ReferenceEquals(effectiveOptions.FastTcpBootstrap.Authority, rawOptions.Authority))
                {
                    throw new ServerHostStartException(new HostDiagnostic(HostErrorCodes.FastTcpRawOptionsInvalid, "$.fastTcpRaw",
                        "Raw FastTCP requires the same bootstrap authority mounted on the Cover front door."));
                }
                if (effectiveOptions.FastTcpBootstrap.TargetPort != rawPort)
                {
                    throw new ServerHostStartException(new HostDiagnostic(HostErrorCodes.FastTcpRawOptionsInvalid, "$.fastTcpRaw",
                        "The bootstrap target port must equal the raw FastTCP streamCore listen port."));
                }
                if (rawOptions.Optional)
                {
                    try
                    {
                        fastTcpRaw = await CreateFastTcpRawRuntime(host, settings, rawOptions, rawPort, processor, certificateSource).ConfigureAwait(false);
                    }
                    catch (Exception exception) when (exception is not OperationCanceledException && exception is not OutOfMemoryException)
                    {
                        string reason = exception is ServerHostStartException startException
                            ? startException.Diagnostic.Message
                            : "The raw FastTCP listener could not be started (" + exception.GetType().Name + ").";
                        host.AddStartupWarning("The raw FastTCP listener was skipped: " + reason + " StreamCore and TLS-TCP remain available.");
                    }
                }
                else
                {
                    fastTcpRaw = await CreateFastTcpRawRuntime(host, settings, rawOptions, rawPort, processor, certificateSource).ConfigureAwait(false);
                }
            }
            udpServer = new StreamCoreUdpServer(new StreamCoreUdpServerOptions
            {
                BindAddress = settings.BindAddress,
                Port = settings.Port,
                MaxSessions = settings.MaxConcurrentFlows,
                MaxPendingSessions = Math.Min(1024, Math.Max(64, settings.MaxConcurrentFlows)),
                MaxSessionsPerIp = settings.MaxConcurrentFlows,
                MaxPendingPerIp = Math.Min(1024, Math.Max(16, settings.MaxConcurrentFlows)),
                SessionHandler = processor.HandleAsync,
                NativeDatagramMatcher = UdpAssociationProtocol.HasDatagramMagic,
                NativeDatagramHandler = (datagram, remoteEndPoint, sendAsync, _) =>
                {
                    udpAssociations!.HandleDatagram(datagram.Span, remoteEndPoint, sendAsync);
                    return ValueTask.CompletedTask;
                },
                EnableLinuxUdpOffload = hostOptions.StreamCoreUdpOffload,
            });
            if (settings.TlsTcpFallbackEnabled)
            {
                tlsTcpCertificateSource = new TlsTcpCoverCertificateSource(host.CoverServer);
                _ = await tlsTcpCertificateSource.GetCurrentAsync(cancellationToken).ConfigureAwait(false);
                int numericPort = settings.Port == 0 ? udpServer.LocalEndPoint!.Port : settings.Port;
                var tcpOptions = new TlsTcpServerOptions
                {
                    BindAddress = settings.BindAddress,
                    Port = numericPort,
                    MaxConcurrentSessions = settings.MaxConcurrentSessions,
                    MaxConcurrentFlowsPerConnection = settings.MaxConcurrentFlowsPerConnection,
                    MaxConcurrentFlows = settings.MaxConcurrentFlows,
                    FlowReceiveWindowBytes = settings.TlsTcpFlowWindowBytes,
                    HandshakeTimeout = settings.HandshakeTimeout,
                    AdmissionTimeout = settings.AdmissionTimeout,
                    ConnectTimeout = settings.ConnectTimeout,
                    RelayBufferSize = 256 * 1024,
                    CertificateProvider = async token => (await tlsTcpCertificateSource.GetCurrentAsync(token).ConfigureAwait(false)).Material,
                    StreamFactory = hostOptions.TlsTcpStreamFactory ?? PortableTlsTcpStreamFactory.CreateForCurrentPlatform(),
                    CoverFallback = TlsTcpCoverUpstream.TryCreate(host.CoverServer),
                    UdpAuthorizer = settings.UdpAuthorizer,
                    UdpConnector = settings.UdpConnector,
                    IcmpAuthorizer = settings.IcmpAuthorizer,
                    IcmpConnector = settings.IcmpConnector,
                };
                tlsTcpFallback = new TlsTcpServer(tcpOptions, settings.Authenticator, settings.Authorizer, settings.Connector);
                await tlsTcpFallback.StartAsync(cancellationToken).ConfigureAwait(false);
            }
            return new StreamCoreServerHost(host, udpServer, certificateSource, tlsTcpFallback, tlsTcpCertificateSource, fastTcpRaw, udpAssociations);
        }
        catch
        {
            if (fastTcpRaw is not null)
            {
                try { await fastTcpRaw.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            if (tlsTcpFallback is not null)
            {
                try { await tlsTcpFallback.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            if (tlsTcpCertificateSource is not null)
            {
                try { await tlsTcpCertificateSource.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            if (udpServer is not null)
            {
                try { await udpServer.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            if (udpAssociations is not null)
            {
                try { await udpAssociations.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            if (certificateSource is not null)
            {
                try { await certificateSource.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            try { await host.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            throw;
        }
    }

    private static async Task<FastTcpRawServerRuntime> CreateFastTcpRawRuntime(
        ServerHostType host, StreamCoreServerSettings settings, ServerHostFastTcpRawOptions rawOptions, int rawPort,
        SessionProcessor processor, StreamCoreCoverCertificateSource certificateSource)
    {
        ProtocolConfig baseProtocol = settings.ProtocolConfig;
        IPEndPoint rawEndPoint = new(settings.BindAddress, rawPort);
        string coverHost = rawEndPoint.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? "::1" : "127.0.0.1";
        int coverPort = host.CoverServer.BoundPort;
        if (coverPort is < 1 or > 65535)
        {
            throw new ServerHostStartException(new HostDiagnostic(HostErrorCodes.FastTcpRawStartFailed, "$.fastTcpRaw",
                "The real Cover front door has no bound TCP port for raw FastTCP cover relay."));
        }
        FastTcpAppearanceServerOptions appearanceOptions = FastTcpAppearancePublicProfile.CreateServerOptions(
            rawEndPoint, rawOptions.AdmissionKey,
            new TcpFastTcpCoverBackend(coverHost, coverPort),
            osTemplate: rawOptions.OsTemplate,
            mtuBytes: rawOptions.MtuBytes,
            enableTcpTimestamps: rawOptions.EnableTcpTimestamps,
            bootstrapTokens: rawOptions.Authority);
        ProtocolConfig rawProtocol = appearanceOptions.CreateSessionProtocolConfig(symbolBytes =>
            BuildRawProtocolConfig(baseProtocol, rawOptions.MtuBytes, rawOptions.ProtocolProfile, symbolBytes));
        FastTcpRawDeviceOptions rawDeviceOptions = rawOptions.Device;
        if (OperatingSystem.IsWindows() && string.IsNullOrWhiteSpace(rawDeviceOptions.WinDivertFilter))
        {
            try
            {
                rawDeviceOptions = rawDeviceOptions.WithWinDivertFilter(
                    FastTcpRawWinDivertFilter.BuildServer(settings.BindAddress, rawPort));
            }
            catch (ArgumentException exception)
            {
                throw new ServerHostStartException(new HostDiagnostic(HostErrorCodes.FastTcpRawOptionsInvalid, "$.fastTcpRaw",
                    "The WinDivert filter could not be derived from quicStream.bind and the raw FastTCP port; set --fasttcp-raw-windivert-filter explicitly."), exception);
            }
        }
        IFastTcpPacketDevice rawDevice;
        try { rawDevice = rawDeviceOptions.Open(); }
        catch (FastTcpRawDeviceException exception)
        {
            throw new ServerHostStartException(new HostDiagnostic(HostErrorCodes.FastTcpRawRuntimeUnavailable, "$.fastTcpRaw", exception.Message), exception);
        }
        FastTcpRawListener? rawListener = null;
        try
        {
            rawListener = new FastTcpRawListener(rawDevice, appearanceOptions, rawProtocol, handshakeOptions: null,
                receiveBatchSize: rawOptions.PumpReceiveBatchSize, sendBatchSize: rawOptions.PumpSendBatchSize,
                outboundCapacity: rawOptions.OutboundCapacity);
            return new FastTcpRawServerRuntime(rawListener, processor, settings, certificateSource, rawProtocol,
                rawOptions.MaxConcurrentSessions, rawOptions.ProtocolProfile, rawOptions, appearanceOptions);
        }
        catch (Exception exception)
        {
            if (rawListener is not null) { try { await rawListener.DisposeAsync().ConfigureAwait(false); } catch (Exception) { } }
            else { try { await rawDevice.DisposeAsync().ConfigureAwait(false); } catch (Exception) { } }
            throw new ServerHostStartException(new HostDiagnostic(HostErrorCodes.FastTcpRawStartFailed, "$.fastTcpRaw",
                "The raw FastTCP listener could not be composed (" + exception.GetType().Name + "); no raw fallback was started."), exception);
        }
    }

    /// <summary>Non-fatal startup warnings, including a skipped automatic raw FastTCP listener.</summary>
    public IReadOnlyList<string> Warnings => Host.Warnings;

    /// <summary>Stops and disposes the shared UDP listener, releases certificate clones, then disposes the cover host.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        var failures = new List<Exception>(6);
        try { await _stopCts.CancelAsync().ConfigureAwait(false); } catch (Exception) { }
        if (_fastTcpRaw is not null)
        {
            try { await _fastTcpRaw.DisposeAsync().ConfigureAwait(false); } catch (Exception ex) { failures.Add(ex); }
        }
        if (_tlsTcpFallback is not null)
        {
            try { await _tlsTcpFallback.DisposeAsync().ConfigureAwait(false); } catch (Exception ex) { failures.Add(ex); }
        }
        if (_tlsTcpCertificateSource is not null)
        {
            try { await _tlsTcpCertificateSource.DisposeAsync().ConfigureAwait(false); } catch (Exception ex) { failures.Add(ex); }
        }
        try { await UdpServer.DisposeAsync().ConfigureAwait(false); } catch (Exception ex) { failures.Add(ex); }
        try { await _runTask.ConfigureAwait(false); }
        catch (OperationCanceledException) { }
        catch (Exception ex) { failures.Add(ex); }
        try { await _udpAssociations.DisposeAsync().ConfigureAwait(false); } catch (Exception ex) { failures.Add(ex); }
        try { await _certificateSource.DisposeAsync().ConfigureAwait(false); } catch (Exception ex) { failures.Add(ex); }
        try { await Host.DisposeAsync().ConfigureAwait(false); } catch (Exception ex) { failures.Add(ex); }
        try { _stopCts.Dispose(); } catch (Exception) { }
        if (failures.Count == 1) ExceptionDispatchInfo.Capture(failures[0]).Throw();
        if (failures.Count > 1) throw new AggregateException("Disposing the StreamCore server host failed.", failures);
    }

    internal sealed class SessionProcessor
    {
        private readonly StreamCoreServerSettings _settings;
        private readonly StreamCoreCoverCertificateSource _certificateSource;
        private readonly Func<IStreamCoreDatagramTransport, StreamCoreSessionContext, IPEndPoint, CancellationToken, ValueTask<IStreamCoreHostSession>>? _sessionFactory;
        private readonly StreamCoreUdpAssociationServer? _udpAssociations;
        private long _nextFlowId;

        internal static StreamCoreTlsServerOptions CreateTlsOptions(
            StreamCoreServerSettings settings, StreamCoreServerCertificate certificate)
        {
            return new StreamCoreTlsServerOptions
            {
                ServerCertificate = certificate.Certificate,
                ServerCertificateContext = certificate.Context,
                ServerIntermediateCertificates = certificate.Chain
                    .Where(item => !item.RawDataMemory.Span.SequenceEqual(certificate.Certificate.RawDataMemory.Span))
                    .ToArray(),
                TlsBackend = settings.TlsBackend,
                Authenticator = settings.Authenticator,
                HandshakeTimeout = settings.HandshakeTimeout,
                AdmissionTimeout = settings.AdmissionTimeout,
                ProtocolConfig = settings.ProtocolConfig,
            };
        }

        internal SessionProcessor(
            StreamCoreServerSettings settings, StreamCoreCoverCertificateSource certificateSource,
            Func<IStreamCoreDatagramTransport, StreamCoreSessionContext, IPEndPoint, CancellationToken, ValueTask<IStreamCoreHostSession>>? sessionFactory,
            StreamCoreUdpAssociationServer? udpAssociations = null)
        {
            _settings = settings;
            _certificateSource = certificateSource;
            _sessionFactory = sessionFactory;
            _udpAssociations = udpAssociations;
        }

        internal async Task HandleAsync(
            IStreamCoreDatagramTransport transport, StreamCoreSessionContext context,
            IPEndPoint remoteEndPoint, CancellationToken cancellationToken)
        {
            IStreamCoreHostSession? session = null;
            try
            {
                if (_sessionFactory is not null)
                {
                    session = await _sessionFactory(transport, context, remoteEndPoint, cancellationToken).ConfigureAwait(false);
                }
                else
                {
                    StreamCoreServerCertificate certificate = await _certificateSource
                        .GetCurrentAsync(cancellationToken).ConfigureAwait(false);
                    StreamCoreTlsServerOptions tlsOptions = CreateTlsOptions(_settings, certificate);
                    StreamCoreTlsSession tlsSession = await StreamCoreTlsSecurity.CreateServerAsync(
                        transport, context, tlsOptions, cancellationToken).ConfigureAwait(false);
                    session = new StreamCoreTlsHostSession(tlsSession);
                }
                await ServeSessionAsync(session, remoteEndPoint.Address, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
            }
            catch (StreamCoreTlsException)
            {
                // Classified StreamCore/TLS/admission failure. CreateServerAsync already owns or disposed the transport;
                // no plaintext, TLS 1.2 or unauthenticated TcpExit path exists.
            }
            catch (Exception)
            {
                // A failed session never falls back or tears down the shared listener.
            }
            finally
            {
                if (session is not null)
                {
                    try { await session.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                }
                else
                {
                    try { await transport.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                }
            }
        }

        internal Task ServeSessionAsync(IStreamCoreHostSession session, CancellationToken cancellationToken)
            => ServeSessionAsync(session, null, cancellationToken);

        internal async Task ServeSessionAsync(IStreamCoreHostSession session, IPAddress? clientAddress, CancellationToken cancellationToken)
        {
            byte[] header = new byte[TcpExitProtocol.MaxRequestLength];
            OpenRequest? opened;
            using (var requestCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                requestCts.CancelAfter(_settings.RequestTimeout);
                try
                {
                    opened = await ReadOpenHeaderAsync(session, header, requestCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                catch (Exception)
                {
                    opened = null;
                }
            }
            if (opened is null)
            {
                await WriteStatusAsync(session, TcpExitStatus.InvalidRequest, completeWriting: true, cancellationToken).ConfigureAwait(false);
                return;
            }
            if (opened.Udp is not null)
            {
                await ServeUdpAssociationAsync(session, opened.Udp, clientAddress ?? IPAddress.Loopback, cancellationToken).ConfigureAwait(false);
                return;
            }
            if (opened.Icmp is not null)
            {
                await ServeIcmpAssociationAsync(session, opened.Icmp, clientAddress ?? IPAddress.Loopback, cancellationToken).ConfigureAwait(false);
                return;
            }
            TcpExitRequest request = opened.Tcp!;

            long flowId = Interlocked.Increment(ref _nextFlowId);
            bool allowed;
            try
            {
                allowed = await _settings.Authorizer.AuthorizeAsync(
                    new TcpExitAuthorizationContext(unchecked((uint)flowId), request), cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception)
            {
                allowed = false;
            }
            if (!allowed)
            {
                await WriteStatusAsync(session, TcpExitStatus.Denied, completeWriting: true, cancellationToken).ConfigureAwait(false);
                return;
            }

            ITcpExitConnection? exitConnection = null;
            TcpExitStatus status = TcpExitStatus.ConnectFailed;
            try
            {
                using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                connectCts.CancelAfter(_settings.ConnectTimeout);
                exitConnection = await _settings.Connector.ConnectAsync(request, connectCts.Token).ConfigureAwait(false);
                status = exitConnection is null ? TcpExitStatus.ConnectFailed : TcpExitStatus.Success;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return;
            }
            catch (OperationCanceledException)
            {
                status = TcpExitStatus.Timeout;
            }
            catch (SocketException exception)
            {
                status = MapSocketFailure(exception.SocketErrorCode);
            }
            catch (Exception)
            {
                status = TcpExitStatus.ConnectFailed;
            }
            if (status != TcpExitStatus.Success || exitConnection is null)
            {
                if (exitConnection is not null)
                {
                    try { await exitConnection.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                    exitConnection = null;
                }
                await WriteStatusAsync(session, status, completeWriting: true, cancellationToken).ConfigureAwait(false);
                return;
            }

            try
            {
                if (!await WriteStatusAsync(session, TcpExitStatus.Success, completeWriting: false, cancellationToken).ConfigureAwait(false))
                    return;
                await RelayAsync(session, exitConnection, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                if (exitConnection is not null)
                {
                    try { await exitConnection.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                }
            }
        }

        private sealed record OpenRequest(TcpExitRequest? Tcp, UdpExitRequest? Udp, IcmpExitRequest? Icmp);

        private async Task ServeUdpAssociationAsync(
            IStreamCoreHostSession session, UdpExitRequest request, IPAddress clientAddress, CancellationToken cancellationToken)
        {
            StreamCoreUdpAssociationServer? manager = _udpAssociations;
            if (manager is null)
            {
                await WriteUdpResponseAsync(session, UdpAssociationProtocol.EncodeFailureResponse(UdpExitStatus.Denied), cancellationToken).ConfigureAwait(false);
                return;
            }
            long flowId = Interlocked.Increment(ref _nextFlowId);
            StreamCoreUdpOpenResult opened;
            try
            {
                opened = await manager.OpenAsync(unchecked((uint)flowId), request, clientAddress, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception)
            {
                opened = new StreamCoreUdpOpenResult(UdpExitStatus.SocketFailed, null, null);
            }
            if (opened.Status != UdpExitStatus.Success || opened.Handle is null || opened.Association is null)
            {
                await WriteUdpResponseAsync(session,
                    UdpAssociationProtocol.EncodeFailureResponse(opened.Status == UdpExitStatus.Success ? UdpExitStatus.SocketFailed : opened.Status),
                    cancellationToken).ConfigureAwait(false);
                return;
            }
            StreamCoreUdpAssociation association = opened.Association;
            byte[] response = UdpAssociationProtocol.EncodeSuccessResponse(
                opened.Handle.Id, opened.Handle.ClientToServerKey, opened.Handle.ServerToClientKey);
            if (!await WriteUdpResponseAsync(session, response, cancellationToken).ConfigureAwait(false))
            {
                try { await association.CloseAsync().ConfigureAwait(false); } catch (Exception) { }
                return;
            }
            association.Start(cancellationToken);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            Task controlClosed = WaitControlCloseAsync(session, linked.Token);
            try
            {
                Task first = await Task.WhenAny(controlClosed, association.CompletionTask).ConfigureAwait(false);
                if (ReferenceEquals(first, association.CompletionTask))
                {
                    try { linked.Cancel(); } catch (ObjectDisposedException) { }
                }
                try { await controlClosed.ConfigureAwait(false); } catch (Exception) { }
            }
            finally
            {
                try { await association.CloseAsync().ConfigureAwait(false); } catch (Exception) { }
            }
        }

        private async Task ServeIcmpAssociationAsync(
            IStreamCoreHostSession session, IcmpExitRequest request, IPAddress clientAddress, CancellationToken cancellationToken)
        {
            StreamCoreUdpAssociationServer? manager = _udpAssociations;
            if (manager is null)
            {
                await WriteUdpResponseAsync(session, UdpAssociationProtocol.EncodeFailureResponse(UdpExitStatus.Denied), cancellationToken).ConfigureAwait(false);
                return;
            }
            long flowId = Interlocked.Increment(ref _nextFlowId);
            StreamCoreUdpOpenResult opened;
            try
            {
                opened = await manager.OpenIcmpAsync(unchecked((uint)flowId), request, clientAddress, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception)
            {
                opened = new StreamCoreUdpOpenResult(UdpExitStatus.SocketFailed, null, null);
            }
            if (opened.Status != UdpExitStatus.Success || opened.Handle is null || opened.Association is null)
            {
                await WriteUdpResponseAsync(session,
                    UdpAssociationProtocol.EncodeFailureResponse(opened.Status == UdpExitStatus.Success ? UdpExitStatus.SocketFailed : opened.Status),
                    cancellationToken).ConfigureAwait(false);
                return;
            }
            StreamCoreUdpAssociation association = opened.Association;
            byte[] response = UdpAssociationProtocol.EncodeSuccessResponse(
                opened.Handle.Id, opened.Handle.ClientToServerKey, opened.Handle.ServerToClientKey);
            if (!await WriteUdpResponseAsync(session, response, cancellationToken).ConfigureAwait(false))
            {
                try { await association.CloseAsync().ConfigureAwait(false); } catch (Exception) { }
                return;
            }
            association.Start(cancellationToken);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            Task controlClosed = WaitControlCloseAsync(session, linked.Token);
            try
            {
                Task first = await Task.WhenAny(controlClosed, association.CompletionTask).ConfigureAwait(false);
                if (ReferenceEquals(first, association.CompletionTask))
                {
                    try { linked.Cancel(); } catch (ObjectDisposedException) { }
                }
                try { await controlClosed.ConfigureAwait(false); } catch (Exception) { }
            }
            finally
            {
                try { await association.CloseAsync().ConfigureAwait(false); } catch (Exception) { }
            }
        }

        private static async Task WaitControlCloseAsync(IStreamCoreHostSession session, CancellationToken cancellationToken)
        {
            byte[] buffer = new byte[64];
            try
            {
                while (await session.ReadAsync(buffer, cancellationToken).ConfigureAwait(false) > 0)
                {
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
            }
            catch (Exception)
            {
            }
        }

        private static async ValueTask<bool> WriteUdpResponseAsync(
            IStreamCoreHostSession session, ReadOnlyMemory<byte> response, CancellationToken cancellationToken)
        {
            try
            {
                await session.WriteAsync(response, cancellationToken).ConfigureAwait(false);
                await session.FlushAsync(cancellationToken).ConfigureAwait(false);
                return true;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return false;
            }
            catch (Exception)
            {
                return false;
            }
        }

        private static async ValueTask<OpenRequest?> ReadOpenHeaderAsync(
            IStreamCoreHostSession session, byte[] header, CancellationToken cancellationToken)
        {
            if (!await ReadExactlyAsync(session, header.AsMemory(0, TcpExitProtocol.RequestPrefixLength), cancellationToken).ConfigureAwait(false))
                return null;
            bool isUdp = header[0] == UdpAssociationProtocol.WireVersion && header[1] == UdpAssociationProtocol.ControlOpenKind;
            bool isIcmp = header[0] == UdpAssociationProtocol.WireVersion && header[1] == UdpAssociationProtocol.ControlIcmpOpenKind;
            int totalLength;
            if (isUdp || isIcmp)
            {
                if (header[2] is not (4 or 6)) return null;
                totalLength = header[2] == 4
                    ? (isIcmp ? UdpAssociationProtocol.MinIcmpControlRequestLength : UdpAssociationProtocol.MinControlRequestLength)
                    : (isIcmp ? UdpAssociationProtocol.MaxIcmpControlRequestLength : UdpAssociationProtocol.MaxControlRequestLength);
            }
            else
            {
                if (!TcpExitProtocol.TryDecodeRequest(
                        header.AsSpan(0, TcpExitProtocol.RequestPrefixLength), out _, out TcpExitProtocolError error)
                    && error != TcpExitProtocolError.Truncated)
                {
                    return null;
                }
                totalLength = header[2] == 4 ? TcpExitProtocol.MinRequestLength : TcpExitProtocol.MaxRequestLength;
            }
            if (!await ReadExactlyAsync(session,
                    header.AsMemory(TcpExitProtocol.RequestPrefixLength, totalLength - TcpExitProtocol.RequestPrefixLength),
                    cancellationToken).ConfigureAwait(false))
                return null;
            if (isIcmp)
            {
                return UdpAssociationProtocol.TryDecodeIcmpOpenRequest(header.AsSpan(0, totalLength), out IcmpExitRequest? icmp, out _)
                    && icmp is not null ? new OpenRequest(null, null, icmp) : null;
            }
            if (isUdp)
            {
                return UdpAssociationProtocol.TryDecodeOpenRequest(header.AsSpan(0, totalLength), out UdpExitRequest? udp, out _)
                    && udp is not null ? new OpenRequest(null, udp, null) : null;
            }
            return TcpExitProtocol.TryDecodeRequest(header.AsSpan(0, totalLength), out TcpExitRequest? request, out _)
                && request is not null ? new OpenRequest(request, null, null) : null;
        }

        private static async ValueTask<bool> ReadExactlyAsync(
            IStreamCoreHostSession session, Memory<byte> buffer, CancellationToken cancellationToken)
        {
            int offset = 0;
            while (offset < buffer.Length)
            {
                int read = await session.ReadAsync(buffer[offset..], cancellationToken).ConfigureAwait(false);
                if (read <= 0) return false;
                offset += read;
            }
            return true;
        }

        private static async ValueTask<bool> WriteStatusAsync(
            IStreamCoreHostSession session, TcpExitStatus status, bool completeWriting, CancellationToken cancellationToken)
        {
            try
            {
                await session.WriteAsync(TcpExitProtocol.EncodeResponse(status), cancellationToken).ConfigureAwait(false);
                await session.FlushAsync(cancellationToken).ConfigureAwait(false);
                if (completeWriting)
                    await session.CompleteWritingAsync(cancellationToken).ConfigureAwait(false);
                return true;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return false;
            }
            catch (Exception)
            {
                return false;
            }
        }

        private async Task RelayAsync(IStreamCoreHostSession session, ITcpExitConnection exitConnection, CancellationToken cancellationToken)
        {
            using var relayCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            var failure = new RelayFailure();
            Task toExit = PumpSessionToExitAsync(session, exitConnection, relayCts, failure);
            Task toClient = PumpExitToSessionAsync(exitConnection, session, relayCts, failure);
            await Task.WhenAll(toExit, toClient).ConfigureAwait(false);
            if (Volatile.Read(ref failure.ExitIoError) != 0)
                throw new IOException("The TCP exit connection failed during the StreamCore relay.");
        }

        private async Task PumpSessionToExitAsync(
            IStreamCoreHostSession session, ITcpExitConnection exitConnection,
            CancellationTokenSource relayCts, RelayFailure failure)
        {
            int bufferSize = _settings.StreamBufferSize;
            byte[] buffer = ArrayPool<byte>.Shared.Rent(bufferSize);
            try
            {
                while (!relayCts.IsCancellationRequested)
                {
                    int read;
                    try
                    {
                        read = await session.ReadAsync(buffer.AsMemory(0, bufferSize), relayCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        return;
                    }
                    catch (Exception)
                    {
                        // A failed or aborted StreamCore session is a client-side end, never an exit I/O error.
                        await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                        return;
                    }
                    if (read == 0)
                    {
                        try
                        {
                            await exitConnection.CompleteWritesAsync(relayCts.Token).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException)
                        {
                        }
                        catch (Exception)
                        {
                            Volatile.Write(ref failure.ExitIoError, 1);
                            await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                        }
                        return;
                    }
                    int offset = 0;
                    while (offset < read)
                    {
                        int written;
                        try
                        {
                            written = await exitConnection.WriteAsync(buffer.AsMemory(offset, read - offset), relayCts.Token).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException)
                        {
                            return;
                        }
                        catch (Exception)
                        {
                            Volatile.Write(ref failure.ExitIoError, 1);
                            await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                            return;
                        }
                        if (written <= 0)
                        {
                            Volatile.Write(ref failure.ExitIoError, 1);
                            await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                            return;
                        }
                        offset += written;
                    }
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }

        private async Task PumpExitToSessionAsync(
            ITcpExitConnection exitConnection, IStreamCoreHostSession session,
            CancellationTokenSource relayCts, RelayFailure failure)
        {
            int bufferSize = _settings.StreamBufferSize;
            byte[] buffer = ArrayPool<byte>.Shared.Rent(bufferSize);
            try
            {
                while (!relayCts.IsCancellationRequested)
                {
                    int read;
                    try
                    {
                        read = await exitConnection.ReadAsync(buffer.AsMemory(0, bufferSize), relayCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        return;
                    }
                    catch (Exception)
                    {
                        if (!relayCts.IsCancellationRequested)
                        {
                            Volatile.Write(ref failure.ExitIoError, 1);
                            await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                        }
                        return;
                    }
                    if (read == 0)
                    {
                        try
                        {
                            await session.CompleteWritingAsync(relayCts.Token).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException)
                        {
                        }
                        catch (Exception)
                        {
                            if (!relayCts.IsCancellationRequested)
                            {
                                Volatile.Write(ref failure.ExitIoError, 1);
                                await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                            }
                        }
                        return;
                    }
                    try
                    {
                        await session.WriteAsync(buffer.AsMemory(0, read), relayCts.Token).ConfigureAwait(false);
                        await session.FlushAsync(relayCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        return;
                    }
                    catch (Exception)
                    {
                        if (!relayCts.IsCancellationRequested)
                        {
                            Volatile.Write(ref failure.ExitIoError, 1);
                            await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                        }
                        return;
                    }
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }

        private static TcpExitStatus MapSocketFailure(SocketError error) => error switch
        {
            SocketError.ConnectionRefused => TcpExitStatus.ConnectionRefused,
            SocketError.TimedOut => TcpExitStatus.Timeout,
            _ => TcpExitStatus.ConnectFailed,
        };

        private static async ValueTask CancelQuietlyAsync(CancellationTokenSource source)
        {
            try { await source.CancelAsync().ConfigureAwait(false); } catch (Exception) { }
        }

        private sealed class RelayFailure
        {
            internal int ExitIoError;
        }
    }

    /// <summary>Maps the server StreamCore base protocol and the explicit raw profile into the raw FastTCP session protocol. Default preserves the previous raw mapping; lossyWan overlays BBR, initial 100 Mbps and the measured lossy FEC profile only.</summary>
    internal static ProtocolConfig BuildRawProtocolConfig(ProtocolConfig baseProtocol, int mtuBytes,
        FastTcpRawProtocolProfile profile, int symbolBytes)
    {
        ArgumentNullException.ThrowIfNull(baseProtocol);
        if (!Enum.IsDefined(profile)) throw new ArgumentOutOfRangeException(nameof(profile));
        bool lossy = profile == FastTcpRawProtocolProfile.LossyWan;
        if (lossy && baseProtocol.RateControlMode == RateControlMode.Brutal)
            throw new ArgumentException("The raw FastTCP lossyWan protocol profile selects BBR and cannot be combined with brutal base rate control.", nameof(baseProtocol));
        int maxBaseRows = baseProtocol.AdaptiveMaxBaseParityRows;
        var config = new ProtocolConfig
        {
            RateControlMode = lossy ? RateControlMode.Bbr : baseProtocol.RateControlMode,
            BrutalRateMbps = lossy ? 0.0 : baseProtocol.BrutalRateMbps,
            K = baseProtocol.K,
            SymbolBytes = symbolBytes,
            MtuBytes = mtuBytes,
            EnableWireV3 = baseProtocol.EnableWireV3,
            EnableSharedBatchReceive = baseProtocol.EnableSharedBatchReceive,
            BaseParityRows = baseProtocol.BaseParityRows,
            MaxExtraRepairRows = baseProtocol.MaxExtraRepairRows,
            WindowBlocks = baseProtocol.WindowBlocks,
            FlowWindowBytes = baseProtocol.FlowWindowBytes,
            FlowWindowMinBytes = baseProtocol.FlowWindowMinBytes,
            FlowWindowRttFactor = baseProtocol.FlowWindowRttFactor,
            PrequeuePackets = baseProtocol.PrequeuePackets,
            BurstPackets = baseProtocol.BurstPackets,
            ReportIntervalMs = baseProtocol.ReportIntervalMs,
            AdaptiveParity = baseProtocol.AdaptiveParity,
            AdaptiveMaxBaseParityRows = maxBaseRows,
            AdaptiveInitialLossEstimate = lossy ? 0.05 : baseProtocol.AdaptiveInitialLossEstimate,
            AdaptiveLossEwmaAlpha = lossy ? 0.10 : baseProtocol.AdaptiveLossEwmaAlpha,
            AdaptivePartialBlockParityScaling = lossy ? true : baseProtocol.AdaptivePartialBlockParityScaling,
            AdaptiveParitySuppressCongestionExpansion = lossy ? false : baseProtocol.AdaptiveParitySuppressCongestionExpansion,
            BbrStartupRateGuardMbps = lossy ? 0.0 : baseProtocol.BbrStartupRateGuardMbps,
            BbrIgnoreCongestedLossBaseline = lossy ? true : baseProtocol.BbrIgnoreCongestedLossBaseline,
            AdaptiveMinDeltaPackets = baseProtocol.AdaptiveMinDeltaPackets,
            AdaptiveZeroLossBelow = baseProtocol.AdaptiveZeroLossBelow,
            AdaptiveLowLossBelow = baseProtocol.AdaptiveLowLossBelow,
            AdaptiveMidLossBelow = baseProtocol.AdaptiveMidLossBelow,
            AdaptiveHighLossBelow = baseProtocol.AdaptiveHighLossBelow,
            AdaptiveBlockFailureTarget = lossy ? 0.02 : baseProtocol.AdaptiveBlockFailureTarget,
            AdaptiveLowLossMaxBaseRows = Math.Min(baseProtocol.AdaptiveLowLossMaxBaseRows, maxBaseRows),
            AdaptiveMidLossMaxBaseRows = lossy ? Math.Min(20, maxBaseRows) : Math.Min(baseProtocol.AdaptiveMidLossMaxBaseRows, maxBaseRows),
            AdaptiveProbeBaseParityRows = Math.Min(baseProtocol.AdaptiveProbeBaseParityRows, maxBaseRows),
            AdaptiveZeroLossPacingMargin = baseProtocol.AdaptiveZeroLossPacingMargin,
            InitialRateMbps = lossy ? 100.0 : baseProtocol.InitialRateMbps,
        };
        config.Validate();
        return config;
    }
}
