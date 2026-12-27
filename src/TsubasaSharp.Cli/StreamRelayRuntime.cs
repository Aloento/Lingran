using System.Buffers;
using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using TsubasaSharp.Carrier;
using TsubasaSharp.Client.Core;
using TsubasaSharp.Client.Relay;
using TsubasaSharp.Crypto;
using TsubasaSharp.FakeTcp;
using TsubasaSharp.Look;
using TsubasaSharp.L3Vpn;
using TsubasaSharp.Obfs;
using TsubasaSharp.Protocol;
using TsubasaSharp.Socks5;
using TsubasaSharp.Streams;
using TsubasaSharp.SystemProxy;
using TsubasaSharp.Telemetry.Report;
using TsubasaSharp.UpstreamStreams;
using UpstreamStreamResetException = TsubasaSharp.UpstreamStreams.StreamResetException;

namespace TsubasaSharp.Cli;

/// <summary>
/// Local mixed SOCKS5 + HTTP proxy over a v2 session carrying upstream Tsubasa reliable
/// streams (<see cref="ProtocolV2.CapStream"/>) and datagram streams (<see cref="ProtocolV2.CapDatagram"/>).
/// Ordinary relay and proxy sessions negotiate only public latest capabilities: CapPq, Cap312,
/// CapStream, CapDatagram and Cap310. Look sessions can additionally negotiate CapBack at the
/// look layer and rest: Transport keeps its public mask and the look handshake resumes its
/// existing session keys and counters through a fresh Back flow. Every payload is protected by
/// the latest transport session.
/// </summary>
internal static class StreamRelayRuntime
{
    private const ulong PublicRelayCapabilities = ProtocolV2.CapPq | ProtocolV2.CapStream | ProtocolV2.CapDatagram | ProtocolV2.Cap310 | ProtocolV2.Cap312;
    private const ulong PublicClientCapabilities = ProtocolV2.CapPq | ProtocolV2.CapStream | ProtocolV2.CapDatagram | ProtocolV2.Cap310 | ProtocolV2.Cap312;
    private const ulong PrivateL3Capabilities = ProtocolV2.CapTsm | RelayDatagramProtocol.Capability | L3VpnProtocol.Capability;
    private const int StreamHeaderSize = 7;
    private const int MaxStreamPacket = 1000;
    internal const int DefaultMaxPeers = 64;
    // Reserved .invalid name: the relay rejects this target without dialing anything. A rejection
    // (or acceptance by a nonstandard peer) still proves that the authenticated peer answered.
    private const string HealthProbeHost = "health.tsubasa.invalid";
    private const int HealthProbePort = 1;
    private static readonly TimeSpan HealthProbeInterval = TimeSpan.FromMilliseconds(800);
    private static readonly TimeSpan HealthProbeTimeout = TimeSpan.FromMilliseconds(1500);

    public static Task<int> RunSocks5Async(IPEndPoint listen, IPEndPoint server, ReadOnlyMemory<byte> psk, CancellationToken ct, ObfsCodec? obfs = null, bool control = false, Stream? controlStream = null, CarrierSelectionMode carrier = CarrierSelectionMode.Auto, bool systemProxy = false, string? systemProxyDataDirectory = null, Func<SystemProxyManager>? systemProxyFactory = null, PostQuantumPolicy postQuantum = PostQuantumPolicy.Opportunistic, string? lookName = null, ProxyProtocolMode protocol = ProxyProtocolMode.Mixed, string commandName = "socks5", string? proxyUsername = null, string? proxyPassphrase = null, int paths = 1, bool enableHopMetrics = false, ReadOnlyMemory<byte> viaPsk = default, long connectionWindowBytes = 0, long streamWindowBytes = 0, bool? tailRepair = null, TimeSpan? reportInterval = null, bool congestionControl = false, TextWriter? reportOutput = null) =>
        RunSocks5Async(listen, new[] { server }, psk, ct, obfs, control, controlStream, carrier, systemProxy, systemProxyDataDirectory, systemProxyFactory, postQuantum, lookName, protocol, commandName, proxyUsername, proxyPassphrase, paths, enableHopMetrics, viaPsk, connectionWindowBytes, streamWindowBytes, tailRepair, reportInterval, congestionControl, reportOutput);

    /// <summary>Proxy runtime with an ordered multi-endpoint active-egress list. Only one relay session is active.</summary>
    public static async Task<int> RunSocks5Async(IPEndPoint listen, IReadOnlyList<IPEndPoint> servers, ReadOnlyMemory<byte> psk, CancellationToken ct, ObfsCodec? obfs = null, bool control = false, Stream? controlStream = null, CarrierSelectionMode carrier = CarrierSelectionMode.Auto, bool systemProxy = false, string? systemProxyDataDirectory = null, Func<SystemProxyManager>? systemProxyFactory = null, PostQuantumPolicy postQuantum = PostQuantumPolicy.Opportunistic, string? lookName = null, ProxyProtocolMode protocol = ProxyProtocolMode.Mixed, string commandName = "socks5", string? proxyUsername = null, string? proxyPassphrase = null, int paths = 1, bool enableHopMetrics = false, ReadOnlyMemory<byte> viaPsk = default, long connectionWindowBytes = 0, long streamWindowBytes = 0, bool? tailRepair = null, TimeSpan? reportInterval = null, bool congestionControl = false, TextWriter? reportOutput = null)
    {
        ArgumentNullException.ThrowIfNull(servers);
        if (servers.Count is < 1 or > EndpointSpecs.MaxClientEndpoints)
            throw new ArgumentException($"servers must contain 1..{EndpointSpecs.MaxClientEndpoints} endpoints", nameof(servers));
        IPEndPoint server = servers[0];
        string scope = string.IsNullOrEmpty(commandName) ? "socks5" : commandName;
        if (protocol == ProxyProtocolMode.Socks5Only && systemProxy)
            throw new CliOperationException("E_SYSTEM_PROXY_UNSUPPORTED", "system proxy automation requires an HTTP-capable proxy mode; use --protocol mixed or http, or configure a SOCKS5 proxy explicitly.");
        if ((proxyUsername is null) != (proxyPassphrase is null))
            throw new ArgumentException("proxyUsername and proxyPassphrase must be provided together.");
        if (proxyUsername is not null && protocol == ProxyProtocolMode.HttpOnly)
            throw new ArgumentException("proxyUsername and proxyPassphrase require a SOCKS5-capable protocol.", nameof(proxyUsername));
        if (lookName is not null && obfs is not null)
            throw new ArgumentException("QUIC look replaces OBFS and cannot be combined with an obfs codec.", nameof(obfs));
        if (lookName is not null && postQuantum == PostQuantumPolicy.Disabled)
            throw new ArgumentException("QUIC look is inherently hybrid post-quantum and cannot be combined with --pq off; use --pq auto or require.", nameof(postQuantum));
        if (paths is < 1 or > 16) throw new ArgumentOutOfRangeException(nameof(paths), "paths must be between 1 and 16.");
        if (connectionWindowBytes is < 0 or > 1024L * 1024 * 1024) throw new ArgumentOutOfRangeException(nameof(connectionWindowBytes), "connection window must be 0 (default) or up to 1 GiB.");
        if (streamWindowBytes is < 0 or > 1024L * 1024 * 1024) throw new ArgumentOutOfRangeException(nameof(streamWindowBytes), "stream window must be 0 (default) or up to 1 GiB.");
        if (reportInterval is { } reportCadence && reportCadence <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(reportInterval), "report interval must be positive.");
        bool carried = !viaPsk.IsEmpty;
        if (carried && viaPsk.Length != 32) throw new ArgumentException("via PSK must be exactly 32 bytes", nameof(viaPsk));
        if (carried && servers.Count > 1) throw new NotSupportedException("--via supports only one outer endpoint; multi-server failover is not wired with carried sessions");
        if (carried && (lookName is not null || enableHopMetrics || postQuantum == PostQuantumPolicy.Disabled))
            throw new NotSupportedException("carried sessions use plain or obfuscated UDP outer hops and do not carry CapHops; --look and --hops are not wired with --via");
        using var link = CancellationTokenSource.CreateLinkedTokenSource(ct);
        RelayEndpointFailoverClient? client = null;
        MixedProxyServer? listener = null;
        var counters = new Socks5Counters();
        ConnectionTelemetryBuffer? connectionTelemetry = control ? new ConnectionTelemetryBuffer() : null;
        Socks5ControlOutput? controlOutput = null;
        Task? statsLoop = null;
        Task? probeLoop = null;
        Task? reportLoop = null;
        SystemProxyManager? systemProxyManager = null;
        bool systemProxyApplied = false;
        bool systemProxyCleanupFailed = false;
        try
        {
            CliLog.Info(scope, carried
                ? $"connecting via={server} carrier={CarrierText(carrier)} outer-caps=0x{ProtocolV2.CarryOuterCapabilities:x} inner-caps=0x{PublicClientCapabilities:x} stream=upstream udp=stream obfs={(obfs is null ? "off" : obfs.PrefixStyle.ToString())}"
                : $"connecting relay={server} carrier={CarrierText(carrier)} capabilities=0x{PublicClientCapabilities:x} stream=upstream udp=stream obfs={(obfs is null ? "off" : obfs.PrefixStyle.ToString())}");
            try
            {
                var relayOptions = new RelayStreamClientOptions
                {
                    Carrier = carrier, PostQuantum = postQuantum, LookName = lookName, Paths = paths, EnableHopMetrics = enableHopMetrics,
                    ConnectionReceiveWindowBytes = connectionWindowBytes > 0 ? connectionWindowBytes : 64L * 1024 * 1024,
                    StreamReceiveWindowBytes = streamWindowBytes > 0 ? streamWindowBytes : 32L * 1024 * 1024,
                    TailRepairEnabled = tailRepair ?? true,
                    CongestionControlEnabled = congestionControl,
                };
                client = carried
                    ? await RelayEndpointFailoverClient.ConnectCarriedAsync(servers, viaPsk, psk, obfs, relayOptions, ct).ConfigureAwait(false)
                    : await RelayEndpointFailoverClient.ConnectAsync(servers, psk, obfs, relayOptions, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is PlatformNotSupportedException or NotSupportedException)
            {
                throw new CliOperationException("E_TRANSPORT_UNSUPPORTED", ex.Message);
            }
            CliLog.Info(scope, $"session sid={client.SessionId:x8} carrier={CarrierText(client.SelectedCarrier)} version={ProtocolConstants.Version} caps=0x{client.NegotiatedCapabilities:x} stream={StreamModeText(client)}{(carried ? " carried=true" : string.Empty)}");
            if ((client.NegotiatedCapabilities & ProtocolV2.CapPq) != 0)
                CliLog.Info(scope, $"session sid={client.SessionId:x8}: post-quantum exchange complete; keys installed");
            RelayEndpointFailoverClient activeClient = client;
            listener = new MixedProxyServer(
                listen,
                (target, token) => ConnectClientAsync(activeClient, target, token),
                message => CliLog.Info(scope, message),
                counters,
                connectionTelemetry)
            {
                ProtocolMode = protocol,
                ProxyUsername = proxyUsername,
                ProxyPassphrase = proxyPassphrase,
                UdpConnector = activeClient.SupportsCapDatagram || activeClient.SupportsRelayDatagram
                    ? (target, token) => OpenSocks5UdpFlowAsync(activeClient, target, token)
                    : null,
            };
            await listener.StartAsync(link.Token).ConfigureAwait(false);
            if (!IsLoopbackAddress(listener.BoundEndPoint.Address) && !(protocol == ProxyProtocolMode.Socks5Only && proxyUsername is not null))
            {
                string exposed = protocol == ProxyProtocolMode.Mixed && proxyUsername is not null
                    ? "HTTP proxy side"
                    : ProtocolText(protocol) + " proxy";
                CliLog.Info(scope, $"warning: unauthenticated {exposed} is listening on non-loopback address {listener.BoundEndPoint}; any host that can reach this port may use it. Bind 127.0.0.1 or [::1], or firewall the port on untrusted networks.");
            }
            if (systemProxy)
            {
                try
                {
                    systemProxyManager = systemProxyFactory is null
                        ? new SystemProxyManager(systemProxyDataDirectory)
                        : systemProxyFactory();
                    if (protocol == ProxyProtocolMode.HttpOnly && systemProxyManager.SupportedRoles.HasFlag(SystemProxyRole.Socks))
                    {
                        throw new CliOperationException(
                            "E_SYSTEM_PROXY_UNSUPPORTED",
                            "this system proxy backend configures HTTP and SOCKS roles from one endpoint; use --protocol mixed or socks5 with --system-proxy, or configure an HTTP proxy explicitly.");
                    }
                    SystemProxyRecoveryResult recovery = await systemProxyManager.RecoverIfNeededAsync(ct).ConfigureAwait(false);
                    if (recovery.Outcome != SystemProxyRecoveryOutcome.NothingToRecover)
                        CliLog.Info(scope, $"system proxy recovery={SystemProxyCommand.RecoveryOutcomeText(recovery.Outcome)}");
                    SystemProxyEndpoint systemProxyEndpoint = SystemProxyEndpointFor(listener.BoundEndPoint);
                    await systemProxyManager.EnableAsync(systemProxyEndpoint, ct).ConfigureAwait(false);
                    systemProxyApplied = true;
                    CliLog.Info(scope, $"system proxy enabled endpoint={systemProxyEndpoint} backend={systemProxyManager.BackendName} roles={string.Join(",", SystemProxyCommand.RoleNames(systemProxyManager.SupportedRoles))}");
                }
                catch (SystemProxyException ex)
                {
                    throw new CliOperationException(
                        "E_SYSTEM_PROXY_FAILED",
                        $"system proxy setup failed ({SystemProxyCommand.ErrorCode(ex.Code)}): {ex.Message}");
                }
            }
            if (control)
            {
                controlOutput = controlStream is null ? Socks5ControlOutput.OpenStandardOutput() : new Socks5ControlOutput(controlStream);
                controlOutput.WriteReady(listener.BoundEndPoint, server, scope);
                controlOutput.WriteStats(counters.Snapshot());
                statsLoop = RunStatsLoopAsync(counters, controlOutput, connectionTelemetry!, link.Token);
                Socks5ControlOutput healthOutput = controlOutput;
                probeLoop = Task.Run(
                    () => RunHealthProbeLoopAsync((host, port, token) => activeClient.OpenStreamAsync(host, port, token), healthOutput.WriteHealth, link.Token),
                    CancellationToken.None);
            }
            if (reportInterval is { } cadence)
            {
                // Sample the facade at each tick: a failed endpoint replaces its session, and old and
                // new session counters must never be mixed in one scorecard. Control JSON owns stdout.
                var scorecard = new ClientScorecardObservability(() => activeClient.ActiveClient);
                reportLoop = ScorecardRunner.RunAsync(scorecard.Sample, cadence,
                    reportOutput ?? (control ? Console.Error : Console.Out), link.Token);
            }
            CliLog.Info(scope, $"ready listen={listener.BoundEndPoint} relay={server} carrier={CarrierText(client.SelectedCarrier)} proxy={ProtocolText(protocol)} caps=0x{client.NegotiatedCapabilities:x} stream={StreamModeText(client)}");
            // Wait on the tunnel without cancelling the relay client before the local listener has
            // stopped accepting and closed its connections; finally disposes the listener first.
            Task cancellation = Task.Delay(Timeout.InfiniteTimeSpan, link.Token);
            Task completed = await Task.WhenAny(client.Completion, cancellation).ConfigureAwait(false);
            if (completed == client.Completion)
                await client.Completion.ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
        finally
        {
            link.Cancel();
            if (systemProxyManager != null)
            {
                string? restoreError = null;
                if (systemProxyApplied)
                {
                    try
                    {
                        await systemProxyManager.DisableAsync(CancellationToken.None).ConfigureAwait(false);
                        CliLog.Info(scope, "system proxy restored");
                    }
                    catch (SystemProxyException ex) when (ex.Code == SystemProxyErrorCode.NotApplied)
                    {
                        // The original settings were already restored.
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        restoreError = ex is SystemProxyException spe
                            ? SystemProxyCommand.ErrorCode(spe.Code) + ": " + ex.Message
                            : ex.Message;
                    }
                }

                // Dispose retries a restore that failed above and resolves any ledger left by a failed
                // enable or by cancellation; it records its own failure in Current.LastError instead of throwing.
                try
                {
                    systemProxyManager.Dispose();
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    restoreError ??= ex.Message;
                }

                if (systemProxyManager.LedgerStore.Exists)
                {
                    systemProxyCleanupFailed = true;
                    CliLog.Error(scope, "system proxy restore failed" + (restoreError is null ? "" : " (" + restoreError + ")") + "; the restore ledger was kept. Run 'tsubasa-sharp system-proxy recover' to restore the original settings.");
                }
                else if (restoreError is not null)
                {
                    CliLog.Info(scope, "system proxy restore recovered during cleanup after an initial failure: " + restoreError);
                }
            }
            if (statsLoop != null)
            {
                try { await statsLoop.ConfigureAwait(false); }
                catch (Exception ex) { CliLog.Error(scope, $"stats loop cleanup: {ex.Message}"); }
            }
            if (probeLoop != null)
            {
                try { await probeLoop.ConfigureAwait(false); }
                catch (Exception ex) { CliLog.Error(scope, $"health probe cleanup: {ex.Message}"); }
            }
            if (reportLoop != null)
            {
                try { await reportLoop.ConfigureAwait(false); }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
                catch (Exception ex) { CliLog.Error(scope, $"scorecard cleanup: {ex.Message}"); }
            }
            if (listener != null)
            {
                try { await listener.DisposeAsync().ConfigureAwait(false); }
                catch (Exception ex) { CliLog.Error(scope, $"listener cleanup: {ex.Message}"); }
            }
            if (client != null)
            {
                try { await client.DisposeAsync().ConfigureAwait(false); }
                catch (Exception ex) { CliLog.Error(scope, $"client cleanup: {ex.Message}"); }
            }
            if (controlOutput != null)
            {
                if (connectionTelemetry != null)
                    FlushConnections(connectionTelemetry, controlOutput);
                controlOutput.WriteStats(counters.Snapshot());
                controlOutput.WriteStopped();
                await controlOutput.DisposeAsync().ConfigureAwait(false);
            }
            CliLog.Info(scope, "stopped");
        }

        return systemProxyCleanupFailed ? 1 : 0;
    }

    private static async ValueTask<ISocks5UdpFlow> OpenSocks5UdpFlowAsync(
        RelayEndpointFailoverClient client,
        Socks5Target target,
        CancellationToken ct)
    {
        RelayUdpFlow flow = await client.OpenUdpAsync(target.Host, target.Port, ct).ConfigureAwait(false);
        return new RelayUdpFlowAdapter(flow);
    }

    private static string ProtocolText(ProxyProtocolMode protocol) => protocol switch
    {
        ProxyProtocolMode.HttpOnly => "http",
        ProxyProtocolMode.Socks5Only => "socks5",
        _ => "socks5+http",
    };

    private static bool IsLoopbackAddress(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        return IPAddress.IsLoopback(address);
    }

    internal static SystemProxyEndpoint SystemProxyEndpointFor(IPEndPoint bound)
    {
        IPAddress address = bound.Address;
        if (address.Equals(IPAddress.Any))
            address = IPAddress.Loopback;
        else if (address.Equals(IPAddress.IPv6Any))
            address = IPAddress.IPv6Loopback;
        return new SystemProxyEndpoint(address.ToString(), bound.Port);
    }

    private static string CarrierText(CarrierKind carrier) => carrier == CarrierKind.FakeTcp ? "fake-tcp" : "udp";

    private static string CarrierText(CarrierSelectionMode carrier) => carrier switch
    {
        CarrierSelectionMode.Udp => "udp",
        CarrierSelectionMode.FakeTcp => "fake-tcp",
        _ => "auto",
    };

    private static string StreamModeText(RelayEndpointFailoverClient client) => client.UsesUpstreamStreams ? "upstream" : "TSMS/1";

    private static async ValueTask<ISocks5Connection> ConnectClientAsync(RelayEndpointFailoverClient client, Socks5Target target, CancellationToken ct)
    {
        try
        {
            Stream stream = await client.OpenStreamAsync(target.Host, target.Port, ct).ConfigureAwait(false);
            return new RelayStreamConnection(stream);
        }
        catch (StreamOpenRejectedException ex) when (ex.Reason == StreamRejectReason.Refused)
        {
            throw new SocketException((int)SocketError.ConnectionRefused);
        }
        catch (StreamOpenRejectedException ex) when (ex.Reason == StreamRejectReason.HostUnreachable)
        {
            throw new SocketException((int)SocketError.HostUnreachable);
        }
    }

    private static async Task RunStatsLoopAsync(
        Socks5Counters counters,
        Socks5ControlOutput output,
        ConnectionTelemetryBuffer connections,
        CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(500));
        try
        {
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
            {
                output.WriteStats(counters.Snapshot());
                // One coalesced latest row per changed flow: bounded by the buffer capacity, and all
                // writes happen here or on the final cleanup path, never on a proxy connection thread.
                FlushConnections(connections, output);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
    }

    private static void FlushConnections(ConnectionTelemetryBuffer connections, Socks5ControlOutput output)
    {
        foreach (ProxyConnectionInfo connection in connections.Drain())
            output.WriteConnection(connection);
    }

    /// <summary>
    /// Periodically opens a stream to a reserved sentinel target. The relay rejects it locally, so a
    /// rejection is a successful liveness check; a timeout or transport failure means the peer is not
    /// answering even if the local listener can still emit activity counters.
    /// </summary>
    private static async Task RunHealthProbeLoopAsync(Func<string, int, CancellationToken, ValueTask<Stream>> open, Action<bool> report, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            bool reachable;
            using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                timeout.CancelAfter(HealthProbeTimeout);
                try
                {
                    await using Stream stream = await open(HealthProbeHost, HealthProbePort, timeout.Token).ConfigureAwait(false);
                    // Upstream OPEN is optimistic: the relay's rejection or loss of the session
                    // arrives asynchronously as RESET or as silence. Always await the probe read
                    // through the tracked client-facing stream wrapper.
                    byte[] probe = new byte[1];
                    _ = await stream.ReadAsync(probe, timeout.Token).ConfigureAwait(false);
                    reachable = true;
                }
                catch (StreamOpenRejectedException)
                {
                    reachable = true;
                }
                catch (UpstreamStreamResetException)
                {
                    reachable = true;
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    break;
                }
                catch (StreamLimitException)
                {
                    // Stream pressure is not evidence of a dead peer; leave health unresolved.
                    try { await Task.Delay(HealthProbeInterval, ct).ConfigureAwait(false); }
                    catch (OperationCanceledException) { break; }
                    continue;
                }
                catch (Exception)
                {
                    reachable = false;
                }
            }
            if (ct.IsCancellationRequested) break;
            report(reachable);
            try { await Task.Delay(HealthProbeInterval, ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
        }
    }


    /// <summary>Runs the latest-only UDP relay with public upstream stream targets and datagram targets.</summary>
    public static async Task<int> RunRelayAsync(IPEndPoint listen, ReadOnlyMemory<byte> psk, CancellationToken ct, ObfsCodec? obfs = null, CarrierSelectionMode transport = CarrierSelectionMode.Auto, PostQuantumPolicy postQuantum = PostQuantumPolicy.Opportunistic, IPEndPoint? lookSite = null, LookFirstFlightShape? lookShape = null, L3VpnGateway? vpnGateway = null, TimeSpan? postQuantumExchangeTimeout = null, Action<uint>? onSessionClosed = null, int maxPeers = DefaultMaxPeers, PeerTaskTracker? taskTracker = null, RelayDatagramServerOptions? relayDatagramOptions = null, RelayL3DatagramSessionHandler? l3DatagramHandler = null, TunnelDatagramRailOptions? l3DatagramRailOptions = null, Action? onReady = null, IPEndPoint? nextHop = null, ReadOnlyMemory<byte> upstreamPsk = default, IReadOnlyList<IPEndPoint>? carryListens = null, ReadOnlyMemory<byte> carryPsk = default, IReadOnlyList<IPEndPoint>? nextHops = null, CarrierSelectionMode? upTransport = null, int upstreamPaths = 1, bool? tailRepair = null)
    {
        if (nextHop is not null && nextHops is not null)
            throw new ArgumentException("pass either nextHop or nextHops, not both", nameof(nextHops));
        IReadOnlyList<IPEndPoint>? orderedNext = nextHops ?? (nextHop is null ? null : new[] { nextHop });
        RelayMiddleOptions? middle = null;
        if (orderedNext is not null)
        {
            if (orderedNext.Count is < 1 or > EndpointSpecs.MaxClientEndpoints)
                throw new ArgumentException($"middle next hops must contain 1..{EndpointSpecs.MaxClientEndpoints} endpoints", nameof(nextHops));
            if (orderedNext.Any(endpoint => endpoint is null)) throw new ArgumentException("middle next hop cannot be null", nameof(nextHops));
            if (upstreamPsk.IsEmpty) upstreamPsk = psk;
            if (upstreamPsk.Length != 32) throw new ArgumentException("middle upstream PSK must be exactly 32 bytes", nameof(upstreamPsk));
            CarrierSelectionMode onwardCarrier = upTransport ?? CarrierSelectionMode.Udp;
            if (onwardCarrier is not (CarrierSelectionMode.Udp or CarrierSelectionMode.FakeTcp or CarrierSelectionMode.Auto))
                throw new ArgumentOutOfRangeException(nameof(upTransport), "middle upstream carrier must be udp, fake-tcp or auto");
            if (upstreamPaths is < 1 or > 16) throw new ArgumentOutOfRangeException(nameof(upstreamPaths), "middle upstream paths must be 1..16");
            middle = new RelayMiddleOptions(orderedNext.ToArray(), upstreamPsk.ToArray(), onwardCarrier, upstreamPaths);
        }
        else
        {
            if (!upstreamPsk.IsEmpty) throw new ArgumentException("an upstream PSK requires a middle next hop", nameof(upstreamPsk));
            if (upTransport is not null) throw new ArgumentException("an upstream transport requires a middle next hop", nameof(upTransport));
            if (upstreamPaths != 1) throw new ArgumentException("upstream paths require a middle next hop", nameof(upstreamPaths));
        }
        if (maxPeers < 1) throw new ArgumentOutOfRangeException(nameof(maxPeers));
        if (postQuantumExchangeTimeout is { } timeout && timeout != Timeout.InfiniteTimeSpan && timeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(postQuantumExchangeTimeout), "post-quantum exchange timeout must be positive or infinite");
        l3DatagramRailOptions?.Validate();
        if (lookShape is not null && lookSite is null) throw new ArgumentException("a look first-flight shape requires a look site endpoint", nameof(lookSite));
        if (vpnGateway is not null || l3DatagramHandler is not null || l3DatagramRailOptions is not null)
            throw new NotSupportedException("Private Layer 3 relay paths are retired; use the latest raw-IP transport instead.");
        if (relayDatagramOptions is not null) throw new NotSupportedException("Private relay datagrams are retired; use public upstream udp: streams.");
        if (postQuantum == PostQuantumPolicy.Disabled) throw new NotSupportedException("Latest relay sessions require CapPq; PostQuantumPolicy.Disabled is not supported.");
        TuningOptions? relayTuning = tailRepair is null ? null : new TuningOptions { TailRepairEnabled = tailRepair };
        if (carryListens is not null)
        {
            if (middle is not null) throw new ArgumentException("--carry-listen cannot be combined with --next middle mode", nameof(carryListens));
            if (carryPsk.Length != 32) throw new ArgumentException("carry listener PSK must be exactly 32 bytes", nameof(carryPsk));
            if (lookSite is not null || lookShape is not null) throw new NotSupportedException("CapCarry listener outer hops currently support plain or obfuscated UDP only; Look is not wired on carried listeners.");
            if (transport == CarrierSelectionMode.FakeTcp) throw new NotSupportedException("CapCarry listener outer hops currently support plain or obfuscated UDP only; fake-TCP outer hops are not wired.");
            if (carryListens.Any(endpoint => endpoint.Port == listen.Port))
                throw new ArgumentException("--listen and --carry-listen must use different UDP ports", nameof(carryListens));
            using ObfsCodec? normalObfs = obfs is null ? null : new ObfsCodec(psk.Span, obfs.PrefixStyle);
            var carryExit = new RelayCarriedExit(carryListens, psk, carryPsk, maxPeers, taskTracker, obfs: obfs, tuning: relayTuning);
            RelayTransportHost? ordinary = null;
            using var carryLink = CancellationTokenSource.CreateLinkedTokenSource(ct);
            try
            {
                ordinary = new RelayTransportHost(listen, psk, maxPeers, taskTracker, onSessionClosed, normalObfs, lookSite: null, lookShape: null,
                    carrier: transport, middle: null, tuning: relayTuning);
                await ordinary.StartAsync(carryLink.Token).ConfigureAwait(false);
                await carryExit.StartAsync(carryLink.Token).ConfigureAwait(false);
                string endpoints = string.Join(',', carryExit.LocalEndPoints.Select(e => e.ToString()));
                CliLog.Info("relay", $"ready listen={ordinary.LocalEndPoint} carriers={ordinary.CarrierSummary} carrier-mode={CarrierText(transport)} capabilities=0x{RelayTransportHost.PublicCapabilities:x} streams=upstream udp=stream");
                CliLog.Info("relay", $"carry ready listen={endpoints} outer-caps=0x{ProtocolV2.CarryOuterCapabilities:x} capabilities=0x{RelayTransportHost.PublicCapabilities:x} streams=upstream udp=stream carrier-mode={CarrierText(transport)}");
                onReady?.Invoke();
                try { await Task.Delay(Timeout.InfiniteTimeSpan, carryLink.Token).ConfigureAwait(false); }
                catch (OperationCanceledException) when (carryLink.IsCancellationRequested) { }
            }
            finally
            {
                carryLink.Cancel();
                if (ordinary is not null)
                {
                    try { await ordinary.DisposeAsync().ConfigureAwait(false); }
                    catch (Exception ex) { CliLog.Error("relay", $"cleanup: {ex.Message}"); }
                }
                try { await carryExit.DisposeAsync().ConfigureAwait(false); }
                catch (Exception ex) { CliLog.Error("relay", $"carry cleanup: {ex.Message}"); }
                CliLog.Info("relay", "stopped");
            }
            return 0;
        }
        else if (!carryPsk.IsEmpty) throw new ArgumentException("a carry PSK requires a carry listener", nameof(carryPsk));
        var host = new RelayTransportHost(listen, psk, maxPeers, taskTracker, onSessionClosed, obfs, lookSite, lookShape,
            carrier: transport, middle: middle, tuning: relayTuning);
        using var link = CancellationTokenSource.CreateLinkedTokenSource(ct);
        try
        {
            await host.StartAsync(link.Token).ConfigureAwait(false);
            string middleText = middle is null ? string.Empty : $" middle-next={string.Join(',', middle.NextHops)} middle-carrier={middle.UpstreamCarrier} middle-paths={middle.Paths} capabilities=0x{ProtocolV2.MiddleImplementedCapabilities:x}";
            CliLog.Info("relay", $"ready listen={host.LocalEndPoint} carriers={host.CarrierSummary} carrier-mode={CarrierText(transport)} capabilities=0x{RelayTransportHost.PublicCapabilities:x}{middleText} streams=upstream udp=stream");
            onReady?.Invoke();
            try { await Task.Delay(Timeout.InfiniteTimeSpan, link.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) when (link.IsCancellationRequested) { }
        }
        finally
        {
            link.Cancel();
            try { await host.DisposeAsync().ConfigureAwait(false); }
            catch (Exception ex) { CliLog.Error("relay", $"cleanup: {ex.Message}"); }
            CliLog.Info("relay", "stopped");
        }
        return 0;
    }

    // During the pre-session handshake only the connected-UDP ICMP port-unreachable pair means the
    // relay is not listening yet. Permanent routing failures (host/network down or unreachable) must
    // fail instead of retrying forever with an ever-growing backoff.
    internal static bool IsTransientHandshakeError(SocketError error) =>
        error is SocketError.ConnectionReset or SocketError.ConnectionRefused;

    // A connected UDP socket reports an ICMP port-unreachable (for example after a relay restart) on a
    // later receive: ECONNREFUSED on Unix and WSAECONNRESET on Windows. Those indications describe the
    // last datagram, not the socket, so the tunnel must keep receiving and let the health probe report
    // the lost peer instead of tearing down the local proxy.
    internal static bool IsTransientTunnelReceiveError(SocketError error) =>
        error is SocketError.ConnectionReset
            or SocketError.ConnectionRefused
            or SocketError.HostDown
            or SocketError.HostUnreachable
            or SocketError.NetworkDown
            or SocketError.NetworkReset
            or SocketError.NetworkUnreachable;


}

/// <summary>Adapts a latest StreamChannelStream to the SOCKS5 connection contract.</summary>
internal sealed class RelayStreamConnection : ISocks5Connection
{
    private readonly Stream _stream;
    public RelayStreamConnection(Stream stream) => _stream = stream;
    public ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct) => _stream.ReadAsync(buffer, ct);
    public ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct) => _stream.WriteAsync(buffer, ct);
    public ValueTask CompleteWritesAsync(CancellationToken ct)
    {
        if (_stream is RelayTrackedStream tracked) return tracked.CompleteWritesAsync(ct);
        if (_stream is StreamChannelStream upstream) return upstream.CompleteWritesAsync(ct);
        if (_stream is MuxStream mux) return mux.CompleteWritesAsync(ct);
        throw new NotSupportedException("the stream does not support half-close");
    }
    public ValueTask DisposeAsync() => _stream.DisposeAsync();
}

/// <summary>Adapts a fixed-target authenticated relay UDP flow to the SOCKS5 server's destination flow contract.</summary>
internal sealed class RelayUdpFlowAdapter : ISocks5UdpFlow
{
    private readonly RelayUdpFlow _flow;
    internal RelayUdpFlowAdapter(RelayUdpFlow flow) => _flow = flow;
    public ValueTask SendAsync(ReadOnlyMemory<byte> payload, CancellationToken ct = default) => _flow.SendAsync(payload, ct);
    public async ValueTask<ReadOnlyMemory<byte>?> ReceiveAsync(CancellationToken ct = default)
    {
        RelayUdpDatagram? datagram = await _flow.ReceiveAsync(ct).ConfigureAwait(false);
        return datagram is null ? null : datagram.Value.Payload;
    }
    public ValueTask DisposeAsync() => _flow.DisposeAsync();
}
