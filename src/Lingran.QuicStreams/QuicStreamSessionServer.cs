using System.Buffers;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Meziantou.Framework.MsQuic;
using Lingran.Auth;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.MsQuic;
using Lingran.MsQuic.Hosting;
using Lingran.QuicFec;

namespace Lingran.QuicStreams;

/// <summary>
/// QUIC-STREAM/1 exit server (ALPN <c>ts1-quic-stream/1</c>). Each admitted connection carries the
/// existing TS1Q bearer admission on client bidirectional stream 0 and one reliable TCP exit flow per
/// later client-initiated bidirectional stream. When opt-in RFC 9221 DATAGRAM support is negotiated, a
/// bidirectional control stream tagged with 0x02 opens an optional best-effort UDP association whose
/// payloads travel in sibling DATAGRAM frames. QUIC owns ordering, retransmission, flow control and
/// congestion control; no TS1 packets, frames, sequence numbers or ACKs are used on this path.
/// </summary>
public sealed partial class QuicStreamSessionServer : IAsyncDisposable
{
    private sealed class ConnectionState : IDisposable
    {
        private long _closeCode;

        internal ConnectionState(MsQuicConnection connection, CancellationToken serverToken)
        {
            Connection = connection;
            Cts = CancellationTokenSource.CreateLinkedTokenSource(serverToken);
        }

        internal MsQuicConnection Connection { get; }
        internal CancellationTokenSource Cts { get; }
        internal MsQuicStream? AdmissionStream { get; set; }
        internal BbrInflightGuard? SendGuard { get; set; }
        internal CancellationTokenSource? AdmissionWatchCts { get; set; }
        internal int LiveFlows;
        internal int MalformedOpenHeaders;
        internal int Admitted;
        internal long CloseCode => Volatile.Read(ref _closeCode);
        internal ConcurrentDictionary<Task, byte> FlowTasks { get; } = new();
        internal ConcurrentDictionary<uint, UdpAssociation> UdpFlows { get; } = new();
        internal ConcurrentDictionary<uint, QuicFecFlowConnection> FecFlows { get; } = new();
        internal FecCapabilities FecNegotiated;
        internal QuicFecSendCredit? FecSendCredit { get; set; }
        internal FecReceiveCredit? FecReceiveCredit { get; set; }
        internal int UdpFecProfile;
        internal FecCapabilities UdpFecNegotiated;
        internal FecReceiveCredit? UdpFecReceiveCredit;
        internal object UdpFecTagGate { get; } = new();
        internal HashSet<uint> UdpFecPendingTags { get; } = new();
        internal Dictionary<uint, long> UdpFecQuarantine { get; } = new();
        internal long UdpFecQuarantineClockOverrideMs = long.MinValue;
        internal long UdpFecReceiverClockOverrideMs = long.MinValue;
        internal long TelemetryId;

        internal void SetCloseCode(long code)
        {
            if (code == 0) return;
            Interlocked.CompareExchange(ref _closeCode, code, 0);
        }

        public void Dispose()
        {
            try { AdmissionWatchCts?.Dispose(); } catch (Exception) { }
            try { Cts.Cancel(); } catch (Exception) { }
            Cts.Dispose();
        }
    }

    private sealed class UdpAssociation
    {
        internal UdpAssociation(
            uint flowId,
            MsQuicStream stream,
            IUdpExitConnection connection,
            UdpDatagramQueue pending,
            UdpFecSender? fecSender = null,
            UdpFecReceiver? fecReceiver = null)
        {
            FlowId = flowId;
            Stream = stream;
            Connection = connection;
            Pending = pending;
            FecSender = fecSender;
            FecReceiver = fecReceiver;
            CreatedAtTicks = Environment.TickCount64;
            LastActivityTicks = CreatedAtTicks;
        }

        internal uint FlowId { get; }
        internal MsQuicStream Stream { get; }
        internal IUdpExitConnection Connection { get; }
        internal UdpDatagramQueue Pending { get; }
        internal UdpFecSender? FecSender { get; }
        internal UdpFecReceiver? FecReceiver { get; }
        internal long CreatedAtTicks { get; }
        internal long LastActivityTicks;
        internal int Closed;

        internal void ObserveUdpFecStats(int lost, int total, int srtMs)
        {
            FecSender?.ObserveLossBlock(lost, total);
            FecReceiver?.UpdateSmoothedRtt(srtMs);
        }
    }

    private readonly record struct FlowOpen(TcpExitRequest? Tcp, UdpExitRequest? Udp);

    private sealed class FlowFailure
    {
        private int _code;

        internal long Code => Volatile.Read(ref _code);

        internal void Report(long code)
        {
            if (code == 0) return;
            Interlocked.CompareExchange(ref _code, (int)code, 0);
        }
    }

    private readonly QuicStreamServerOptions _options;
    private readonly MsQuicListener _listener;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _acceptLoop;
    private readonly ConcurrentDictionary<ConnectionState, byte> _connections = new();
    private readonly ConcurrentDictionary<Task, byte> _tasks = new();
    private long _acceptedConnections;
    private long _deniedConnections;
    private long _capacityDeniedConnections;
    private long _authenticationRejections;
    private long _authenticationTimeouts;
    private int _activeConnections;
    private int _admissionSlots;
    private long _acceptedFlows;
    private long _refusedFlows;
    private long _completedFlows;
    private int _activeFlows;
    private long _malformedOpenHeaders;
    private long _timedOutOpenHeaders;
    private long _clientAborts;
    private long _exitIoErrors;
    private long _datagramReceived;
    private long _datagramIngressDropped;
    private long _datagramQueueDropped;
    private long _datagramPoolFullDropped;
    private long _datagramTooLargeDropped;
    private long _datagramExitDropped;
    private Exception? _acceptLoopFailure;
    private int _disposed;
    private Task? _disposalTask;
    private readonly object _disposeGate = new();

    private QuicStreamSessionServer(QuicStreamServerOptions options, MsQuicListener listener)
    {
        _options = options;
        _listener = listener;
        _acceptLoop = Task.Run(AcceptLoopAsync);
    }

    /// <summary>Starts a QUIC-STREAM/1 listener and its authenticated exit accept loop.</summary>
    /// <exception cref="MsQuicHostRuntimeException">The loaded native MsQuic runtime is missing, unsupported or uses Schannel.</exception>
    /// <exception cref="ArgumentException">The supplied options are invalid.</exception>
    public static async Task<QuicStreamSessionServer> StartAsync(QuicStreamServerOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        MsQuicHostRuntime.EnsureSupported();
        var connectionOptions = new ConnectionOptionsProvider(options);
        var listenerOptions = new MsQuicListenerOptions
        {
            ListenEndPoint = options.ListenEndPoint,
            ListenBacklog = Math.Max(64, options.MaxConcurrentSessions * 4),
            ConnectionOptionsWithAlpnCallback = connectionOptions.GetAsync,
        };
        listenerOptions.ApplicationProtocols.Add(QuicStreamProtocol.Alpn);
        if (options.Fec.Enabled) listenerOptions.ApplicationProtocols.Add(QuicFecProtocol.Alpn);
        if (options.UdpFec.Enabled) listenerOptions.ApplicationProtocols.Add(UdpFecProtocol.Alpn);
        MsQuicListener listener = await MsQuicListener.ListenAsync(listenerOptions, cancellationToken).ConfigureAwait(false);
        return new QuicStreamSessionServer(options, listener);
    }

    /// <summary>The actual listener endpoint, including the assigned port when port 0 was requested.</summary>
    public IPEndPoint LocalEndPoint => _listener.LocalEndPoint;

    /// <summary>Current snapshot of admission, flow, datagram and error counters.</summary>
    public QuicStreamServerStatistics Statistics
    {
        get
        {
            IReadOnlyList<QuicFecFlowStatistics> fecFlows = GetFecFlowStatisticsSnapshots();
            long dataSent = 0, repairSent = 0, initialRepair = 0, harqRepair = 0, directRetransmits = 0;
            long targetMisses = 0, reportsReceived = 0, fresh = 0, stale = 0, samples = 0;
            long rawSamples = 0, syncs = 0, completed = 0, decoded = 0, dataReceived = 0, parityReceived = 0;
            foreach (QuicFecFlowStatistics flow in fecFlows)
            {
                dataSent += flow.DataSymbolsSent;
                repairSent += flow.RepairSymbolsSent;
                initialRepair += flow.InitialRepairSymbolsSent;
                harqRepair += flow.HarqRepairSymbolsSent;
                directRetransmits += flow.DirectRetransmits;
                targetMisses += flow.TargetMisses;
                reportsReceived += flow.ReportsReceived;
                fresh += flow.FreshReportsAccepted;
                stale += flow.StaleReportsRejected;
                samples += flow.LossSamplesObserved;
                rawSamples += flow.CompletedRawSamplesRecorded;
                syncs += flow.SyncFramesReceived;
                completed += flow.BlocksCompleted;
                decoded += flow.BlocksDecoded;
                dataReceived += flow.DataSymbolsReceived;
                parityReceived += flow.ParitySymbolsReceived;
            }
            return new QuicStreamServerStatistics(
                Interlocked.Read(ref _acceptedConnections),
                Interlocked.Read(ref _deniedConnections),
                Interlocked.Read(ref _capacityDeniedConnections),
                Interlocked.Read(ref _authenticationRejections),
                Interlocked.Read(ref _authenticationTimeouts),
                Volatile.Read(ref _activeConnections),
                Interlocked.Read(ref _acceptedFlows),
                Interlocked.Read(ref _refusedFlows),
                Interlocked.Read(ref _completedFlows),
                Volatile.Read(ref _activeFlows),
                Interlocked.Read(ref _malformedOpenHeaders),
                Interlocked.Read(ref _timedOutOpenHeaders),
                Interlocked.Read(ref _clientAborts),
                Interlocked.Read(ref _exitIoErrors))
            {
                DatagramsReceived = Interlocked.Read(ref _datagramReceived),
                DatagramIngressDropped = Interlocked.Read(ref _datagramIngressDropped),
                DatagramQueueDropped = Interlocked.Read(ref _datagramQueueDropped),
                DatagramPoolFullDropped = Interlocked.Read(ref _datagramPoolFullDropped),
                DatagramTooLargeDropped = Interlocked.Read(ref _datagramTooLargeDropped),
                DatagramExitDropped = Interlocked.Read(ref _datagramExitDropped),
                FecLiveFlows = fecFlows.Count,
                FecDataSymbolsSent = dataSent,
                FecRepairSymbolsSent = repairSent,
                FecInitialRepairSymbolsSent = initialRepair,
                FecHarqRepairSymbolsSent = harqRepair,
                FecDirectRetransmits = directRetransmits,
                FecTargetMisses = targetMisses,
                FecReportsReceived = reportsReceived,
                FecFreshReportsAccepted = fresh,
                FecStaleReportsRejected = stale,
                FecLossSamplesObserved = samples,
                FecCompletedRawSamplesRecorded = rawSamples,
                FecSyncFramesReceived = syncs,
                FecBlocksCompleted = completed,
                FecBlocksDecoded = decoded,
                FecDataSymbolsReceived = dataReceived,
                FecParitySymbolsReceived = parityReceived,
            };
        }
    }

    internal long DatagramReceivedCount => Interlocked.Read(ref _datagramReceived);
    internal long DatagramIngressDroppedCount => Interlocked.Read(ref _datagramIngressDropped);
    internal long DatagramQueueDroppedCount => Interlocked.Read(ref _datagramQueueDropped);
    internal long DatagramPoolFullDroppedCount => Interlocked.Read(ref _datagramPoolFullDropped);
    internal long DatagramTooLargeDroppedCount => Interlocked.Read(ref _datagramTooLargeDropped);
    internal long DatagramExitDroppedCount => Interlocked.Read(ref _datagramExitDropped);

    /// <summary>Captures native QUIC connection statistics snapshots for currently tracked connections.</summary>
    public IReadOnlyList<MsQuicConnectionStatisticsSnapshot> GetConnectionStatisticsSnapshots()
    {
        List<MsQuicConnectionStatisticsSnapshot> snapshots = [];
        long id = 0;
        foreach (ConnectionState state in _connections.Keys)
        {
            id++;
            try
            {
                snapshots.Add(MsQuicConnectionStatisticsSnapshot.Capture(state.Connection.GetStatistics(), id));
            }
            catch (Exception)
            {
            }
        }
        return snapshots;
    }

    internal Exception? AcceptLoopFailure => Volatile.Read(ref _acceptLoopFailure);

    internal static MsQuicServerConnectionOptions CreateConnectionOptions(QuicStreamServerOptions options)
        => CreateConnectionOptions(options, options.ServerCertificate!, options.ServerCertificateContext);

    internal static MsQuicServerConnectionOptions CreateConnectionOptions(
        QuicStreamServerOptions options, X509Certificate2 certificate, SslStreamCertificateContext? certificateContext)
        => CreateConnectionOptions(options, certificate, certificateContext, profile: null);

    private enum ConnectionProfile
    {
        Plain,
        TcpFec,
        UdpFec,
    }

    private static MsQuicServerConnectionOptions CreateConnectionOptions(
        QuicStreamServerOptions options, X509Certificate2 certificate, SslStreamCertificateContext? certificateContext, ConnectionProfile? profile)
    {
        List<SslApplicationProtocol> applicationProtocols = profile switch
        {
            ConnectionProfile.Plain => [QuicStreamProtocol.Alpn],
            ConnectionProfile.TcpFec => [QuicFecProtocol.Alpn],
            ConnectionProfile.UdpFec => [UdpFecProtocol.Alpn],
            _ => [QuicStreamProtocol.Alpn],
        };
        if (profile is null)
        {
            if (options.Fec.Enabled) applicationProtocols.Add(QuicFecProtocol.Alpn);
            if (options.UdpFec.Enabled) applicationProtocols.Add(UdpFecProtocol.Alpn);
        }
        bool enableDatagrams;
        int receivedDatagramQueueCapacity;
        if (profile is null)
        {
            enableDatagrams = options.EnableDatagrams || options.Fec.Enabled || options.UdpFec.Enabled;
            receivedDatagramQueueCapacity = options.Fec.Enabled ? QuicFecProtocol.ReceiveQueueCapacity
                : options.UdpFec.Enabled ? UdpFecProtocol.ReceiveQueueCapacity : QuicStreamDatagramProtocol.ReceiveQueueCapacity;
        }
        else
        {
            // Connection options are selected before the handshake from the ALPN protocols the peer offered.
            // Plain ts1-quic-stream/1 connections keep the listener's configured DATAGRAM policy and 32-slot queue;
            // the FEC profiles opt into DATAGRAM only on their own connections.
            enableDatagrams = profile == ConnectionProfile.Plain
                ? options.EnableDatagrams
                : profile == ConnectionProfile.TcpFec ? options.Fec.Enabled : options.UdpFec.Enabled;
            receivedDatagramQueueCapacity = profile switch
            {
                ConnectionProfile.TcpFec => QuicFecProtocol.ReceiveQueueCapacity,
                ConnectionProfile.UdpFec => UdpFecProtocol.ReceiveQueueCapacity,
                _ => QuicStreamDatagramProtocol.ReceiveQueueCapacity,
            };
        }
        return new MsQuicServerConnectionOptions
        {
            MaxInboundBidirectionalStreams = QuicStreamProtocol.GetServerMaxInboundBidirectionalStreams(options.MaxConcurrentFlowsPerConnection),
            MaxInboundUnidirectionalStreams = QuicStreamProtocol.MaxInboundUnidirectionalStreams,
            EnableDatagrams = enableDatagrams,
            ReceivedDatagramQueueCapacity = receivedDatagramQueueCapacity,
            IdleTimeout = options.IdleTimeout,
            HandshakeTimeout = options.HandshakeTimeout,
            StreamReceiveWindowBytes = options.StreamReceiveWindowBytes,
            StreamReceiveBufferBytes = options.StreamReceiveBufferBytes,
            ConnectionFlowControlWindowBytes = options.ConnectionFlowControlWindowBytes,
            CongestionControlAlgorithm = options.CongestionControlAlgorithm,
            DefaultStreamErrorCode = QuicStreamProtocol.ExitIoErrorCode,
            DefaultCloseErrorCode = QuicStreamProtocol.HandlerFailureCloseCode,
            StreamDisposeTimeout = TimeSpan.FromMilliseconds(Math.Max(50, Math.Min(1000, options.CleanupTimeout.TotalMilliseconds))),
            ServerAuthenticationOptions = new SslServerAuthenticationOptions
            {
                ServerCertificate = certificate,
                ServerCertificateContext = certificateContext,
                EnabledSslProtocols = SslProtocols.Tls13,
                ApplicationProtocols = applicationProtocols,
            },
        };
    }

    private static bool OffersProtocol(IReadOnlyList<SslApplicationProtocol> offered, SslApplicationProtocol protocol)
    {
        for (int i = 0; i < offered.Count; i++)
        {
            if (offered[i].Protocol.Span.SequenceEqual(protocol.Protocol.Span)) return true;
        }
        return false;
    }

    private static ConnectionProfile SelectConnectionProfile(QuicStreamServerOptions options, IReadOnlyList<SslApplicationProtocol> offered)
    {
        // A connection offering the plain ALPN keeps plain semantics even when FEC profiles are also offered.
        if (OffersProtocol(offered, QuicStreamProtocol.Alpn)) return ConnectionProfile.Plain;
        if (options.Fec.Enabled && OffersProtocol(offered, QuicFecProtocol.Alpn)) return ConnectionProfile.TcpFec;
        if (options.UdpFec.Enabled && OffersProtocol(offered, UdpFecProtocol.Alpn)) return ConnectionProfile.UdpFec;
        return ConnectionProfile.Plain;
    }

    internal static MsQuicServerConnectionOptions CreateConnectionOptionsForOfferedProtocols(
        QuicStreamServerOptions options, IReadOnlyList<SslApplicationProtocol> offered)
        => CreateConnectionOptions(options, options.ServerCertificate!, options.ServerCertificateContext,
            SelectConnectionProfile(options, offered));

    private sealed class ConnectionOptionsProvider
    {
        private readonly QuicStreamServerOptions _options;
        private readonly MsQuicServerConnectionOptions? _staticPlainOptions;
        private readonly MsQuicServerConnectionOptions? _staticTcpFecOptions;
        private readonly MsQuicServerConnectionOptions? _staticUdpFecOptions;
        private readonly object _gate = new();
        private readonly Dictionary<(ConnectionProfile Profile, string Fingerprint), MsQuicServerConnectionOptions> _cachedOptions = [];

        internal ConnectionOptionsProvider(QuicStreamServerOptions options)
        {
            _options = options;
            if (options.CertificateSource is null)
            {
                _staticPlainOptions = CreateConnectionOptions(options, options.ServerCertificate!, options.ServerCertificateContext, ConnectionProfile.Plain);
                if (options.Fec.Enabled)
                    _staticTcpFecOptions = CreateConnectionOptions(options, options.ServerCertificate!, options.ServerCertificateContext, ConnectionProfile.TcpFec);
                if (options.UdpFec.Enabled)
                    _staticUdpFecOptions = CreateConnectionOptions(options, options.ServerCertificate!, options.ServerCertificateContext, ConnectionProfile.UdpFec);
            }
        }

        private ConnectionProfile SelectProfile(IReadOnlyList<SslApplicationProtocol> offered)
            => SelectConnectionProfile(_options, offered);

        private MsQuicServerConnectionOptions? GetStaticOptions(ConnectionProfile profile) => profile switch
        {
            ConnectionProfile.TcpFec => _staticTcpFecOptions,
            ConnectionProfile.UdpFec => _staticUdpFecOptions,
            _ => _staticPlainOptions,
        };

        internal async ValueTask<MsQuicServerConnectionOptions> GetAsync(
            SslClientHelloInfo clientHello, IReadOnlyList<SslApplicationProtocol> offeredProtocols, CancellationToken cancellationToken)
        {
            ConnectionProfile profile = SelectProfile(offeredProtocols);
            MsQuicServerConnectionOptions? staticOptions = GetStaticOptions(profile);
            if (staticOptions is not null) return staticOptions;
            QuicStreamServerCertificate certificate = await _options.CertificateSource!(cancellationToken).ConfigureAwait(false)
                ?? throw new InvalidOperationException("The QUIC-STREAM/1 certificate source returned null.");
            lock (_gate)
            {
                var key = (profile, certificate.Fingerprint);
                if (!_cachedOptions.TryGetValue(key, out MsQuicServerConnectionOptions? next))
                {
                    next = CreateConnectionOptions(_options, certificate.Certificate, certificate.CertificateContext, profile);
                    _cachedOptions[key] = next;
                }
                return next;
            }
        }
    }

    /// <summary>
    /// Stops the listener, cancels active connections and waits boundedly for their teardown.
    /// </summary>
    public ValueTask DisposeAsync()
    {
        Task disposal;
        TaskCompletionSource? owner = null;
        lock (_disposeGate)
        {
            if (_disposalTask is null)
            {
                owner = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                _disposalTask = owner.Task;
            }
            disposal = _disposalTask;
        }
        if (owner is not null) _ = CompleteDisposalAsync(owner);
        return new ValueTask(disposal);
    }

    private async Task CompleteDisposalAsync(TaskCompletionSource completion)
    {
        try
        {
            await DisposeCoreAsync().ConfigureAwait(false);
            completion.TrySetResult();
        }
        catch (Exception exception)
        {
            completion.TrySetException(exception);
        }
    }

    private async Task DisposeCoreAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _cts.Cancel();
        long deadline = Environment.TickCount64 + (long)_options.ShutdownTimeout.TotalMilliseconds;
        bool completedOnTime = true;
        Exception? failure = null;

        Task listenerDisposal = _listener.DisposeAsync().AsTask();
        try
        {
            if (!await WaitWithinAsync(listenerDisposal, deadline).ConfigureAwait(false)) completedOnTime = false;
        }
        catch (Exception exception) { failure ??= exception; }
        try
        {
            if (!await WaitWithinAsync(_acceptLoop, deadline).ConfigureAwait(false)) completedOnTime = false;
        }
        catch (Exception exception) { failure ??= exception; }

        Task[] tasks = _tasks.Keys.ToArray();
        foreach (Task task in tasks)
        {
            try
            {
                if (!await WaitWithinAsync(task, deadline).ConfigureAwait(false)) completedOnTime = false;
            }
            catch (Exception exception) { failure ??= exception; }
        }

        if (completedOnTime && failure is null)
        {
            try { _cts.Dispose(); } catch (Exception) { }
            return;
        }
        if (failure is not null) ExceptionDispatchInfo.Capture(failure).Throw();
        throw new TimeoutException(
            "The QUIC-STREAM/1 server did not finish disposing within ShutdownTimeout. Outstanding state: " +
            $"{Volatile.Read(ref _activeConnections)} active connection(s), {_tasks.Count} tracked task(s).");
    }

    private static async Task<bool> WaitWithinAsync(Task task, long deadline)
    {
        if (task.IsCompleted)
        {
            try { await task.ConfigureAwait(false); } catch (Exception) { }
            return true;
        }
        long remaining = deadline - Environment.TickCount64;
        if (remaining <= 0) return false;
        try
        {
            await task.WaitAsync(TimeSpan.FromMilliseconds(remaining)).ConfigureAwait(false);
            return true;
        }
        catch (TimeoutException)
        {
            return false;
        }
        catch (Exception)
        {
            return true;
        }
    }

    private async Task AcceptLoopAsync()
    {
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                MsQuicConnection connection;
                try
                {
                    connection = await _listener.AcceptConnectionAsync(_cts.Token).ConfigureAwait(false);
                }
                catch (Exception ex) when (_cts.IsCancellationRequested || ex is ObjectDisposedException || ex is OperationCanceledException)
                {
                    break;
                }
                catch (Exception ex)
                {
                    Volatile.Write(ref _acceptLoopFailure, ex);
                    break;
                }

                bool slotHeld = TryEnterAdmissionSlot();
                Task task = RunConnectionAsync(connection, slotHeld);
                _tasks.TryAdd(task, 0);
                _ = task.ContinueWith(
                    static (completed, state) => ((ConcurrentDictionary<Task, byte>)state!).TryRemove(completed, out _),
                    _tasks,
                    CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);
            }
        }
        catch (Exception exception)
        {
            Volatile.Write(ref _acceptLoopFailure, exception);
        }
    }

    private bool TryEnterAdmissionSlot()
    {
        while (true)
        {
            int current = Volatile.Read(ref _admissionSlots);
            if (current >= _options.MaxConcurrentSessions) return false;
            if (Interlocked.CompareExchange(ref _admissionSlots, current + 1, current) == current) return true;
        }
    }

    private async Task RunConnectionAsync(MsQuicConnection connection, bool slotHeld)
    {
        long closeCode = QuicStreamProtocol.ProtocolViolationCloseCode;
        using var state = new ConnectionState(connection, _cts.Token);
        state.TelemetryId = UdpRuntimeTelemetry.Register(connection, "server");
        _connections.TryAdd(state, 0);
        try
        {
            if (!slotHeld)
            {
                Interlocked.Increment(ref _capacityDeniedConnections);
                closeCode = QuicStreamProtocol.CapacityExceededCloseCode;
            }
            else
            {
                Interlocked.Increment(ref _activeConnections);
                try
                {
                    closeCode = await ServeConnectionAsync(state).ConfigureAwait(false);
                }
                catch (Exception)
                {
                    closeCode = _cts.IsCancellationRequested ? QuicStreamProtocol.ServerShutdownCloseCode : QuicStreamProtocol.ProtocolViolationCloseCode;
                }
                finally
                {
                    Interlocked.Decrement(ref _activeConnections);
                    Interlocked.Decrement(ref _admissionSlots);
                }
            }

            try { await CloseConnectionAsync(state.Connection, closeCode).ConfigureAwait(false); }
            catch (Exception) { }
        }
        finally
        {
            _connections.TryRemove(state, out _);
            UdpRuntimeTelemetry.Unregister(Interlocked.Exchange(ref state.TelemetryId, 0));
        }
    }

    private async Task<long> ServeConnectionAsync(ConnectionState state)
    {
        MsQuicConnection connection = state.Connection;
        string negotiatedAlpn = connection.NegotiatedApplicationProtocol.ToString();
        if (string.Equals(negotiatedAlpn, QuicFecProtocol.AlpnText, StringComparison.Ordinal))
        {
            if (!_options.Fec.Enabled)
            {
                Interlocked.Increment(ref _deniedConnections);
                return QuicStreamProtocol.ProtocolViolationCloseCode;
            }
            return await ServeFecConnectionAsync(state).ConfigureAwait(false);
        }
        if (string.Equals(negotiatedAlpn, UdpFecProtocol.AlpnText, StringComparison.Ordinal))
        {
            if (!_options.UdpFec.Enabled)
            {
                Interlocked.Increment(ref _deniedConnections);
                return QuicStreamProtocol.ProtocolViolationCloseCode;
            }
            return await ServeUdpFecConnectionAsync(state).ConfigureAwait(false);
        }
        if (!string.Equals(negotiatedAlpn, QuicStreamProtocol.AlpnText, StringComparison.Ordinal))
        {
            Interlocked.Increment(ref _deniedConnections);
            return QuicStreamProtocol.ProtocolViolationCloseCode;
        }

        if (_options.EffectiveBbrInflightGain is double gain)
        {
            state.SendGuard = new BbrInflightGuard(connection, gain,
                QuicStreamProtocol.BbrInflightGuardMinimumBytes, QuicStreamProtocol.BbrInflightGuardMaximumBytes);
        }

        if (_options.EnableDatagrams)
        {
            connection.SetDatagramReceiveHandler(datagram => HandleDatagram(state, datagram));
        }

        using (var admissionCts = CancellationTokenSource.CreateLinkedTokenSource(state.Cts.Token))
        {
            admissionCts.CancelAfter(_options.AuthenticationTimeout);
            try
            {
                MsQuicStream admission = await connection.AcceptInboundStreamAsync(admissionCts.Token).ConfigureAwait(false);
                state.AdmissionStream = admission;
                if (admission.Id != QuicStreamProtocol.AdmissionStreamId || admission.Type != MsQuicStreamType.Bidirectional)
                {
                    Interlocked.Increment(ref _deniedConnections);
                    return QuicStreamProtocol.ProtocolViolationCloseCode;
                }
                string token = await MsQuicHostProtocol.ReadAdmissionRequestAsync(admission, admissionCts.Token).ConfigureAwait(false);

                // Watch the receive side of the admission stream without cancelling the read: a
                // cancelled MsQuicStream read aborts that half with the default stream error code,
                // which would send STOP_SENDING 0x2002 to a conformant client that only FINs the
                // admission stream after reading Accepted. Any byte after the admission request is
                // a protocol violation at any time, before or after acceptance.
                var admissionWatchCts = CancellationTokenSource.CreateLinkedTokenSource(state.Cts.Token);
                state.AdmissionWatchCts = admissionWatchCts;
                byte[] extraAdmissionByte = new byte[1];
                Task<int> admissionRemainder = admission.ReadAsync(extraAdmissionByte, admissionWatchCts.Token).AsTask();
                bool admissionRemainderCompleted = false;
                using (var graceCts = CancellationTokenSource.CreateLinkedTokenSource(admissionCts.Token))
                {
                    Task grace = Task.Delay(TimeSpan.FromMilliseconds(50), graceCts.Token);
                    Task winner = await Task.WhenAny(admissionRemainder, grace).ConfigureAwait(false);
                    graceCts.Cancel();
                    if (winner == admissionRemainder)
                    {
                        admissionRemainderCompleted = true;
                        if (await admissionRemainder.ConfigureAwait(false) > 0)
                        {
                            Interlocked.Increment(ref _deniedConnections);
                            return QuicStreamProtocol.ProtocolViolationCloseCode;
                        }
                    }
                }

                bool authenticated;
                try
                {
                    BearerTokenAuthenticationResult authentication = await _options.Authenticator!.AuthenticateAsync(token, admissionCts.Token).ConfigureAwait(false);
                    authenticated = authentication.Succeeded;
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch (Exception)
                {
                    authenticated = false;
                }
                if (!authenticated)
                {
                    Interlocked.Increment(ref _deniedConnections);
                    Interlocked.Increment(ref _authenticationRejections);
                    await TryWriteAdmissionAsync(admission, MsQuicHostProtocol.Rejected, admissionCts.Token).ConfigureAwait(false);
                    return QuicStreamProtocol.AuthenticationRejectedCloseCode;
                }

                await MsQuicHostProtocol.WriteAdmissionResponseAsync(admission, MsQuicHostProtocol.Accepted, admissionCts.Token).ConfigureAwait(false);
                try { admission.CompleteWrites(); } catch (Exception) { }
                Interlocked.Increment(ref _acceptedConnections);
                Volatile.Write(ref state.Admitted, 1);
                if (!admissionRemainderCompleted)
                {
                    _ = WatchAdmissionRemainderAsync(state, admissionRemainder, extraAdmissionByte);
                }
            }
            catch (OperationCanceledException) when (_cts.IsCancellationRequested)
            {
                Interlocked.Increment(ref _deniedConnections);
                return QuicStreamProtocol.ServerShutdownCloseCode;
            }
            catch (OperationCanceledException) when (state.Cts.IsCancellationRequested)
            {
                Interlocked.Increment(ref _deniedConnections);
                return state.CloseCode != 0 ? state.CloseCode : QuicStreamProtocol.ProtocolViolationCloseCode;
            }
            catch (OperationCanceledException)
            {
                Interlocked.Increment(ref _deniedConnections);
                Interlocked.Increment(ref _authenticationTimeouts);
                return QuicStreamProtocol.AuthenticationRejectedCloseCode;
            }
            catch (MsQuicHostProtocolException)
            {
                Interlocked.Increment(ref _deniedConnections);
                return QuicStreamProtocol.ProtocolViolationCloseCode;
            }
            catch (MsQuicException)
            {
                Interlocked.Increment(ref _deniedConnections);
                return _cts.IsCancellationRequested ? QuicStreamProtocol.ServerShutdownCloseCode : QuicStreamProtocol.ProtocolViolationCloseCode;
            }
            catch (Exception)
            {
                Interlocked.Increment(ref _deniedConnections);
                return _cts.IsCancellationRequested ? QuicStreamProtocol.ServerShutdownCloseCode : QuicStreamProtocol.ProtocolViolationCloseCode;
            }
        }

        while (!state.Cts.IsCancellationRequested)
        {
            MsQuicStream stream;
            try
            {
                stream = await connection.AcceptInboundStreamAsync(state.Cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (MsQuicException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }

            if (stream.Type != MsQuicStreamType.Bidirectional)
            {
                TryAbortStream(stream, QuicStreamProtocol.ProtocolViolationCloseCode);
                _ = DisposeStreamQuietlyAsync(stream);
                continue;
            }

            Task flowTask = HandleFlowGuardedAsync(state, stream);
            state.FlowTasks.TryAdd(flowTask, 0);
            _ = flowTask.ContinueWith(
                static (completed, tasks) => ((ConcurrentDictionary<Task, byte>)tasks!).TryRemove(completed, out _),
                state.FlowTasks,
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
        }

        Task[] flows = state.FlowTasks.Keys.ToArray();
        if (flows.Length > 0)
        {
            try { await Task.WhenAll(flows).WaitAsync(_options.CleanupTimeout).ConfigureAwait(false); }
            catch (Exception) { }
        }
        if (state.AdmissionStream is not null)
        {
            try { await state.AdmissionStream.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }

        if (_cts.IsCancellationRequested) return QuicStreamProtocol.ServerShutdownCloseCode;
        return state.CloseCode != 0 ? state.CloseCode : 0;
    }

    private async Task WatchAdmissionRemainderAsync(ConnectionState state, Task<int> remainder, byte[] buffer)
    {
        try
        {
            int read = await remainder.ConfigureAwait(false);
            GC.KeepAlive(buffer);
            if (read <= 0) return;
            // Extra bytes after the admission request (even after Accepted) are a protocol
            // violation for the whole connection; the connection close code is 0x1003.
            state.SetCloseCode(QuicStreamProtocol.ProtocolViolationCloseCode);
            try { await state.Cts.CancelAsync().ConfigureAwait(false); } catch (Exception) { }
        }
        catch (Exception)
        {
        }
    }

    private async ValueTask TryWriteAdmissionAsync(MsQuicStream stream, byte response, CancellationToken cancellationToken)
    {
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(2));
            await MsQuicHostProtocol.WriteAdmissionResponseAsync(stream, response, timeout.Token).ConfigureAwait(false);
            try { stream.CompleteWrites(); } catch (Exception) { }
            // Grace period: allow MsQuic to transmit the queued Rejected STREAM frame and FIN before
            // CONNECTION_CLOSE is sent. Without it, an immediate connection shutdown can discard the
            // queued STREAM frame and the peer only observes the close code 0x1001, not the 0x01 byte.
            // The admission stream cannot be read here: its receive side was already aborted by the
            // bounded extra-bytes probe (a cancelled stream read closes that half of the stream).
            try
            {
                await Task.Delay(TimeSpan.FromMilliseconds(Math.Clamp(_options.CleanupTimeout.TotalMilliseconds, 50, 250)), cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
        }
        catch (Exception)
        {
        }
    }

    private async Task HandleFlowGuardedAsync(ConnectionState state, MsQuicStream stream)
    {
        try
        {
            await HandleFlowAsync(state, stream).ConfigureAwait(false);
        }
        catch (Exception)
        {
            TryAbortStream(stream, QuicStreamProtocol.ExitIoErrorCode);
        }
        finally
        {
            try
            {
                await stream.DisposeAsync().AsTask()
                    .WaitAsync(TimeSpan.FromMilliseconds(Math.Max(100, _options.CleanupTimeout.TotalMilliseconds)))
                    .ConfigureAwait(false);
            }
            catch (Exception)
            {
            }
        }
    }

    private async Task HandleFlowAsync(ConnectionState state, MsQuicStream stream)
    {
        using var flowCts = CancellationTokenSource.CreateLinkedTokenSource(state.Cts.Token);
        ITcpExitConnection? exitConnection = null;
        bool flowSlot = false;
        long failureCode = 0;
        try
        {
            FlowOpen? open = await ReadFlowOpenAsync(state, stream, flowCts.Token).ConfigureAwait(false);
            if (open is null) return;
            if (open.Value.Udp is not null)
            {
                await HandleUdpFlowAsync(state, stream, open.Value.Udp, flowCts).ConfigureAwait(false);
                return;
            }
            if (Volatile.Read(ref state.UdpFecProfile) != 0)
            {
                Interlocked.Increment(ref _refusedFlows);
                await SendStatusAsync(stream, TcpExitStatus.InvalidRequest, flowCts.Token).ConfigureAwait(false);
                return;
            }
            TcpExitRequest request = open.Value.Tcp!;

            if (!TryEnterFlowSlot(state))
            {
                Interlocked.Increment(ref _refusedFlows);
                await SendStatusAsync(stream, TcpExitStatus.LimitExceeded, flowCts.Token).ConfigureAwait(false);
                return;
            }
            flowSlot = true;

            bool allowed;
            try
            {
                allowed = await _options.Authorizer.AuthorizeAsync(
                    new TcpExitAuthorizationContext(checked((uint)stream.Id), request), flowCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (flowCts.IsCancellationRequested)
            {
                return;
            }
            catch (Exception)
            {
                allowed = false;
            }
            if (!allowed)
            {
                await SendStatusAsync(stream, TcpExitStatus.Denied, flowCts.Token).ConfigureAwait(false);
                return;
            }

            TcpExitStatus status = TcpExitStatus.ConnectFailed;
            try
            {
                using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(flowCts.Token);
                connectCts.CancelAfter(_options.ConnectTimeout);
                exitConnection = await _options.Connector.ConnectAsync(request, connectCts.Token).ConfigureAwait(false);
                status = exitConnection is null ? TcpExitStatus.ConnectFailed : TcpExitStatus.Success;
            }
            catch (OperationCanceledException) when (flowCts.IsCancellationRequested)
            {
                return;
            }
            catch (OperationCanceledException)
            {
                status = TcpExitStatus.Timeout;
            }
            catch (SocketException ex)
            {
                status = MapSocketFailure(ex.SocketErrorCode);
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
                await SendStatusAsync(stream, status, flowCts.Token).ConfigureAwait(false);
                return;
            }
            Interlocked.Increment(ref _acceptedFlows);

            try
            {
                await stream.WriteAsync(TcpExitProtocol.EncodeResponse(TcpExitStatus.Success), completeWrites: false, flowCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (flowCts.IsCancellationRequested)
            {
                return;
            }
            catch (MsQuicException ex)
            {
                long code = MapStreamExceptionCode(ex);
                failureCode = code;
                if (code == QuicStreamProtocol.ClientAbortCode)
                    Interlocked.Increment(ref _clientAborts);
                else
                    Interlocked.Increment(ref _exitIoErrors);
                return;
            }
            catch (Exception)
            {
                failureCode = QuicStreamProtocol.ExitIoErrorCode;
                Interlocked.Increment(ref _exitIoErrors);
                return;
            }

            using var relayCts = CancellationTokenSource.CreateLinkedTokenSource(flowCts.Token);
            var failure = new FlowFailure();
            Task toExit = PumpClientToExitAsync(stream, exitConnection, relayCts, failure);
            Task toClient = PumpExitToClientAsync(exitConnection, stream, state.SendGuard, relayCts, failure);
            await Task.WhenAll(toExit, toClient).ConfigureAwait(false);
            if (failure.Code != 0)
            {
                failureCode = failure.Code;
                if (failureCode == QuicStreamProtocol.ClientAbortCode)
                    Interlocked.Increment(ref _clientAborts);
                else
                    Interlocked.Increment(ref _exitIoErrors);
            }
        }
        catch (OperationCanceledException) when (flowCts.IsCancellationRequested)
        {
        }
        catch (MsQuicException ex)
        {
            if (ex.ApplicationErrorCode == QuicStreamProtocol.ClientAbortCode)
            {
                Interlocked.Increment(ref _clientAborts);
                failureCode = QuicStreamProtocol.ClientAbortCode;
            }
            else
            {
                Interlocked.Increment(ref _exitIoErrors);
                failureCode = QuicStreamProtocol.ExitIoErrorCode;
            }
        }
        catch (Exception)
        {
            Interlocked.Increment(ref _exitIoErrors);
            failureCode = QuicStreamProtocol.ExitIoErrorCode;
        }
        finally
        {
            if (failureCode != 0)
            {
                TryAbortStream(stream, failureCode);
            }
            if (exitConnection is not null)
            {
                try { await exitConnection.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            if (flowSlot)
            {
                Interlocked.Decrement(ref _activeFlows);
                Interlocked.Increment(ref _completedFlows);
                Interlocked.Decrement(ref state.LiveFlows);
            }
        }
    }

    private async ValueTask HandleUdpFlowAsync(ConnectionState state, MsQuicStream stream, UdpExitRequest request, CancellationTokenSource flowCts)
    {
        CancellationToken cancellationToken = flowCts.Token;
        bool udpFec = Volatile.Read(ref state.UdpFecProfile) != 0;
        if ((!udpFec && !_options.EnableDatagrams)
            || !state.Connection.IsDatagramSendEnabled
            || stream.Id < 0
            || stream.Id > uint.MaxValue
            || (udpFec && state.Connection.MaxDatagramSendSize - UdpFecProtocol.CodedHeaderLength < QuicFecProtocol.MinHelloSymbolBytes))
        {
            await SendUdpStatusAsync(stream, UdpExitStatus.InvalidRequest, cancellationToken).ConfigureAwait(false);
            return;
        }

        uint rawStreamId = (uint)stream.Id;
        uint flowId = udpFec ? rawStreamId & UdpFecProtocol.MaxFlowTag : rawStreamId;
        bool flowSlot = false;
        bool tagReserved = false;
        IUdpExitConnection? exitConnection = null;
        UdpAssociation? association = null;
        long failureCode = 0;
        bool graceful = false;
        try
        {
            if (udpFec)
            {
                if (!TryReserveUdpFecTag(state, flowId))
                {
                    Interlocked.Increment(ref _refusedFlows);
                    await SendUdpStatusAsync(stream, UdpExitStatus.InvalidRequest, cancellationToken).ConfigureAwait(false);
                    return;
                }
                tagReserved = true;
            }
            if (!TryEnterFlowSlot(state))
            {
                Interlocked.Increment(ref _refusedFlows);
                await SendUdpStatusAsync(stream, UdpExitStatus.LimitExceeded, cancellationToken).ConfigureAwait(false);
                return;
            }
            flowSlot = true;

            bool allowed;
            try
            {
                using var authorizationCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                authorizationCts.CancelAfter(_options.UdpOptions.AuthorizationTimeout);
                allowed = await _options.UdpAuthorizer.AuthorizeAsync(
                    new UdpExitAuthorizationContext(flowId, request), authorizationCts.Token).ConfigureAwait(false);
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
                await SendUdpStatusAsync(stream, UdpExitStatus.Denied, cancellationToken).ConfigureAwait(false);
                return;
            }

            UdpExitStatus status = UdpExitStatus.ConnectFailed;
            try
            {
                using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                connectCts.CancelAfter(_options.UdpOptions.ConnectTimeout);
                exitConnection = await _options.UdpConnector.ConnectAsync(request, connectCts.Token).ConfigureAwait(false);
                status = exitConnection is null ? UdpExitStatus.ConnectFailed : UdpExitStatus.Success;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return;
            }
            catch (OperationCanceledException)
            {
                status = UdpExitStatus.Timeout;
            }
            catch (SocketException exception)
            {
                status = exception.SocketErrorCode == SocketError.TimedOut ? UdpExitStatus.Timeout : UdpExitStatus.ConnectFailed;
            }
            catch (Exception)
            {
                status = UdpExitStatus.ConnectFailed;
            }

            if (status != UdpExitStatus.Success || exitConnection is null)
            {
                if (exitConnection is not null)
                {
                    try { await exitConnection.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                    exitConnection = null;
                }
                await SendUdpStatusAsync(stream, status, cancellationToken).ConfigureAwait(false);
                return;
            }
            Interlocked.Increment(ref _acceptedFlows);

            var pending = new UdpDatagramQueue(_options.UdpOptions.MaxPendingDatagramsPerFlow);
            UdpFecSender? fecSender = null;
            UdpFecReceiver? fecReceiver = null;
            if (udpFec)
            {
                int srtMs = QuicUdpFecSupport.GetSrtMs(state.Connection);
                FecCapabilities negotiated = state.UdpFecNegotiated;
                FecReceiveCredit receiveCredit = state.UdpFecReceiveCredit
                    ?? throw new InvalidOperationException("The UDP-FEC shared receive ledger is unavailable.");
                fecSender = new UdpFecSender(flowId, _options.UdpFec, negotiated, state.Connection.MaxDatagramSendSize, 0.0, 8);
                fecReceiver = new UdpFecReceiver(flowId, _options.UdpFec, negotiated, srtMs, receiveCredit, payload =>
                {
                    UdpAssociation? current = association;
                    if (current is null || Volatile.Read(ref current.Closed) != 0) return;
                    if (payload.Length > _options.UdpOptions.MaxDatagramPayloadBytes) return;
                    if (current.Pending.TryEnqueue(payload, out bool droppedOldest))
                    {
                        if (droppedOldest) Interlocked.Increment(ref _datagramQueueDropped);
                        Interlocked.Increment(ref _datagramReceived);
                        Volatile.Write(ref current.LastActivityTicks, Environment.TickCount64);
                    }
                });
            }
            var candidate = new UdpAssociation(flowId, stream, exitConnection, pending, fecSender, fecReceiver);
            if (!state.UdpFlows.TryAdd(flowId, candidate))
            {
                await SendUdpStatusAsync(stream, UdpExitStatus.SocketFailed, cancellationToken).ConfigureAwait(false);
                return;
            }
            association = candidate;
            if (tagReserved)
            {
                CompleteUdpFecTagReservation(state, flowId);
                tagReserved = false;
            }

            try
            {
                try
                {
                    using var statusCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    statusCts.CancelAfter(_options.UdpOptions.CleanupTimeout);
                    await stream.WriteAsync(UdpExitProtocol.EncodeStatus(UdpExitStatus.Success), completeWrites: false, statusCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    return;
                }
                catch (MsQuicException exception)
                {
                    failureCode = MapStreamExceptionCode(exception);
                    if (failureCode == QuicStreamProtocol.ClientAbortCode)
                        Interlocked.Increment(ref _clientAborts);
                    else
                        Interlocked.Increment(ref _exitIoErrors);
                    return;
                }
                catch (Exception)
                {
                    failureCode = QuicStreamProtocol.ExitIoErrorCode;
                    Interlocked.Increment(ref _exitIoErrors);
                    return;
                }

                using var relayCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                var failure = new FlowFailure();
                Task toExit = PumpUdpPendingToExitAsync(association, relayCts, failure);
                // The Linux fast receive path blocks the pump for at most 100 ms per attempt. Run it on its
                // own task so starting the other pumps / control watchers never blocks on the exit socket.
                bool fastExitReceive = OperatingSystem.IsLinux() && association.Connection is IUdpExitFastConnection;
                Task toClient = fastExitReceive
                    ? Task.Factory.StartNew(() => PumpUdpExitToClientAsync(state, association, relayCts, failure), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default).Unwrap()
                    : PumpUdpExitToClientAsync(state, association, relayCts, failure);
                Task control = WatchUdpControlAsync(association, relayCts, failure);
                Task lifetime = WatchUdpLifetimeAsync(association, relayCts);
                await Task.WhenAll(toExit, toClient, control, lifetime).ConfigureAwait(false);
                if (failure.Code != 0)
                {
                    failureCode = failure.Code;
                    if (failureCode == QuicStreamProtocol.ExitIoErrorCode)
                        Interlocked.Increment(ref _exitIoErrors);
                }
                else if (!cancellationToken.IsCancellationRequested)
                {
                    graceful = true;
                }
            }
            finally
            {
                CloseUdpAssociation(state, flowId, association, udpFec);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (MsQuicException exception)
        {
            if (exception.ApplicationErrorCode == QuicStreamProtocol.ClientAbortCode)
            {
                Interlocked.Increment(ref _clientAborts);
                failureCode = QuicStreamProtocol.ClientAbortCode;
            }
            else
            {
                Interlocked.Increment(ref _exitIoErrors);
                failureCode = QuicStreamProtocol.ExitIoErrorCode;
            }
        }
        catch (Exception)
        {
            Interlocked.Increment(ref _exitIoErrors);
            failureCode = QuicStreamProtocol.ExitIoErrorCode;
        }
        finally
        {
            if (tagReserved) ReleaseUdpFecTagReservation(state, flowId, quarantine: true);
            if (association is not null)
            {
                CloseUdpAssociation(state, flowId, association, udpFec);
            }
            if (failureCode != 0)
            {
                TryAbortStream(stream, failureCode);
            }
            else if (graceful)
            {
                try { stream.CompleteWrites(); } catch (Exception) { }
            }
            if (exitConnection is not null)
            {
                try { await exitConnection.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            if (flowSlot)
            {
                Interlocked.Decrement(ref _activeFlows);
                Interlocked.Increment(ref _completedFlows);
                Interlocked.Decrement(ref state.LiveFlows);
            }
        }
    }

    private void HandleDatagram(ConnectionState state, ReadOnlySpan<byte> datagram)
    {
        if (Volatile.Read(ref state.Admitted) == 0)
        {
            Interlocked.Increment(ref _datagramIngressDropped);
            Interlocked.Increment(ref UdpRuntimeCounters.ServerIngressDropped);
            return; // Datagrams are discarded before admission.
        }
        if (!QuicStreamDatagramProtocol.TryDecodeDatagram(datagram, out uint flowId, out int payloadOffset))
        {
            Interlocked.Increment(ref _datagramIngressDropped);
            Interlocked.Increment(ref UdpRuntimeCounters.ServerIngressDropped);
            return;
        }
        ReadOnlySpan<byte> payload = datagram[payloadOffset..];
        if (payload.Length > _options.UdpOptions.MaxDatagramPayloadBytes)
        {
            Interlocked.Increment(ref _datagramIngressDropped);
            Interlocked.Increment(ref UdpRuntimeCounters.ServerIngressDropped);
            return;
        }
        if (!state.UdpFlows.TryGetValue(flowId, out UdpAssociation? association))
        {
            Interlocked.Increment(ref _datagramIngressDropped);
            Interlocked.Increment(ref UdpRuntimeCounters.ServerIngressDropped);
            return;
        }
        if (Volatile.Read(ref association.Closed) != 0)
        {
            Interlocked.Increment(ref _datagramIngressDropped);
            Interlocked.Increment(ref UdpRuntimeCounters.ServerIngressDropped);
            return;
        }
        if (association.Pending.TryEnqueue(payload, out bool droppedOldest))
        {
            if (droppedOldest)
            {
                Interlocked.Increment(ref _datagramQueueDropped);
                Interlocked.Increment(ref UdpRuntimeCounters.ServerQueueDropped);
            }
            Interlocked.Increment(ref _datagramReceived);
            Interlocked.Increment(ref UdpRuntimeCounters.ServerIngressReceived);
            Volatile.Write(ref association.LastActivityTicks, Environment.TickCount64);
        }
        else
        {
            Interlocked.Increment(ref _datagramIngressDropped);
            Interlocked.Increment(ref UdpRuntimeCounters.ServerIngressDropped);
        }
    }

    private async Task SendUdpStatusAsync(MsQuicStream stream, UdpExitStatus status, CancellationToken cancellationToken)
    {
        try
        {
            using var cleanup = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cleanup.CancelAfter(_options.UdpOptions.CleanupTimeout);
            await stream.WriteAsync(UdpExitProtocol.EncodeStatus(status), completeWrites: true, cleanup.Token).ConfigureAwait(false);
        }
        catch (Exception)
        {
        }
        try { stream.Abort(MsQuicAbortDirection.Read, QuicStreamProtocol.FlowOpenRejectedCode); } catch (Exception) { }
    }

    private async Task PumpUdpPendingToExitAsync(UdpAssociation association, CancellationTokenSource relayCts, FlowFailure failure)
    {
        try
        {
            while (true)
            {
                EntryDatagram? item;
                try
                {
                    item = await association.Pending.ReceiveAsync(relayCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                if (item is null) return;

                if (relayCts.IsCancellationRequested) return;
                try
                {
                    await association.Connection.SendAsync(
                        item.Value.Payload, relayCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                catch (Exception)
                {
                    failure.Report(QuicStreamProtocol.ExitIoErrorCode);
                    await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                    return;
                }
                Volatile.Write(ref association.LastActivityTicks, Environment.TickCount64);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
            failure.Report(QuicStreamProtocol.ExitIoErrorCode);
            await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
        }
    }

    private async Task PumpUdpExitToClientAsync(ConnectionState state, UdpAssociation association, CancellationTokenSource relayCts, FlowFailure failure)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(UdpExitProtocol.MaxDatagramPayloadBytes);
        byte[] header = new byte[QuicStreamDatagramProtocol.DatagramHeaderLength];
        QuicStreamDatagramProtocol.WriteDatagramHeader(association.FlowId, header);
        IUdpExitFastConnection? fast = OperatingSystem.IsLinux()
            && association.Connection is IUdpExitFastConnection candidate
            && candidate.IsFastReceiveAvailable
            ? candidate
            : null;
        try
        {
            while (!relayCts.IsCancellationRequested)
            {
                UdpExitReceiveResult result;
                if (fast is not null)
                {
                    try
                    {
                        UdpExitReceiveResult? fastResult = fast.TryReceiveFast(buffer, relayCts.Token);
                        if (fastResult is null) continue;
                        result = fastResult.Value;
                    }
                    catch (OperationCanceledException)
                    {
                        return;
                    }
                    catch (Exception)
                    {
                        failure.Report(QuicStreamProtocol.ExitIoErrorCode);
                        await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                        return;
                    }
                }
                else
                {
                    try
                    {
                        result = await association.Connection.ReceiveAsync(buffer, relayCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        return;
                    }
                    catch (Exception)
                    {
                        failure.Report(QuicStreamProtocol.ExitIoErrorCode);
                        await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                        return;
                    }
                }

                Interlocked.Increment(ref UdpRuntimeCounters.ServerExitReceived);
                int maxPayload = association.FecSender is not null
                    ? QuicUdpFecSupport.GetMaxPlainPayload(state.Connection.MaxDatagramSendSize, _options.UdpOptions.MaxDatagramPayloadBytes)
                    : Math.Min(
                        _options.UdpOptions.MaxDatagramPayloadBytes,
                        QuicStreamDatagramProtocol.GetMaxUdpPayload(state.Connection.MaxDatagramSendSize));
                if (result.Oversized || result.Length < 0 || result.Length > maxPayload)
                {
                    Interlocked.Increment(ref _datagramExitDropped);
                    Interlocked.Increment(ref UdpRuntimeCounters.ServerExitDropped);
                    continue; // Oversized upstream payloads are discarded and never split.
                }
                Volatile.Write(ref association.LastActivityTicks, Environment.TickCount64);
                try
                {
                    if (association.FecSender is { } fecSender)
                    {
                        if (result.Length + UdpFecProtocol.PlainHeaderLength <= MsQuicConnection.DatagramSendPoolSlotCapacity)
                        {
                            fecSender.Send(buffer.AsSpan(0, result.Length), Environment.TickCount64, (first, second) =>
                            {
                                if (!state.Connection.TrySendDatagram(first, second))
                                {
                                    Interlocked.Increment(ref _datagramPoolFullDropped);
                                    Interlocked.Increment(ref UdpRuntimeCounters.ServerPoolFullDropped);
                                }
                            });
                        }
                        else
                        {
                            byte[] encoded = new byte[UdpFecProtocol.PlainHeaderLength + result.Length];
                            UdpFecDatagramCodec.EncodePlain(association.FlowId, buffer.AsSpan(0, result.Length), encoded);
                            await state.Connection.SendDatagramAsync(encoded, relayCts.Token).ConfigureAwait(false);
                        }
                    }
                    else if (header.Length + result.Length <= MsQuicConnection.DatagramSendPoolSlotCapacity)
                    {
                        // Best-effort fire-and-forget: the pooled native send copies header+payload without an array.
                        if (!state.Connection.TrySendDatagram(header, buffer.AsSpan(0, result.Length)))
                        {
                            Interlocked.Increment(ref _datagramPoolFullDropped);
                            Interlocked.Increment(ref UdpRuntimeCounters.ServerPoolFullDropped);
                            // The QUIC send queue is already full; stop draining the upstream socket for a moment so
                            // excess best-effort datagrams are shed cheaply by the socket buffer instead of burning CPU.
                            await Task.Delay(1, relayCts.Token).ConfigureAwait(false);
                        }
                    }
                    else
                    {
                        // Keep pooled slots bounded at 2 KiB; jumbo datagrams use the awaiting allocation path.
                        byte[] encoded = QuicStreamDatagramProtocol.EncodeDatagram(association.FlowId, buffer.AsSpan(0, result.Length));
                        await state.Connection.SendDatagramAsync(encoded, relayCts.Token).ConfigureAwait(false);
                    }
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                catch (MsQuicException exception) when (exception.Error == MsQuicError.DatagramTooLarge)
                {
                    Interlocked.Increment(ref _datagramTooLargeDropped);
                    Interlocked.Increment(ref UdpRuntimeCounters.ServerTooLargeDropped);
                    continue;
                }
                catch (Exception)
                {
                    failure.Report(QuicStreamProtocol.ExitIoErrorCode);
                    await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                    return;
                }
            }
        }
        catch (Exception)
        {
            failure.Report(QuicStreamProtocol.ExitIoErrorCode);
            await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private async Task WatchUdpControlAsync(UdpAssociation association, CancellationTokenSource relayCts, FlowFailure failure)
    {
        byte[] buffer = new byte[1];
        try
        {
            while (!relayCts.IsCancellationRequested)
            {
                int read;
                try
                {
                    read = await association.Stream.ReadAsync(buffer, relayCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                catch (MsQuicException exception)
                {
                    if (exception.ApplicationErrorCode == QuicStreamProtocol.ClientAbortCode)
                        Interlocked.Increment(ref _clientAborts);
                    await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                    return;
                }
                catch (Exception)
                {
                    await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                    return;
                }
                if (read == 0)
                {
                    await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                    return;
                }
                failure.Report(QuicStreamProtocol.FlowOpenMalformedCode);
                await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                return;
            }
        }
        catch (Exception)
        {
            await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
        }
    }

    private async Task WatchUdpLifetimeAsync(UdpAssociation association, CancellationTokenSource relayCts)
    {
        long idleMilliseconds = (long)_options.UdpOptions.IdleTimeout.TotalMilliseconds;
        long lifetimeMilliseconds = (long)_options.UdpOptions.MaxFlowLifetime.TotalMilliseconds;
        while (!relayCts.IsCancellationRequested)
        {
            long now = Environment.TickCount64;
            long idleDeadline = Volatile.Read(ref association.LastActivityTicks) + idleMilliseconds;
            long lifetimeDeadline = association.CreatedAtTicks + lifetimeMilliseconds;
            long remaining = Math.Min(idleDeadline, lifetimeDeadline) - now;
            if (remaining <= 0)
            {
                await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                return;
            }
            try
            {
                await Task.Delay(TimeSpan.FromMilliseconds(remaining), relayCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    private bool TryEnterFlowSlot(ConnectionState state)
    {
        while (true)
        {
            int current = Volatile.Read(ref state.LiveFlows);
            if (current >= _options.MaxConcurrentFlowsPerConnection) return false;
            if (Interlocked.CompareExchange(ref state.LiveFlows, current + 1, current) == current) break;
        }
        if (Interlocked.Increment(ref _activeFlows) > _options.MaxConcurrentFlows)
        {
            Interlocked.Decrement(ref _activeFlows);
            Interlocked.Decrement(ref state.LiveFlows);
            return false;
        }
        return true;
    }

    private async ValueTask<FlowOpen?> ReadFlowOpenAsync(ConnectionState state, MsQuicStream stream, CancellationToken cancellationToken)
    {
        byte[] header = new byte[1 + UdpExitProtocol.MaxOpenMessageLength];
        long started = Environment.TickCount64;
        long deadline = started + (long)Math.Max(_options.HeaderReadTimeout.TotalMilliseconds, _options.UdpOptions.OpenTimeout.TotalMilliseconds);
        int got = 0;
        try
        {
            int first = await ReadWithDeadlineAsync(stream, header.AsMemory(0, 1), deadline, cancellationToken).ConfigureAwait(false);
            if (first == 0)
            {
                await CountMalformedOpenAsync(state, stream, cancellationToken).ConfigureAwait(false);
                return null;
            }
            got = first;
            if (header[0] == QuicStreamDatagramProtocol.ControlStreamTag)
            {
                deadline = started + (long)_options.UdpOptions.OpenTimeout.TotalMilliseconds;
                const int udpPrefixLength = 1 + 5; // tag + version, kind, family and port
                while (got < udpPrefixLength)
                {
                    int read = await ReadWithDeadlineAsync(stream, header.AsMemory(got, udpPrefixLength - got), deadline, cancellationToken).ConfigureAwait(false);
                    if (read == 0)
                    {
                        await CountMalformedOpenAsync(state, stream, cancellationToken).ConfigureAwait(false);
                        return null;
                    }
                    got += read;
                }
                int openLength = header[3] switch
                {
                    4 => UdpExitProtocol.MinOpenMessageLength,
                    6 => UdpExitProtocol.MaxOpenMessageLength,
                    _ => 0,
                };
                if (openLength == 0)
                {
                    await CountMalformedOpenAsync(state, stream, cancellationToken).ConfigureAwait(false);
                    return null;
                }
                int totalLength = 1 + openLength;
                while (got < totalLength)
                {
                    int read = await ReadWithDeadlineAsync(stream, header.AsMemory(got, totalLength - got), deadline, cancellationToken).ConfigureAwait(false);
                    if (read == 0)
                    {
                        await CountMalformedOpenAsync(state, stream, cancellationToken).ConfigureAwait(false);
                        return null;
                    }
                    got += read;
                }
                if (!QuicStreamDatagramProtocol.TryDecodeControlOpen(header.AsSpan(0, totalLength), out UdpExitRequest? udpRequest, out _) || udpRequest is null)
                {
                    await CountMalformedOpenAsync(state, stream, cancellationToken).ConfigureAwait(false);
                    return null;
                }
                return new FlowOpen(null, udpRequest);
            }

            deadline = started + (long)_options.HeaderReadTimeout.TotalMilliseconds;
            while (got < TcpExitProtocol.RequestPrefixLength)
            {
                int read = await ReadWithDeadlineAsync(stream, header.AsMemory(got, TcpExitProtocol.RequestPrefixLength - got), deadline, cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    await CountMalformedOpenAsync(state, stream, cancellationToken).ConfigureAwait(false);
                    return null;
                }
                got += read;
            }

            TcpExitProtocolError prefixError = TcpExitProtocol.InspectRequestPrefix(header.AsSpan(0, TcpExitProtocol.RequestPrefixLength), out int tcpTotalLength);
            if (prefixError != TcpExitProtocolError.None)
            {
                await CountMalformedOpenAsync(state, stream, cancellationToken).ConfigureAwait(false);
                return null;
            }
            while (got < tcpTotalLength)
            {
                int read = await ReadWithDeadlineAsync(stream, header.AsMemory(got, tcpTotalLength - got), deadline, cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    await CountMalformedOpenAsync(state, stream, cancellationToken).ConfigureAwait(false);
                    return null;
                }
                got += read;
            }
            if (!TcpExitProtocol.TryDecodeRequest(header.AsSpan(0, tcpTotalLength), out TcpExitRequest? request, out _) || request is null)
            {
                await CountMalformedOpenAsync(state, stream, cancellationToken).ConfigureAwait(false);
                return null;
            }
            return new FlowOpen(request, null);
        }
        catch (TimeoutException)
        {
            Interlocked.Increment(ref _timedOutOpenHeaders);
            TryAbortStream(stream, QuicStreamProtocol.FlowOpenTimeoutCode);
            return null;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return null;
        }
        catch (MsQuicException ex)
        {
            if (ex.ApplicationErrorCode == QuicStreamProtocol.ClientAbortCode)
            {
                Interlocked.Increment(ref _clientAborts);
                return null;
            }
            await CountMalformedOpenAsync(state, stream, cancellationToken).ConfigureAwait(false);
            return null;
        }
        catch (Exception)
        {
            await CountMalformedOpenAsync(state, stream, cancellationToken).ConfigureAwait(false);
            return null;
        }
    }

    private static async ValueTask<int> ReadWithDeadlineAsync(MsQuicStream stream, Memory<byte> buffer, long deadline, CancellationToken cancellationToken)
    {
        long remaining = deadline - Environment.TickCount64;
        if (remaining <= 0) throw new TimeoutException();
        return await stream.ReadAsync(buffer, cancellationToken).AsTask()
            .WaitAsync(TimeSpan.FromMilliseconds(remaining), cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask CountMalformedOpenAsync(ConnectionState state, MsQuicStream stream, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _malformedOpenHeaders);
        int count = Interlocked.Increment(ref state.MalformedOpenHeaders);
        TryAbortStream(stream, QuicStreamProtocol.FlowOpenMalformedCode);
        if (count >= _options.MaxMalformedOpenHeaders)
        {
            state.SetCloseCode(QuicStreamProtocol.ProtocolViolationCloseCode);
            try { await state.Cts.CancelAsync().ConfigureAwait(false); } catch (Exception) { }
        }
    }

    private async Task SendStatusAsync(MsQuicStream stream, TcpExitStatus status, CancellationToken cancellationToken)
    {
        try
        {
            using var cleanup = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cleanup.CancelAfter(_options.CleanupTimeout);
            await stream.WriteAsync(TcpExitProtocol.EncodeResponse(status), completeWrites: true, cleanup.Token).ConfigureAwait(false);
        }
        catch (Exception)
        {
        }
        try { stream.Abort(MsQuicAbortDirection.Read, QuicStreamProtocol.FlowOpenRejectedCode); } catch (Exception) { }
    }

    private async Task PumpClientToExitAsync(MsQuicStream stream, ITcpExitConnection connection, CancellationTokenSource relayCts, FlowFailure failure)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(_options.StreamBufferSize);
        try
        {
            while (!relayCts.IsCancellationRequested)
            {
                int read;
                try
                {
                    read = await stream.ReadAsync(buffer.AsMemory(0, _options.StreamBufferSize), relayCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                catch (MsQuicException ex)
                {
                    failure.Report(MapStreamExceptionCode(ex));
                    await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                    return;
                }
                catch (Exception)
                {
                    failure.Report(QuicStreamProtocol.ClientAbortCode);
                    await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                    return;
                }

                if (read == 0)
                {
                    try
                    {
                        await connection.CompleteWritesAsync(relayCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                    }
                    catch (Exception)
                    {
                        failure.Report(QuicStreamProtocol.ExitIoErrorCode);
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
                        written = await connection.WriteAsync(buffer.AsMemory(offset, read - offset), relayCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        return;
                    }
                    catch (Exception)
                    {
                        failure.Report(QuicStreamProtocol.ExitIoErrorCode);
                        await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                        return;
                    }
                    if (written <= 0)
                    {
                        failure.Report(QuicStreamProtocol.ExitIoErrorCode);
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

    private async Task PumpExitToClientAsync(ITcpExitConnection connection, MsQuicStream stream, BbrInflightGuard? sendGuard, CancellationTokenSource relayCts, FlowFailure failure)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(_options.StreamBufferSize);
        try
        {
            while (!relayCts.IsCancellationRequested)
            {
                int read;
                try
                {
                    read = await connection.ReadAsync(buffer.AsMemory(0, _options.StreamBufferSize), relayCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                catch (Exception)
                {
                    failure.Report(QuicStreamProtocol.ExitIoErrorCode);
                    await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                    return;
                }

                if (read == 0)
                {
                    try { stream.CompleteWrites(); } catch (Exception) { }
                    return;
                }
                if (read < 0)
                {
                    failure.Report(QuicStreamProtocol.ExitIoErrorCode);
                    await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                    return;
                }

                try
                {
                    using BbrInflightGuard.Lease lease = sendGuard is null
                        ? default
                        : await sendGuard.AcquireAsync(read, relayCts.Token).ConfigureAwait(false);
                    await stream.WriteAsync(buffer.AsMemory(0, read), completeWrites: false, relayCts.Token).ConfigureAwait(false);
                    lease.Commit();
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                catch (MsQuicException ex)
                {
                    failure.Report(MapStreamExceptionCode(ex));
                    await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                    return;
                }
                catch (Exception)
                {
                    failure.Report(QuicStreamProtocol.ExitIoErrorCode);
                    await CancelQuietlyAsync(relayCts).ConfigureAwait(false);
                    return;
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static long MapStreamExceptionCode(MsQuicException exception) =>
        exception.ApplicationErrorCode == QuicStreamProtocol.ClientAbortCode
            ? QuicStreamProtocol.ClientAbortCode
            : QuicStreamProtocol.ExitIoErrorCode;

    private static async ValueTask CancelQuietlyAsync(CancellationTokenSource source)
    {
        try { await source.CancelAsync().ConfigureAwait(false); } catch (Exception) { }
    }

    private static TcpExitStatus MapSocketFailure(SocketError error) => error switch
    {
        SocketError.ConnectionRefused => TcpExitStatus.ConnectionRefused,
        SocketError.TimedOut => TcpExitStatus.Timeout,
        _ => TcpExitStatus.ConnectFailed,
    };

    private static void TryAbortStream(MsQuicStream stream, long code)
    {
        try { stream.Abort(MsQuicAbortDirection.Both, code); } catch (Exception) { }
    }

    private static async Task DisposeStreamQuietlyAsync(MsQuicStream stream)
    {
        try { await stream.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
    }

    private async ValueTask CloseConnectionAsync(MsQuicConnection connection, long closeCode)
    {
        Task closeTask = Task.CompletedTask;
        using (var timeoutCts = new CancellationTokenSource(_options.ShutdownTimeout))
        {
            try
            {
                closeTask = connection.CloseAsync(closeCode, timeoutCts.Token).AsTask();
            }
            catch (Exception)
            {
            }
            try { await closeTask.ConfigureAwait(false); } catch (Exception) { }
        }
        try { await connection.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
    }
}
