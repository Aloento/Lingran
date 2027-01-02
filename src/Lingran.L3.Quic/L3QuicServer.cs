using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Channels;
using Meziantou.Framework.MsQuic;
using Lingran.Auth;
using Lingran.MsQuic.Hosting;

namespace Lingran.L3.Quic;

/// <summary>
/// QUIC-L3 server endpoint: strict ALPN/TLS 1.3, StreamCore admission on stream 0, L3C lease control
/// on stream 4 and RFC 9221 datagrams carrying 16-byte L3 fragments. The server forwards complete inner IP
/// packets to/from an <see cref="IL3TunDevice"/>: <see cref="StartAsync"/> uses <see cref="L3MemoryTun"/>
/// and the internal <see cref="StartWithTunAsync"/> seam accepts another device for integration tests.
/// Platform kernel routing/NAT/ICMP is intentionally out of scope here.
/// </summary>
public sealed class L3QuicServer : IAsyncDisposable
{
    internal const int PmtuSignalQueueCapacity = 64;
    private sealed class ServerCounters
    {
        internal long AcceptedConnections;
        internal long RejectedConnections;
        internal long AuthenticationFailures;
        internal long DatagramsReceived;
        internal long DatagramsSent;
        internal long PacketsFromClients;
        internal long PacketsToTun;
        internal long PacketsFromTun;
        internal long PacketsToClients;
        internal long PreAdmissionDatagramsDropped;
        internal long EarlyDatagramsDropped;
        internal long InvalidPacketsDropped;
        internal long PolicyDenied;
        internal long RateLimited;
        internal long QueueDropped;
        internal long ReturnInvalidDropped;
        internal long UnknownLeaseDropped;
        internal long DatagramTooLarge;
        internal long ReassemblyDropped;
        internal long Renewals;
        internal long CompletedSessions;
        internal long TunWriteFailures;
        internal long OversizedPacketsDropped;
        internal long PmtuSignalsGenerated;
        internal long PmtuSignalsSkipped;
        internal long PmtuSignalsRateLimited;
        internal long PmtuSignalsQueueDropped;
    }

    private sealed class ConnectionState : IDisposable
    {
        private readonly object _tunGate = new();
        private readonly Channel<byte[]> _tunPackets;
        private readonly ChannelWriter<ConnectionState> _tunReady;
        private readonly int _tunWriteByteBudget;
        private readonly TaskCompletionSource _tunIdle = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private long _rawCloseCode;
        private long _tunQueuedBytes;
        private bool _tunStopRequested;
        private bool _tunWriteInFlight;
        private int _tunScheduled;
        private L3LeaseBox? _leaseBox;

        internal ConnectionState(MsQuicConnection connection, CancellationToken serverToken, int queueCapacity, ChannelWriter<ConnectionState> tunReady, int tunWriteByteBudget)
        {
            Connection = connection;
            Cts = CancellationTokenSource.CreateLinkedTokenSource(serverToken);
            Transport = new MsQuicL3DatagramTransport(connection);
            _tunReady = tunReady;
            _tunWriteByteBudget = tunWriteByteBudget;
            OutboundPackets = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(queueCapacity)
            {
                SingleReader = true,
                SingleWriter = false,
                FullMode = BoundedChannelFullMode.Wait,
            });
            _tunPackets = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(queueCapacity)
            {
                SingleReader = true,
                SingleWriter = false,
                FullMode = BoundedChannelFullMode.Wait,
            });
        }

        internal MsQuicConnection Connection { get; }
        internal CancellationTokenSource Cts { get; }
        internal IL3DatagramTransport Transport { get; }
        internal Channel<byte[]> OutboundPackets { get; }
        internal MsQuicStream? AdmissionStream { get; set; }
        internal MsQuicStream? ControlStream { get; set; }
        internal CancellationTokenSource? AdmissionWatchCts { get; set; }
        internal L3Reassembler? Reassembler { get; set; }
        internal L3CreditBucket? InboundCredit { get; set; }
        internal L3CreditBucket? OutboundCredit { get; set; }
        internal string? Token { get; set; }
        internal ulong LeaseId { get; set; }
        internal L3LeaseSnapshot? Lease
        {
            get => Volatile.Read(ref _leaseBox)?.Value;
            set => Volatile.Write(ref _leaseBox, value is { } snapshot ? new L3LeaseBox(snapshot) : null);
        }
        internal Task? DatagramPump { get; set; }
        internal Task? OutboundPump { get; set; }
        internal Task? ExtraStreamWatchPump { get; set; }
        internal int Admitted;
        internal int Active;
        internal int LeaseActivated;
        internal int LeaseOwned;
        internal long NextPacketId;
        internal long CloseCodeValue => Volatile.Read(ref _rawCloseCode);

        internal void SetCloseCode(ushort code)
        {
            if (code != 0) Interlocked.CompareExchange(ref _rawCloseCode, code, 0);
        }

        internal void RequestClose(ushort code)
        {
            SetCloseCode(code);
            try { Cts.Cancel(); } catch (ObjectDisposedException) { }
        }

        internal void ConfigureLease(L3LeaseSnapshot lease, L3QuicServerOptions options)
        {
            Reassembler = new L3Reassembler(new L3ReassemblyOptions
            {
                Mtu = lease.Mtu,
                MaxSlots = 8,
                MemoryBudgetBytes = 32 * 1024,
                Timeout = options.ReassemblyTimeout,
                MaxTombstones = 8,
                ValidateInnerPacket = true,
                EnabledFamilies = lease.FamilyMask,
            });
            InboundCredit = new L3CreditBucket(options.CreditLimits);
            OutboundCredit = new L3CreditBucket(options.CreditLimits);
        }

        internal bool TryEnqueueTunPacket(byte[] packet, int byteBudget)
        {
            lock (_tunGate)
            {
                if (_tunStopRequested || Volatile.Read(ref Active) == 0) return false;
                if (_tunQueuedBytes + packet.Length > Math.Min(byteBudget, _tunWriteByteBudget)) return false;
                if (!_tunPackets.Writer.TryWrite(packet)) return false;
                _tunQueuedBytes += packet.Length;
                if (Interlocked.Exchange(ref _tunScheduled, 1) == 0) _ = _tunReady.TryWrite(this);
                return true;
            }
        }

        internal bool TryBeginTunWrite(out byte[]? packet)
        {
            lock (_tunGate)
            {
                packet = null;
                if (_tunStopRequested || Volatile.Read(ref Active) == 0)
                {
                    Volatile.Write(ref _tunScheduled, 0);
                    return false;
                }
                if (!_tunPackets.Reader.TryRead(out packet))
                {
                    Volatile.Write(ref _tunScheduled, 0);
                    return false;
                }
                _tunQueuedBytes -= packet.Length;
                _tunWriteInFlight = true;
                Volatile.Write(ref _tunScheduled, 0);
                return true;
            }
        }

        internal void EndTunWrite()
        {
            lock (_tunGate)
            {
                _tunWriteInFlight = false;
                if (!_tunStopRequested && Volatile.Read(ref Active) != 0 && Volatile.Read(ref _tunScheduled) == 0 && _tunPackets.Reader.TryPeek(out _))
                {
                    Volatile.Write(ref _tunScheduled, 1);
                    _ = _tunReady.TryWrite(this);
                }
                if (_tunStopRequested) _tunIdle.TrySetResult();
            }
        }

        internal void StopTunWrites()
        {
            lock (_tunGate)
            {
                _tunStopRequested = true;
                while (_tunPackets.Reader.TryRead(out _)) { }
                _tunQueuedBytes = 0;
                Volatile.Write(ref _tunScheduled, 0);
                if (!_tunWriteInFlight) _tunIdle.TrySetResult();
            }
        }

        internal Task WaitTunDrainAsync()
        {
            lock (_tunGate) return _tunWriteInFlight ? _tunIdle.Task : Task.CompletedTask;
        }

        public void Dispose()
        {
            try { AdmissionWatchCts?.Dispose(); } catch (Exception) { }
            try { Cts.Cancel(); } catch (Exception) { }
            Cts.Dispose();
        }
    }

    private readonly L3QuicServerOptions _options;
    private readonly MsQuicListener _listener;
    private readonly IL3LeaseCleaner? _leaseCleaner;
    private readonly L3LeaseManager _leases;
    private readonly object _leaseGate = new();
    private readonly Dictionary<ulong, ConnectionState> _sessions = [];
    private readonly ConcurrentDictionary<ConnectionState, byte> _connections = new();
    private readonly ConcurrentDictionary<Task, byte> _tasks = new();
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _acceptLoop;
    private readonly IL3TunDevice _tun;
    private readonly Channel<ConnectionState> _tunReady;
    private readonly Task _tunPump;
    private readonly Task _tunWriter;
    private readonly Channel<byte[]> _pmtuWrites;
    private readonly Task _pmtuWriter;
    private readonly L3PmtuRateLimiter _pmtuLimiter;
    private readonly SemaphoreSlim _tunWriteGate = new(1, 1);
    private readonly Task _expiryLoop;
    private readonly DateTimeOffset _epoch;
    private readonly ServerCounters _counters = new();
    private readonly object _disposeGate = new();
    private Task? _disposeTask;
    private int _disposed;
    private int _activeConnections;
    private int _admissionSlots;

    private L3QuicServer(L3QuicServerOptions options, MsQuicListener listener, IL3TunDevice? tun = null, IL3LeaseCleaner? leaseCleaner = null)
    {
        _options = options;
        _listener = listener;
        _leaseCleaner = leaseCleaner;
        _leases = new L3LeaseManager(options.LeaseOptions);
        _epoch = options.Clock.GetUtcNow();
        _tun = tun ?? new L3MemoryTun("l3-server", options.LeaseOptions.Mtu);
        _tunReady = Channel.CreateUnbounded<ConnectionState>(new UnboundedChannelOptions
        {
            SingleReader = true,
            SingleWriter = false,
        });
        _pmtuWrites = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(PmtuSignalQueueCapacity)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait,
        });
        _pmtuLimiter = new L3PmtuRateLimiter(options.LeaseOptions.MaxSessions);
        _acceptLoop = Task.Run(AcceptLoopAsync);
        _tunPump = Task.Run(PumpTunReadAsync);
        _tunWriter = Task.Run(PumpTunWriteAsync);
        _pmtuWriter = Task.Run(PumpPmtuSignalsAsync);
        _expiryLoop = Task.Run(ExpiryLoopAsync);
    }

    /// <summary>Starts a QUIC-L3 listener and its bounded session/TUN pumps.</summary>
    public static Task<L3QuicServer> StartAsync(L3QuicServerOptions options, CancellationToken cancellationToken = default) =>
        StartCoreAsync(options, tun: null, leaseCleaner: null, cancellationToken);

    /// <summary>
    /// Starts a server on a caller-supplied TUN device (for platform gateways and integration tests). The server owns the
    /// device and disposes it on shutdown; a platform gateway can pass a non-owning adapter and tear the OS device down
    /// itself after platform rollback. <paramref name="leaseCleaner"/> is awaited before a lease is released; false or a
    /// timeout leaves the lease QUARANTINED.
    /// </summary>
    public static Task<L3QuicServer> StartWithTunAsync(L3QuicServerOptions options, IL3TunDevice tun, IL3LeaseCleaner? leaseCleaner = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(tun);
        return StartCoreAsync(options, tun, leaseCleaner, cancellationToken);
    }

    private static async Task<L3QuicServer> StartCoreAsync(L3QuicServerOptions options, IL3TunDevice? tun, IL3LeaseCleaner? leaseCleaner, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        MsQuicHostRuntime.EnsureSupported();
        var connectionOptions = new MsQuicServerConnectionOptions
        {
            MaxInboundBidirectionalStreams = 2,
            MaxInboundUnidirectionalStreams = 0,
            EnableDatagrams = true,
            ReceivedDatagramQueueCapacity = options.ReceivedDatagramQueueCapacity,
            IdleTimeout = options.IdleTimeout,
            HandshakeTimeout = options.HandshakeTimeout,
            CongestionControlAlgorithm = MsQuicCongestionControlAlgorithm.Cubic,
            DefaultStreamErrorCode = L3CloseCodes.ProtocolViolation,
            DefaultCloseErrorCode = L3CloseCodes.HandlerFailure,
            StreamDisposeTimeout = TimeSpan.FromSeconds(1),
            ServerAuthenticationOptions = new SslServerAuthenticationOptions
            {
                ServerCertificate = options.ServerCertificate,
                EnabledSslProtocols = SslProtocols.Tls13,
                ApplicationProtocols = [new SslApplicationProtocol(L3Protocol.Alpn)],
            },
        };
        var listenerOptions = new MsQuicListenerOptions
        {
            ListenEndPoint = options.ListenEndPoint,
            ListenBacklog = Math.Max(32, options.EffectiveMaxConnections * 2),
            ConnectionOptionsCallback = (_, _) => ValueTask.FromResult(connectionOptions),
        };
        listenerOptions.ApplicationProtocols.Add(new SslApplicationProtocol(L3Protocol.Alpn));
        MsQuicListener listener = await MsQuicListener.ListenAsync(listenerOptions, cancellationToken).ConfigureAwait(false);
        return new L3QuicServer(options, listener, tun, leaseCleaner);
    }

    /// <summary>The actual listener endpoint (including an assigned port for port 0).</summary>
    public IPEndPoint LocalEndPoint => _listener.LocalEndPoint;

    /// <summary>True once shutdown has been requested (DisposeAsync/lifecycle owner stop).</summary>
    public bool ShutdownRequested => _cts.IsCancellationRequested;

    /// <summary>In-memory exit TUN used when the server was started through <see cref="StartAsync"/>.</summary>
    public L3MemoryTun Tun => _tun as L3MemoryTun ?? throw new InvalidOperationException("This server uses a custom TUN device.");

    /// <summary>The TUN device owned by this server (memory TUN by default, or the injected test device).</summary>
    internal IL3TunDevice TunDevice => _tun;
    internal int PmtuTrackedLeaseCount => _pmtuLimiter.TrackedLeaseCount;

    public int ActiveLeaseCount { get { lock (_leaseGate) return _leases.ActiveCount; } }
    public int ReservedLeaseCount { get { lock (_leaseGate) return _leases.ReservedCount; } }
    public int LeaseCount { get { lock (_leaseGate) return _leases.LeaseCount; } }

    public IReadOnlyList<L3LeaseSnapshot> GetLeaseSnapshots()
    {
        lock (_leaseGate) return _leases.GetLeaseSnapshots();
    }

    public L3QuicServerStatistics Statistics
    {
        get
        {
            int activeLeases, reservedLeases, knownLeases;
            lock (_leaseGate)
            {
                activeLeases = _leases.ActiveCount;
                reservedLeases = _leases.ReservedCount;
                knownLeases = _leases.LeaseCount;
            }
            return new(
                Interlocked.Read(ref _counters.AcceptedConnections),
                Interlocked.Read(ref _counters.RejectedConnections),
                Interlocked.Read(ref _counters.AuthenticationFailures),
                Volatile.Read(ref _activeConnections),
                activeLeases,
                reservedLeases,
                knownLeases,
                Interlocked.Read(ref _counters.DatagramsReceived),
                Interlocked.Read(ref _counters.DatagramsSent),
                Interlocked.Read(ref _counters.PacketsFromClients),
                Interlocked.Read(ref _counters.PacketsToTun),
                Interlocked.Read(ref _counters.PacketsFromTun),
                Interlocked.Read(ref _counters.PacketsToClients),
                Interlocked.Read(ref _counters.PreAdmissionDatagramsDropped),
                Interlocked.Read(ref _counters.EarlyDatagramsDropped),
                Interlocked.Read(ref _counters.InvalidPacketsDropped),
                Interlocked.Read(ref _counters.PolicyDenied),
                Interlocked.Read(ref _counters.RateLimited),
                Interlocked.Read(ref _counters.QueueDropped),
                Interlocked.Read(ref _counters.ReturnInvalidDropped),
                Interlocked.Read(ref _counters.UnknownLeaseDropped),
                Interlocked.Read(ref _counters.DatagramTooLarge),
                Interlocked.Read(ref _counters.ReassemblyDropped),
                Interlocked.Read(ref _counters.Renewals),
                Interlocked.Read(ref _counters.CompletedSessions),
                Interlocked.Read(ref _counters.TunWriteFailures),
                Interlocked.Read(ref _counters.OversizedPacketsDropped),
                Interlocked.Read(ref _counters.PmtuSignalsGenerated),
                Interlocked.Read(ref _counters.PmtuSignalsSkipped),
                Interlocked.Read(ref _counters.PmtuSignalsRateLimited),
                Interlocked.Read(ref _counters.PmtuSignalsQueueDropped));
        }
    }

    private TimeSpan Now
    {
        get
        {
            TimeSpan elapsed = _options.Clock.GetUtcNow() - _epoch;
            return elapsed < TimeSpan.Zero ? TimeSpan.Zero : elapsed;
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
                catch (Exception exception) when (_cts.IsCancellationRequested || exception is ObjectDisposedException || exception is OperationCanceledException)
                {
                    break;
                }
                catch (Exception)
                {
                    break;
                }
                bool slotHeld = TryEnterAdmissionSlot();
                Task task = RunConnectionAsync(connection, slotHeld);
                _tasks.TryAdd(task, 0);
                _ = task.ContinueWith(
                    static (completed, state) => ((ConcurrentDictionary<Task, byte>)state!).TryRemove(completed, out _),
                    _tasks, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            }
        }
        catch (Exception)
        {
        }
    }

    private bool TryEnterAdmissionSlot()
    {
        while (true)
        {
            int current = Volatile.Read(ref _admissionSlots);
            if (current >= _options.EffectiveMaxConnections) return false;
            if (Interlocked.CompareExchange(ref _admissionSlots, current + 1, current) == current) return true;
        }
    }

    private async Task RunConnectionAsync(MsQuicConnection connection, bool slotHeld)
    {
        using var state = new ConnectionState(connection, _cts.Token, _options.PerSessionQueueCapacity, _tunReady.Writer, _options.TunWriteByteBudget);
        _connections.TryAdd(state, 0);
        long closeCode = L3CloseCodes.HandlerFailure;
        try
        {
            if (!slotHeld)
            {
                Interlocked.Increment(ref _counters.RejectedConnections);
                closeCode = L3CloseCodes.CapacityExceeded;
            }
            else
            {
                Interlocked.Increment(ref _activeConnections);
                try
                {
                    closeCode = await ServeConnectionAsync(state).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (_cts.IsCancellationRequested)
                {
                    closeCode = L3CloseCodes.ServerShutdown;
                }
                catch (L3QuicProtocolException)
                {
                    closeCode = state.CloseCodeValue != 0 ? state.CloseCodeValue : L3CloseCodes.ProtocolViolation;
                }
                catch (Exception)
                {
                    closeCode = _cts.IsCancellationRequested
                        ? L3CloseCodes.ServerShutdown
                        : state.CloseCodeValue != 0 ? state.CloseCodeValue : L3CloseCodes.HandlerFailure;
                }
                finally
                {
                    Interlocked.Decrement(ref _activeConnections);
                    Interlocked.Decrement(ref _admissionSlots);
                }
            }

            if (state.CloseCodeValue != 0) closeCode = state.CloseCodeValue;
            if (closeCode == 0) closeCode = _cts.IsCancellationRequested ? L3CloseCodes.ServerShutdown : L3CloseCodes.HandlerFailure;
            Volatile.Write(ref state.Active, 0);
            state.StopTunWrites();
            await CancelQuietlyAsync(state.Cts).ConfigureAwait(false);
            bool pumpsStopped = await WaitForPumpsAsync(state).ConfigureAwait(false);
            bool tunDrained = await WaitForTunDrainAsync(state).ConfigureAwait(false);
            // Lease is released only after every session pump stopped, any in-flight TUN write
            // completed and the platform lease cleaner confirmed removal of related kernel state.
            // A stuck write or failed state cleanup leaves the lease QUARANTINED.
            bool leaseClean = pumpsStopped && tunDrained;
            if (leaseClean && _leaseCleaner is not null && Volatile.Read(ref state.LeaseActivated) == 1 && Volatile.Read(ref state.LeaseOwned) == 1 && state.Lease is { } closingLease)
            {
                try
                {
                    using var cleanupCts = new CancellationTokenSource(_options.ShutdownTimeout);
                    leaseClean = await _leaseCleaner.ClearLeaseAsync(closingLease, cleanupCts.Token).AsTask().WaitAsync(_options.ShutdownTimeout).ConfigureAwait(false);
                }
                catch (Exception)
                {
                    leaseClean = false;
                }
            }
            CleanupLease(state, cleanupSucceeded: leaseClean);
            await CloseConnectionAsync(state.Connection, closeCode).ConfigureAwait(false);
            await DisposeStreamQuietlyAsync(state.AdmissionStream).ConfigureAwait(false);
            await DisposeStreamQuietlyAsync(state.ControlStream).ConfigureAwait(false);
            Interlocked.Increment(ref _counters.CompletedSessions);
        }
        catch (Exception)
        {
        }
        finally
        {
            _connections.TryRemove(state, out _);
        }
    }

    private async Task<long> ServeConnectionAsync(ConnectionState state)
    {
        MsQuicConnection connection = state.Connection;
        if (!string.Equals(connection.NegotiatedApplicationProtocol.ToString(), L3Protocol.Alpn, StringComparison.Ordinal))
        {
            Interlocked.Increment(ref _counters.RejectedConnections);
            return L3CloseCodes.ProtocolViolation;
        }
        // DATAGRAM capability is a transport precondition; reject before admission, lease reservation
        // or any TUN/route setup on either side.
        if (!L3QuicDatagramPolicy.IsUsable(connection.IsDatagramSendEnabled, connection.MaxDatagramSendSize))
        {
            Interlocked.Increment(ref _counters.RejectedConnections);
            return L3CloseCodes.TunnelUnavailable;
        }
        state.DatagramPump = Task.Run(() => PumpDatagramsAsync(state));

        using (var admissionCts = CancellationTokenSource.CreateLinkedTokenSource(state.Cts.Token))
        {
            admissionCts.CancelAfter(_options.AuthenticationTimeout);
            MsQuicStream admission;
            try
            {
                admission = await connection.AcceptInboundStreamAsync(admissionCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (state.Cts.IsCancellationRequested)
            {
                return 0;
            }
            catch (OperationCanceledException)
            {
                Interlocked.Increment(ref _counters.RejectedConnections);
                return L3CloseCodes.AuthenticationRejected;
            }
            catch (MsQuicException)
            {
                return 0;
            }
            if (admission.Id != L3Protocol.AdmissionStreamId || admission.Type != MsQuicStreamType.Bidirectional)
            {
                await DisposeStreamQuietlyAsync(admission).ConfigureAwait(false);
                Interlocked.Increment(ref _counters.RejectedConnections);
                return L3CloseCodes.ProtocolViolation;
            }
            state.AdmissionStream = admission;
            string token;
            try
            {
                token = await MsQuicHostProtocol.ReadAdmissionRequestAsync(admission, admissionCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (state.Cts.IsCancellationRequested)
            {
                return 0;
            }
            catch (OperationCanceledException)
            {
                Interlocked.Increment(ref _counters.RejectedConnections);
                return L3CloseCodes.AuthenticationRejected;
            }
            catch (MsQuicHostProtocolException)
            {
                Interlocked.Increment(ref _counters.RejectedConnections);
                return L3CloseCodes.ProtocolViolation;
            }
            catch (MsQuicException)
            {
                return 0;
            }

            var watchCts = CancellationTokenSource.CreateLinkedTokenSource(state.Cts.Token);
            state.AdmissionWatchCts = watchCts;
            byte[] extraByte = new byte[1];
            Task<int> remainder = admission.ReadAsync(extraByte, watchCts.Token).AsTask();
            bool remainderCompleted = false;
            using (var graceCts = CancellationTokenSource.CreateLinkedTokenSource(admissionCts.Token))
            {
                Task grace = Task.Delay(TimeSpan.FromMilliseconds(20), graceCts.Token);
                Task winner = await Task.WhenAny(remainder, grace).ConfigureAwait(false);
                graceCts.Cancel();
                if (winner == remainder)
                {
                    remainderCompleted = true;
                    int count = 0;
                    try { count = await remainder.ConfigureAwait(false); } catch (Exception) { count = 0; }
                    if (count > 0)
                    {
                        Interlocked.Increment(ref _counters.RejectedConnections);
                        return L3CloseCodes.ProtocolViolation;
                    }
                }
            }

            bool authenticated;
            try
            {
                authenticated = (await _options.Authenticator.AuthenticateAsync(token, admissionCts.Token).ConfigureAwait(false)).Succeeded;
            }
            catch (OperationCanceledException) when (state.Cts.IsCancellationRequested)
            {
                return 0;
            }
            catch (Exception)
            {
                authenticated = false;
            }
            if (!authenticated)
            {
                Interlocked.Increment(ref _counters.RejectedConnections);
                Interlocked.Increment(ref _counters.AuthenticationFailures);
                await TryWriteAdmissionResponseAsync(admission, MsQuicHostProtocol.Rejected, state).ConfigureAwait(false);
                return L3CloseCodes.AuthenticationRejected;
            }

            try
            {
                await MsQuicHostProtocol.WriteAdmissionResponseAsync(admission, MsQuicHostProtocol.Accepted, admissionCts.Token).ConfigureAwait(false);
                admission.CompleteWrites();
            }
            catch (Exception)
            {
                Interlocked.Increment(ref _counters.RejectedConnections);
                return L3CloseCodes.ProtocolViolation;
            }
            Volatile.Write(ref state.Admitted, 1);
            state.Token = token;
            Interlocked.Increment(ref _counters.AcceptedConnections);
            if (!remainderCompleted)
                _ = WatchAdmissionRemainderAsync(state, remainder, extraByte);
        }

        return await ServeControlAsync(state).ConfigureAwait(false);
    }

    private async Task<long> ServeControlAsync(ConnectionState state)
    {
        MsQuicConnection connection = state.Connection;
        using var writer = new L3ControlFrameWriter();
        MsQuicStream control;
        using (var acceptCts = CancellationTokenSource.CreateLinkedTokenSource(state.Cts.Token))
        {
            acceptCts.CancelAfter(_options.OfferToConfirmTimeout);
            try
            {
                control = await connection.AcceptInboundStreamAsync(acceptCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (state.Cts.IsCancellationRequested)
            {
                return 0;
            }
            catch (OperationCanceledException)
            {
                return L3CloseCodes.TunnelUnavailable;
            }
            catch (MsQuicException)
            {
                return state.Cts.IsCancellationRequested && _cts.IsCancellationRequested ? L3CloseCodes.ServerShutdown : L3CloseCodes.HandlerFailure;
            }
        }
        if (control.Id != L3Protocol.ControlStreamId || control.Type != MsQuicStreamType.Bidirectional)
        {
            await DisposeStreamQuietlyAsync(control).ConfigureAwait(false);
            return L3CloseCodes.ProtocolViolation;
        }
        state.ControlStream = control;
        state.ExtraStreamWatchPump = Task.Run(() => WatchExtraStreamsAsync(state));
        var reader = new L3ControlFrameReader(control);

        L3LeaseSnapshot offer;
        using (var helloCts = CancellationTokenSource.CreateLinkedTokenSource(state.Cts.Token))
        {
            helloCts.CancelAfter(_options.OfferToConfirmTimeout);
            L3ControlMessage helloMessage;
            try
            {
                helloMessage = await reader.ReadAsync(helloCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (state.Cts.IsCancellationRequested)
            {
                return 0;
            }
            catch (OperationCanceledException)
            {
                return L3CloseCodes.TunnelUnavailable;
            }
            catch (L3QuicProtocolException)
            {
                return L3CloseCodes.ProtocolViolation;
            }
            if (helloMessage is not L3Hello hello) return L3CloseCodes.ProtocolViolation;
            bool reserved;
            L3LeaseSnapshot? offerResult = null;
            L3LeaseError reserveError = L3LeaseError.None;
            lock (_leaseGate)
            {
                reserved = _leases.TryReserve(hello.OfferedFamilies, hello.RequestedMtu, Now, out offerResult, out reserveError);
                if (reserved && offerResult is not null)
                {
                    state.LeaseId = offerResult.Value.LeaseId;
                    state.Lease = offerResult;
                    Volatile.Write(ref state.LeaseOwned, 1);
                    _sessions[offerResult.Value.LeaseId] = state;
                }
            }
            if (!reserved || offerResult is null)
                return await HandleLeaseFailureAsync(state, writer, control, reserveError).ConfigureAwait(false);
            offer = offerResult.Value;
            state.ConfigureLease(offer, _options);
            var offerFrame = new L3Offer(offer.LeaseId, offer.TtlSeconds, offer.FamilyMask, offer.Mtu, offer.Ipv4Address ?? IPAddress.Any, offer.Ipv6Address ?? IPAddress.IPv6Any);
            try
            {
                await writer.WriteAsync(control, offerFrame, helloCts.Token).ConfigureAwait(false);
            }
            catch (Exception)
            {
                return state.Cts.IsCancellationRequested && _cts.IsCancellationRequested ? L3CloseCodes.ServerShutdown : L3CloseCodes.HandlerFailure;
            }
        }

        L3LeaseSnapshot active;
        using (var confirmCts = CancellationTokenSource.CreateLinkedTokenSource(state.Cts.Token))
        {
            confirmCts.CancelAfter(_options.OfferToConfirmTimeout);
            L3ControlMessage confirmMessage;
            try
            {
                confirmMessage = await reader.ReadAsync(confirmCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (state.Cts.IsCancellationRequested)
            {
                return 0;
            }
            catch (OperationCanceledException)
            {
                lock (_leaseGate) { _leases.TryCancelReservation(offer.LeaseId, out _); }
                return L3CloseCodes.TunnelUnavailable;
            }
            catch (L3QuicProtocolException)
            {
                return L3CloseCodes.ProtocolViolation;
            }
            if (confirmMessage is not L3Confirm confirm || confirm.LeaseId != offer.LeaseId)
                return L3CloseCodes.ProtocolViolation;
            bool confirmed;
            L3LeaseSnapshot? activeResult = null;
            L3LeaseError confirmError = L3LeaseError.None;
            lock (_leaseGate)
            {
                confirmed = _leases.TryConfirm(offer.LeaseId, Now, out activeResult, out confirmError);
            }
            if (!confirmed || activeResult is null)
                return await HandleLeaseFailureAsync(state, writer, control, confirmError).ConfigureAwait(false);
            active = activeResult.Value;
            state.Lease = active;
            // Arm forwarding before the client can observe CONFIRMED. Otherwise a fast client
            // can send its first post-confirm datagram while the server datagram pump still
            // sees Active == 0 and drops it as an early datagram. Server-originated packets
            // may already queue here; OutboundPump starts below once confirmation is written.
            Volatile.Write(ref state.LeaseActivated, 1);
            Volatile.Write(ref state.Active, 1);
            try
            {
                await writer.WriteAsync(control, new L3Confirmed(active.LeaseId), confirmCts.Token).ConfigureAwait(false);
                if (_options.AfterConfirmedWritten is { } afterConfirmedWritten) await afterConfirmedWritten().ConfigureAwait(false);
            }
            catch (Exception)
            {
                Volatile.Write(ref state.Active, 0);
                return state.Cts.IsCancellationRequested && _cts.IsCancellationRequested ? L3CloseCodes.ServerShutdown : L3CloseCodes.HandlerFailure;
            }
        }

        state.OutboundPump = Task.Run(() => PumpOutboundAsync(state));

        while (!state.Cts.IsCancellationRequested)
        {
            L3ControlMessage message;
            try
            {
                message = await reader.ReadAsync(state.Cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (L3QuicProtocolException)
            {
                return L3CloseCodes.ProtocolViolation;
            }
            catch (Exception)
            {
                return state.CloseCodeValue != 0 ? state.CloseCodeValue : _cts.IsCancellationRequested ? L3CloseCodes.ServerShutdown : L3CloseCodes.HandlerFailure;
            }
            switch (message)
            {
                case L3Renew renew when renew.LeaseId == state.LeaseId:
                    bool stillAuthorized;
                    try
                    {
                        stillAuthorized = (await _options.Authenticator.AuthenticateAsync(state.Token, state.Cts.Token).ConfigureAwait(false)).Succeeded;
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                    catch (Exception)
                    {
                        stillAuthorized = false;
                    }
                    if (!stillAuthorized)
                    {
                        await TrySendErrorAsync(state, writer, control, L3CloseCodes.AuthenticationRejected).ConfigureAwait(false);
                        return L3CloseCodes.AuthenticationRejected;
                    }
                    bool renewed;
                    L3LeaseSnapshot? renewedResult = null;
                    L3LeaseError renewError = L3LeaseError.None;
                    lock (_leaseGate)
                    {
                        renewed = _leases.TryRenew(state.LeaseId, Now, out renewedResult, out renewError);
                    }
                    if (!renewed || renewedResult is null)
                        return await HandleLeaseFailureAsync(state, writer, control, renewError).ConfigureAwait(false);
                    state.Lease = renewedResult;
                    Interlocked.Increment(ref _counters.Renewals);
                    try
                    {
                        await writer.WriteAsync(control, new L3Renewed(renewedResult.Value.LeaseId, renewedResult.Value.TtlSeconds), state.Cts.Token).ConfigureAwait(false);
                    }
                    catch (Exception)
                    {
                        return state.CloseCodeValue != 0 ? state.CloseCodeValue : _cts.IsCancellationRequested ? L3CloseCodes.ServerShutdown : L3CloseCodes.HandlerFailure;
                    }
                    break;
                case L3Bye bye when bye.LeaseId == state.LeaseId:
                    state.SetCloseCode(L3CloseCodes.ClientShutdown);
                    return L3CloseCodes.ClientShutdown;
                default:
                    return L3CloseCodes.ProtocolViolation;
            }
        }
        return state.CloseCodeValue != 0 ? state.CloseCodeValue : _cts.IsCancellationRequested ? L3CloseCodes.ServerShutdown : L3CloseCodes.HandlerFailure;
    }

    private async Task WatchExtraStreamsAsync(ConnectionState state)
    {
        try
        {
            // Only client streams 0 (admission) and 4 (control) are legal. Any further stream is a protocol violation.
            MsQuicStream extra = await state.Connection.AcceptInboundStreamAsync(state.Cts.Token).ConfigureAwait(false);
            await DisposeStreamQuietlyAsync(extra).ConfigureAwait(false);
            state.RequestClose(L3CloseCodes.ProtocolViolation);
        }
        catch (OperationCanceledException)
        {
        }
        catch (MsQuicException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private async ValueTask<long> HandleLeaseFailureAsync(ConnectionState state, L3ControlFrameWriter writer, MsQuicStream control, L3LeaseError error)
    {
        ushort errorCode = error.ToErrorMessageCode();
        if (errorCode != 0) await TrySendErrorAsync(state, writer, control, errorCode).ConfigureAwait(false);
        ushort closeCode = error.ToCloseCode();
        return closeCode != 0 ? closeCode : L3CloseCodes.ProtocolViolation;
    }

    private static async ValueTask TrySendErrorAsync(ConnectionState state, L3ControlFrameWriter writer, MsQuicStream control, ushort errorCode)
    {
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(state.Cts.Token);
            timeout.CancelAfter(TimeSpan.FromMilliseconds(500));
            await writer.WriteAsync(control, new L3Error(errorCode), timeout.Token).ConfigureAwait(false);
            await Task.Delay(TimeSpan.FromMilliseconds(50), timeout.Token).ConfigureAwait(false);
        }
        catch (Exception)
        {
        }
    }

    private async ValueTask TryWriteAdmissionResponseAsync(MsQuicStream admission, byte response, ConnectionState state)
    {
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(state.Cts.Token);
            timeout.CancelAfter(TimeSpan.FromSeconds(2));
            await MsQuicHostProtocol.WriteAdmissionResponseAsync(admission, response, timeout.Token).ConfigureAwait(false);
            try { admission.CompleteWrites(); } catch (Exception) { }
            if (response == MsQuicHostProtocol.Rejected)
                await Task.Delay(TimeSpan.FromMilliseconds(100), timeout.Token).ConfigureAwait(false);
        }
        catch (Exception)
        {
        }
    }

    private async Task WatchAdmissionRemainderAsync(ConnectionState state, Task<int> remainder, byte[] buffer)
    {
        try
        {
            int read = await remainder.ConfigureAwait(false);
            GC.KeepAlive(buffer);
            if (read > 0) state.RequestClose(L3CloseCodes.ProtocolViolation);
        }
        catch (Exception)
        {
        }
    }

    private async Task PumpDatagramsAsync(ConnectionState state)
    {
        try
        {
            while (!state.Cts.IsCancellationRequested)
            {
                byte[] datagram;
                try
                {
                    datagram = await state.Transport.ReceiveDatagramAsync(state.Cts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) { break; }
                catch (MsQuicException) { break; }
                catch (ObjectDisposedException) { break; }
                Interlocked.Increment(ref _counters.DatagramsReceived);
                if (Volatile.Read(ref state.Admitted) == 0)
                {
                    Interlocked.Increment(ref _counters.PreAdmissionDatagramsDropped);
                    continue;
                }
                if (Volatile.Read(ref state.Active) == 0)
                {
                    Interlocked.Increment(ref _counters.EarlyDatagramsDropped);
                    continue;
                }
                L3LeaseSnapshot? lease = state.Lease;
                L3Reassembler? reassembler = state.Reassembler;
                L3CreditBucket? credit = state.InboundCredit;
                if (lease is null || reassembler is null || credit is null) continue;
                L3ReassemblyStatus status = reassembler.Add(datagram, Now, out byte[]? packet);
                if (packet is null)
                {
                    if (status is not (L3ReassemblyStatus.Accepted or L3ReassemblyStatus.Duplicate))
                        Interlocked.Increment(ref _counters.ReassemblyDropped);
                    continue;
                }
                Interlocked.Increment(ref _counters.PacketsFromClients);
                if (!L3QuicPacketValidation.TryValidate(packet, lease.Value, requireSourceIsLease: true, requireDestinationIsLease: false, out L3IpPacketInfo info, out _))
                {
                    Interlocked.Increment(ref _counters.InvalidPacketsDropped);
                    continue;
                }
                if (IsClientPoolAddress(info.Destination) || !_options.Policy.IsAllowedDestination(info.Destination))
                {
                    Interlocked.Increment(ref _counters.PolicyDenied);
                    continue;
                }
                if (!credit.TryConsume(packet.Length, Now, out _))
                {
                    Interlocked.Increment(ref _counters.RateLimited);
                    continue;
                }
                if (Volatile.Read(ref state.Active) == 0) continue;
                if (!state.TryEnqueueTunPacket(packet, _options.TunWriteByteBudget))
                    Interlocked.Increment(ref _counters.QueueDropped);
            }
        }
        catch (Exception)
        {
            state.RequestClose(L3CloseCodes.HandlerFailure);
        }
    }

    private async Task PumpOutboundAsync(ConnectionState state)
    {
        try
        {
            while (await state.OutboundPackets.Reader.WaitToReadAsync(state.Cts.Token).ConfigureAwait(false))
            {
                while (state.OutboundPackets.Reader.TryRead(out byte[]? packet))
                {
                    if (Volatile.Read(ref state.Active) == 0 || state.Lease is null) continue;
                    IL3DatagramTransport transport = state.Transport;
                    int maxSend = transport.MaxDatagramSendSize;
                    if (!transport.IsSendEnabled || maxSend < L3Protocol.MinMaxDatagramSendSize)
                    {
                        state.RequestClose(L3CloseCodes.TunnelUnavailable);
                        return;
                    }
                    ulong packetId = unchecked((ulong)Interlocked.Increment(ref state.NextPacketId));
                    if (!L3PacketFragmenter.TryFragment(packet, packetId, maxSend, state.Lease.Value.Mtu, out L3FragmentPlan? plan, out L3ProtocolError error))
                    {
                        if (error == L3ProtocolError.TunnelUnavailable) state.RequestClose(L3CloseCodes.TunnelUnavailable);
                        continue;
                    }
                    bool dropped = false;
                    foreach (byte[] datagram in plan!.Datagrams)
                    {
                        try
                        {
                            await transport.SendDatagramAsync(datagram, state.Cts.Token).ConfigureAwait(false);
                            Interlocked.Increment(ref _counters.DatagramsSent);
                        }
                        catch (MsQuicException exception) when (exception.Error == MsQuicError.DatagramTooLarge)
                        {
                            Interlocked.Increment(ref _counters.DatagramTooLarge);
                            dropped = true;
                            break;
                        }
                        catch (OperationCanceledException) { return; }
                        catch (MsQuicException) { return; }
                        catch (ObjectDisposedException) { return; }
                    }
                    if (!dropped) Interlocked.Increment(ref _counters.PacketsToClients);
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
            state.RequestClose(L3CloseCodes.HandlerFailure);
        }
    }

    private async Task PumpTunReadAsync()
    {
        try
        {
            byte[] buffer = new byte[_options.LeaseOptions.Mtu];
            while (!_cts.IsCancellationRequested)
            {
                int read;
                try
                {
                    read = await _tun.ReadPacketAsync(buffer, _cts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) { break; }
                catch (ObjectDisposedException) { break; }
                catch (Exception) { break; }
                if (read <= 0) break;
                Interlocked.Increment(ref _counters.PacketsFromTun);
                if (read > buffer.Length)
                {
                    Interlocked.Increment(ref _counters.InvalidPacketsDropped);
                    continue;
                }
                byte[] packet = buffer[..read].ToArray();
                if (!TryExtractDestination(packet, out IPAddress? destination))
                {
                    Interlocked.Increment(ref _counters.InvalidPacketsDropped);
                    continue;
                }
                ConnectionState? target = null;
                L3LeaseSnapshot? lease = null;
                lock (_leaseGate)
                {
                    if (_leases.TryFindActiveByAddress(destination!, out ulong leaseId) && _sessions.TryGetValue(leaseId, out ConnectionState? found))
                    {
                        target = found;
                        if (_leases.TryGetLease(leaseId, out L3LeaseSnapshot? snapshot) && snapshot is not null) lease = snapshot.Value;
                    }
                }
                if (target is null || lease is null || Volatile.Read(ref target.Active) == 0 || target.OutboundCredit is null)
                {
                    Interlocked.Increment(ref _counters.UnknownLeaseDropped);
                    continue;
                }
                if (read > lease.Value.Mtu)
                {
                    // A complete downstream packet that would be forwarded to this lease but exceeds the
                    // accepted lease MTU is dropped here; instead of a silent PMTU blackhole, synthesize the
                    // standard IPv4 Fragmentation Needed / IPv6 Packet Too Big toward the original sender and
                    // inject it back into the gateway TUN so the kernel/NAT path routes it to that sender.
                    Interlocked.Increment(ref _counters.OversizedPacketsDropped);
                    if (!L3PmtuSignal.TryBuild(packet, lease.Value, _options.LeaseOptions, out byte[]? signal))
                    {
                        Interlocked.Increment(ref _counters.PmtuSignalsSkipped);
                        continue;
                    }
                    if (!_pmtuLimiter.TryConsume(lease.Value.LeaseId, Now))
                    {
                        Interlocked.Increment(ref _counters.PmtuSignalsRateLimited);
                        continue;
                    }
                    if (!_pmtuWrites.Writer.TryWrite(signal!))
                    {
                        Interlocked.Increment(ref _counters.PmtuSignalsQueueDropped);
                        continue;
                    }
                    Interlocked.Increment(ref _counters.PmtuSignalsGenerated);
                    continue;
                }
                if (!L3QuicPacketValidation.TryValidate(packet, lease.Value, requireSourceIsLease: false, requireDestinationIsLease: true, out L3IpPacketInfo info, out _))
                {
                    Interlocked.Increment(ref _counters.InvalidPacketsDropped);
                    continue;
                }
                if ((IsClientPoolAddress(info.Source) || L3SpecialAddresses.IsSpecial(info.Source))
                    && !L3QuicGatewayReturn.IsGatewayIcmpError(packet, info, lease.Value, _options.LeaseOptions, _options.Policy))
                {
                    Interlocked.Increment(ref _counters.ReturnInvalidDropped);
                    continue;
                }
                if (!target.OutboundCredit.TryConsume(read, Now, out _))
                {
                    Interlocked.Increment(ref _counters.RateLimited);
                    continue;
                }
                if (!target.OutboundPackets.Writer.TryWrite(packet))
                    Interlocked.Increment(ref _counters.QueueDropped);
            }
        }
        catch (Exception)
        {
        }
    }

    private async Task PumpTunWriteAsync()
    {
        try
        {
            while (await _tunReady.Reader.WaitToReadAsync(_cts.Token).ConfigureAwait(false))
            {
                while (_tunReady.Reader.TryRead(out ConnectionState? state))
                {
                    // One packet per ready-queue turn gives every session fair round-robin service.
                    if (!state.TryBeginTunWrite(out byte[]? packet) || packet is null) continue;
                    bool gateHeld = false;
                    try
                    {
                        await _tunWriteGate.WaitAsync(_cts.Token).ConfigureAwait(false);
                        gateHeld = true;
                        await _tun.WritePacketAsync(packet, _cts.Token).ConfigureAwait(false);
                        Interlocked.Increment(ref _counters.PacketsToTun);
                    }
                    catch (OperationCanceledException) when (_cts.IsCancellationRequested)
                    {
                        return;
                    }
                    catch (Exception)
                    {
                        Interlocked.Increment(ref _counters.TunWriteFailures);
                    }
                    finally
                    {
                        if (gateHeld) _tunWriteGate.Release();
                        // If the write was canceled before EndTunWrite above, make the completion idempotent.
                        if (packet is not null) state.EndTunWrite();
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
        }
    }

    private async Task PumpPmtuSignalsAsync()
    {
        try
        {
            while (await _pmtuWrites.Reader.WaitToReadAsync(_cts.Token).ConfigureAwait(false))
            {
                while (_pmtuWrites.Reader.TryRead(out byte[]? signal))
                {
                    try
                    {
                        await _tunWriteGate.WaitAsync(_cts.Token).ConfigureAwait(false);
                        try
                        {
                            await _tun.WritePacketAsync(signal, _cts.Token).ConfigureAwait(false);
                        }
                        finally
                        {
                            _tunWriteGate.Release();
                        }
                    }
                    catch (OperationCanceledException) when (_cts.IsCancellationRequested)
                    {
                        return;
                    }
                    catch (Exception)
                    {
                        Interlocked.Increment(ref _counters.TunWriteFailures);
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
        }
    }

    private async Task ExpiryLoopAsync()
    {
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(50), _options.Clock, _cts.Token).ConfigureAwait(false);
                L3LeaseExpiryResult expired;
                List<(ConnectionState State, ushort Code)> toClose = [];
                lock (_leaseGate)
                {
                    expired = _leases.CollectExpired(Now);
                    foreach (ulong id in expired.ActiveExpired)
                    {
                        if (_sessions.TryGetValue(id, out ConnectionState? state)) toClose.Add((state, L3CloseCodes.LeaseExpired));
                    }
                    foreach (ulong id in expired.ReservationExpired)
                    {
                        if (_sessions.TryGetValue(id, out ConnectionState? state)) toClose.Add((state, L3CloseCodes.TunnelUnavailable));
                    }
                }
                foreach ((ConnectionState state, ushort code) in toClose) state.RequestClose(code);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
        }
    }

    private bool IsClientPoolAddress(IPAddress address)
    {
        L3LeaseOptions options = _options.LeaseOptions;
        return (options.Ipv4Pool is not null && options.Ipv4Pool.Contains(address))
            || (options.Ipv6Pool is not null && options.Ipv6Pool.Contains(address));
    }

    private static bool TryExtractDestination(ReadOnlySpan<byte> packet, out IPAddress? destination)
    {
        destination = null;
        if (packet.IsEmpty) return false;
        byte version = (byte)(packet[0] >> 4);
        if (version == 4 && packet.Length >= 20)
        {
            destination = new IPAddress(packet.Slice(16, 4));
            return true;
        }
        if (version == 6 && packet.Length >= 40)
        {
            destination = new IPAddress(packet.Slice(24, 16));
            return true;
        }
        return false;
    }

    private void CleanupLease(ConnectionState state, bool cleanupSucceeded)
    {
        if (Interlocked.Exchange(ref state.LeaseOwned, 0) == 0) return;
        _pmtuLimiter.Remove(state.LeaseId);
        lock (_leaseGate)
        {
            _sessions.Remove(state.LeaseId);
            if (!_leases.TryGetLease(state.LeaseId, out L3LeaseSnapshot? lease) || lease is null) return;
            switch (lease.Value.State)
            {
                case L3LeaseState.Reserved:
                    _leases.TryCancelReservation(state.LeaseId, out _);
                    break;
                case L3LeaseState.Active:
                    _leases.TryBeginRevoke(state.LeaseId, out _);
                    _leases.TryBeginFlush(state.LeaseId, out _);
                    _leases.TryCompleteFlush(state.LeaseId, cleanupSucceeded, out _);
                    break;
                case L3LeaseState.Revoking:
                    _leases.TryBeginFlush(state.LeaseId, out _);
                    _leases.TryCompleteFlush(state.LeaseId, cleanupSucceeded, out _);
                    break;
                case L3LeaseState.Flushing:
                    _leases.TryCompleteFlush(state.LeaseId, cleanupSucceeded, out _);
                    break;
            }
        }
    }

    private async Task<bool> WaitForPumpsAsync(ConnectionState state)
    {
        Task?[] tasks = [state.DatagramPump, state.OutboundPump, state.ExtraStreamWatchPump];
        Task running = Task.WhenAll(tasks.Where(static task => task is not null).Select(static task => task!));
        try
        {
            await running.WaitAsync(_options.ShutdownTimeout).ConfigureAwait(false);
            return true;
        }
        catch (TimeoutException) { return false; }
        catch (Exception) { return true; }
    }

    private async Task<bool> WaitForTunDrainAsync(ConnectionState state)
    {
        try
        {
            await state.WaitTunDrainAsync().WaitAsync(_options.ShutdownTimeout).ConfigureAwait(false);
            return true;
        }
        catch (TimeoutException) { return false; }
        catch (Exception) { return false; }
    }

    private async ValueTask CloseConnectionAsync(MsQuicConnection connection, long closeCode)
    {
        using (var timeout = new CancellationTokenSource(_options.ShutdownTimeout))
        {
            try { await connection.CloseAsync(closeCode, timeout.Token).ConfigureAwait(false); } catch (Exception) { }
        }
        try { await connection.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch (Exception) { }
    }

    private static async ValueTask CancelQuietlyAsync(CancellationTokenSource source)
    {
        try { await source.CancelAsync().ConfigureAwait(false); } catch (Exception) { }
    }

    private static async ValueTask DisposeStreamQuietlyAsync(MsQuicStream? stream)
    {
        if (stream is null) return;
        try { await stream.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch (Exception) { }
    }

    /// <summary>Stops the listener, cancels sessions with 0x1004, drains pumps boundedly and disposes the in-memory TUN.</summary>
    public ValueTask DisposeAsync()
    {
        Task disposal;
        lock (_disposeGate)
        {
            _disposeTask ??= DisposeCoreAsync();
            disposal = _disposeTask;
        }
        return new ValueTask(disposal);
    }

    private async Task DisposeCoreAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try { await _cts.CancelAsync().ConfigureAwait(false); } catch (Exception) { }
        try { await _listener.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        await WaitQuietlyAsync(_acceptLoop).ConfigureAwait(false);
        Task[] tasks = _tasks.Keys.ToArray();
        bool timedOut = false;
        foreach (Task task in tasks)
        {
            if (!await WaitQuietlyAsync(task, _options.ShutdownTimeout).ConfigureAwait(false)) timedOut = true;
        }
        await WaitQuietlyAsync(_tunPump).ConfigureAwait(false);
        _pmtuWrites.Writer.TryComplete();
        bool tunWriterStopped = await WaitQuietlyAsync(_tunWriter, _options.ShutdownTimeout).ConfigureAwait(false);
        bool pmtuWriterStopped = await WaitQuietlyAsync(_pmtuWriter, _options.ShutdownTimeout).ConfigureAwait(false);
        if (!tunWriterStopped || !pmtuWriterStopped) timedOut = true;
        await WaitQuietlyAsync(_expiryLoop).ConfigureAwait(false);
        // Never dispose the TUN underneath an in-flight write; a stuck write leaves cleanup pending.
        if (tunWriterStopped && pmtuWriterStopped)
        {
            try { await _tun.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
        try { _cts.Dispose(); } catch (Exception) { }
        _tunReady.Writer.TryComplete();
        if (timedOut) throw new TimeoutException("L3 QUIC server did not finish disposing within ShutdownTimeout.");
    }

    private static async ValueTask<bool> WaitQuietlyAsync(Task task, TimeSpan? timeout = null)
    {
        if (task.IsCompleted) return true;
        try
        {
            if (timeout is { } limit) await task.WaitAsync(limit).ConfigureAwait(false);
            else await task.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
            return true;
        }
        catch (TimeoutException) { return false; }
        catch (Exception) { return true; }
    }
}
