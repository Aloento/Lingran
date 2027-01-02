using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using Lingran.Exit;
using Lingran.FastTcp.Appearance;

namespace Lingran.FastTcp.Datagram;

/// <summary>Bounds and injected exit hooks for the server-side native FastTCP datagram channel. UDP and ICMP default to deny-all.</summary>
public sealed class FastTcpDatagramServerOptions
{
    /// <summary>Authorizer that must allow every numeric UDP destination before the UDP connector is called.</summary>
    public IUdpExitAuthorizer UdpAuthorizer { get; init; } = DenyAllUdpExitAuthorizer.Instance;
    /// <summary>Connector creating the upstream UDP association; null keeps UDP denied.</summary>
    public IUdpExitConnector? UdpConnector { get; init; }
    /// <summary>Authorizer that must allow every numeric ICMP/ICMPv6 destination before the ICMP connector is called.</summary>
    public IIcmpExitAuthorizer IcmpAuthorizer { get; init; } = DenyAllIcmpExitAuthorizer.Instance;
    /// <summary>Connector creating the upstream ICMP echo association; null keeps ICMP denied.</summary>
    public IIcmpExitConnector? IcmpConnector { get; init; }
    /// <summary>Deadline for authorization plus upstream connect of one association.</summary>
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(10);
    /// <summary>How long a completed open status is replayed to duplicate open requests.</summary>
    public TimeSpan OpenCacheLifetime { get; init; } = TimeSpan.FromSeconds(10);
    /// <summary>An association with no authenticated traffic for this long is closed and its client is notified.</summary>
    public TimeSpan IdleTimeout { get; init; } = TimeSpan.FromSeconds(120);
    /// <summary>Maximum time the exit waits for one upstream ICMP echo reply.</summary>
    public TimeSpan IcmpEchoTimeout { get; init; } = TimeSpan.FromSeconds(2);
    /// <summary>Maximum simultaneous associations inside one appearance session.</summary>
    public int MaxAssociationsPerFlow { get; init; } = 64;
    /// <summary>Maximum simultaneous associations from one client IP across sessions.</summary>
    public int MaxAssociationsPerIp { get; init; } = 64;
    /// <summary>Maximum simultaneous associations across the whole server.</summary>
    public int MaxAssociations { get; init; } = 512;
    /// <summary>Per-association upstream send queue capacity (drop-oldest).</summary>
    public int MaxQueuedDatagramsPerAssociation { get; init; } = 256;
    /// <summary>Per-association upstream send queue byte budget (drop-oldest).</summary>
    public long MaxQueuedBytesPerAssociation { get; init; } = 1L << 20;
    /// <summary>Maximum concurrently pending open requests per session.</summary>
    public int MaxPendingOpensPerFlow { get; init; } = 32;
    /// <summary>Maximum cached completed open statuses per session.</summary>
    public int MaxOpenRecordsPerFlow { get; init; } = 256;
    /// <summary>Maximum concurrent upstream ICMP echo waits per association.</summary>
    public int MaxConcurrentEchoesPerAssociation { get; init; } = 16;
    /// <summary>Incoming authenticated frame limit per second for one session (control and data combined).</summary>
    public int MaxFramesPerSecondPerSession { get; init; } = 50000;
    /// <summary>Incoming data frame limit per second for one association.</summary>
    public int MaxDatagramsPerSecondPerAssociation { get; init; } = 20000;

    internal void Validate()
    {
        ArgumentNullException.ThrowIfNull(UdpAuthorizer);
        ArgumentNullException.ThrowIfNull(IcmpAuthorizer);
        if (ConnectTimeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(ConnectTimeout));
        if (OpenCacheLifetime <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(OpenCacheLifetime));
        if (IdleTimeout < TimeSpan.FromMilliseconds(100)) throw new ArgumentOutOfRangeException(nameof(IdleTimeout));
        if (IcmpEchoTimeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(IcmpEchoTimeout));
        if (MaxAssociationsPerFlow is < 1 or > 4096) throw new ArgumentOutOfRangeException(nameof(MaxAssociationsPerFlow));
        if (MaxAssociationsPerIp is < 1 or > 65536) throw new ArgumentOutOfRangeException(nameof(MaxAssociationsPerIp));
        if (MaxAssociations is < 1 or > 65536) throw new ArgumentOutOfRangeException(nameof(MaxAssociations));
        if (MaxQueuedDatagramsPerAssociation is < 1 or > 65536) throw new ArgumentOutOfRangeException(nameof(MaxQueuedDatagramsPerAssociation));
        if (MaxQueuedBytesPerAssociation < 1) throw new ArgumentOutOfRangeException(nameof(MaxQueuedBytesPerAssociation));
        if (MaxPendingOpensPerFlow is < 1 or > 4096) throw new ArgumentOutOfRangeException(nameof(MaxPendingOpensPerFlow));
        if (MaxOpenRecordsPerFlow is < 1 or > 65536) throw new ArgumentOutOfRangeException(nameof(MaxOpenRecordsPerFlow));
        if (MaxConcurrentEchoesPerAssociation is < 1 or > 4096) throw new ArgumentOutOfRangeException(nameof(MaxConcurrentEchoesPerAssociation));
        if (MaxFramesPerSecondPerSession is < 1 or > 10_000_000) throw new ArgumentOutOfRangeException(nameof(MaxFramesPerSecondPerSession));
        if (MaxDatagramsPerSecondPerAssociation is < 1 or > 10_000_000) throw new ArgumentOutOfRangeException(nameof(MaxDatagramsPerSecondPerAssociation));
    }
}

/// <summary>Counters of the server-side native datagram channel.</summary>
public sealed record FastTcpDatagramServerStats(
    long AcceptedSessions, long RejectedSessions, long ActiveSessions,
    long UdpAssociationsOpened, long IcmpAssociationsOpened, long ActiveAssociations,
    long DatagramsFromClient, long BytesFromClient, long DatagramsFromExit, long BytesFromExit,
    long DroppedAuthentication, long DroppedReplay, long DroppedMalformed, long DroppedRateLimited,
    long DroppedQueueFull, long DroppedOversized, long DeniedOpens, long FailedOpens, long ClosedAssociations);

/// <summary>
/// Server side of the native unreliable FastTCP datagram channel. It accepts appearance sessions that were classified
/// as native datagrams and authenticated upstream through AES-GCM frames keyed from the raw admission key and the
/// session's initial sequence numbers. An association is created only after its open frame authenticates and the
/// injected authorizer allows the destination; UDP and ICMP stay fail-closed without explicit hooks. User datagrams
/// are never carried by StreamCore, TunnelCore or any reliable stream.
/// </summary>
public sealed class FastTcpDatagramServer : IAsyncDisposable
{
    private readonly FastTcpAppearanceServerOptions _appearanceOptions;
    private readonly FastTcpDatagramServerOptions _options;
    private readonly ConcurrentDictionary<Task, byte> _tasks = new();
    private readonly ConcurrentDictionary<ulong, ServerSession> _sessions = new();
    private readonly object _ipGate = new();
    private readonly Dictionary<IPAddress, int> _perIp = new();
    private readonly CancellationTokenSource _stop = new();
    private long _nextSessionId;
    private long _acceptedSessions, _rejectedSessions, _activeSessions;
    private long _udpAssociationsOpened, _icmpAssociationsOpened, _activeAssociations, _closedAssociations;
    private long _datagramsFromClient, _bytesFromClient, _datagramsFromExit, _bytesFromExit;
    private long _droppedAuthentication, _droppedReplay, _droppedMalformed, _droppedRateLimited;
    private long _droppedQueueFull, _droppedOversized, _deniedOpens, _failedOpens;
    private int _disposed;

    /// <summary>Creates the server from the raw listener's appearance options and explicit exit hooks.</summary>
    public FastTcpDatagramServer(FastTcpAppearanceServerOptions appearanceOptions, FastTcpDatagramServerOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(appearanceOptions);
        appearanceOptions.Validate();
        _appearanceOptions = appearanceOptions;
        _options = options ?? new FastTcpDatagramServerOptions();
        _options.Validate();
    }

    /// <summary>Maximum application payload one data frame can carry for sessions admitted by this server.</summary>
    public int MaxPayloadBytes { get; private set; }

    /// <summary>Accepts one appearance session already classified as native datagram by the listener.</summary>
    public void Accept(FastTcpAppearanceAcceptedClient client)
    {
        ArgumentNullException.ThrowIfNull(client);
        if (Volatile.Read(ref _disposed) != 0 || _appearanceOptions.AdmissionKey is null
            || !FastTcpDatagramProtocol.IsAdmissionKeyUsable(_appearanceOptions.AdmissionKey))
        {
            Interlocked.Increment(ref _rejectedSessions);
            _ = DisposeQuietlyAsync(client.Transport);
            return;
        }
        var session = new ServerSession(this, client, _options, _appearanceOptions.AdmissionKey, (ulong)Interlocked.Increment(ref _nextSessionId));
        MaxPayloadBytes = session.MaxPayloadBytes;
        _sessions[session.Id] = session;
        Interlocked.Increment(ref _acceptedSessions);
        Interlocked.Increment(ref _activeSessions);
        Task task = Task.Run(async () =>
        {
            try { await session.RunAsync().ConfigureAwait(false); }
            catch (Exception) { }
            finally
            {
                _sessions.TryRemove(session.Id, out _);
                Interlocked.Decrement(ref _activeSessions);
            }
        });
        _tasks[task] = 0;
        _ = task.ContinueWith(completed => _tasks.TryRemove(completed, out _), CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
    }

    /// <summary>Returns a consistent snapshot of the server counters.</summary>
    public FastTcpDatagramServerStats GetStats() => new(
        Interlocked.Read(ref _acceptedSessions), Interlocked.Read(ref _rejectedSessions), Interlocked.Read(ref _activeSessions),
        Interlocked.Read(ref _udpAssociationsOpened), Interlocked.Read(ref _icmpAssociationsOpened), Interlocked.Read(ref _activeAssociations),
        Interlocked.Read(ref _datagramsFromClient), Interlocked.Read(ref _bytesFromClient),
        Interlocked.Read(ref _datagramsFromExit), Interlocked.Read(ref _bytesFromExit),
        Interlocked.Read(ref _droppedAuthentication), Interlocked.Read(ref _droppedReplay),
        Interlocked.Read(ref _droppedMalformed), Interlocked.Read(ref _droppedRateLimited),
        Interlocked.Read(ref _droppedQueueFull), Interlocked.Read(ref _droppedOversized),
        Interlocked.Read(ref _deniedOpens), Interlocked.Read(ref _failedOpens), Interlocked.Read(ref _closedAssociations));

    internal void AddMalformed() => Interlocked.Increment(ref _droppedMalformed);
    internal void AddAuthenticationFailure() => Interlocked.Increment(ref _droppedAuthentication);
    internal void AddReplay() => Interlocked.Increment(ref _droppedReplay);
    internal void AddRateLimited() => Interlocked.Increment(ref _droppedRateLimited);
    internal void AddQueueFull(int count = 1) { if (count > 0) Interlocked.Add(ref _droppedQueueFull, count); }
    internal void AddOversized() => Interlocked.Increment(ref _droppedOversized);
    internal void AddDeniedOpen() => Interlocked.Increment(ref _deniedOpens);
    internal void AddFailedOpen() => Interlocked.Increment(ref _failedOpens);
    internal void AddUdpAssociation() => Interlocked.Increment(ref _udpAssociationsOpened);
    internal void AddIcmpAssociation() => Interlocked.Increment(ref _icmpAssociationsOpened);
    internal void AddClientDatagram(int bytes) { Interlocked.Increment(ref _datagramsFromClient); Interlocked.Add(ref _bytesFromClient, bytes); }
    internal void AddExitDatagram(int bytes) { Interlocked.Increment(ref _datagramsFromExit); Interlocked.Add(ref _bytesFromExit, bytes); }

    internal bool TryReserveAssociation(IPAddress address)
    {
        lock (_ipGate)
        {
            if (Volatile.Read(ref _disposed) != 0) return false;
            _perIp.TryGetValue(address, out int count);
            if (_activeAssociations >= _options.MaxAssociations || count >= _options.MaxAssociationsPerIp) return false;
            _activeAssociations++;
            _perIp[address] = count + 1;
            return true;
        }
    }

    internal void ReleaseAssociation(IPAddress address)
    {
        lock (_ipGate)
        {
            if (_activeAssociations > 0) _activeAssociations--;
            if (_perIp.TryGetValue(address, out int count))
            {
                if (count <= 1) _perIp.Remove(address);
                else _perIp[address] = count - 1;
            }
        }
        Interlocked.Increment(ref _closedAssociations);
    }

    private static async Task DisposeQuietlyAsync(FastTcpAppearanceSessionTransport transport)
    {
        try { await transport.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try { _stop.Cancel(); } catch (ObjectDisposedException) { }
        foreach (ServerSession session in _sessions.Values) session.Stop();
        Task[] tasks = [.. _tasks.Keys];
        if (tasks.Length != 0)
        {
            Task all = Task.WhenAll(tasks);
            await Task.WhenAny(all, Task.Delay(TimeSpan.FromSeconds(2))).ConfigureAwait(false);
        }
        try { _stop.Dispose(); } catch (Exception) { }
    }

    private sealed class OpenRecord
    {
        public OpenRecord(bool isUdp, object request) { IsUdp = isUdp; Request = request; }
        public bool IsUdp { get; }
        public object Request { get; }
        public bool Completed { get; set; }
        public FastTcpDatagramStatus Status { get; set; }
        public ulong AssociationId { get; set; }
        public long ExpiresAtMs { get; set; }
    }

    private abstract class ServerAssociation : IAsyncDisposable
    {
        protected ServerAssociation(ServerSession session, ulong id, IPAddress remoteAddress, FastTcpDatagramServerOptions options)
        {
            Session = session;
            Id = id;
            RemoteAddress = remoteAddress;
            DataLimiter = new FastTcpDatagramRateLimiter(options.MaxDatagramsPerSecondPerAssociation);
            LastActivityMs = Environment.TickCount64;
        }

        protected ServerSession Session { get; }
        protected IPAddress RemoteAddress { get; }
        internal ulong Id { get; }
        internal FastTcpDatagramReplayWindow Replay { get; } = new();
        internal FastTcpDatagramRateLimiter DataLimiter { get; }
        internal long LastActivityMs { get; set; }
        private int _disposed;

        internal virtual void Start() { }
        internal abstract void OnDatagram(ulong counter, byte flags, byte[] payload);
        protected abstract ValueTask DisposeCoreAsync();

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            try { await DisposeCoreAsync().ConfigureAwait(false); } catch (Exception) { }
            Session._server.ReleaseAssociation(RemoteAddress);
        }
    }

    private sealed class UdpServerAssociation : ServerAssociation
    {
        private readonly IUdpExitConnection _connection;
        private readonly FastTcpDatagramQueue _toExit;
        private readonly CancellationTokenSource _lifetime;
        private int _started;

        internal UdpServerAssociation(ServerSession session, ulong id, IPAddress remoteAddress, IUdpExitConnection connection, FastTcpDatagramServerOptions options)
            : base(session, id, remoteAddress, options)
        {
            _connection = connection;
            _toExit = new FastTcpDatagramQueue(options.MaxQueuedDatagramsPerAssociation, options.MaxQueuedBytesPerAssociation);
            _lifetime = CancellationTokenSource.CreateLinkedTokenSource(session.LifetimeToken);
        }

        internal override void Start()
        {
            if (Interlocked.Exchange(ref _started, 1) != 0) return;
            _ = Task.Run(SendLoopAsync);
            _ = Task.Run(ReceiveLoopAsync);
        }

        internal override void OnDatagram(ulong counter, byte flags, byte[] payload)
        {
            if (payload.Length > Session.MaxPayloadBytes) { Session._server.AddOversized(); return; }
            Session._server.AddClientDatagram(payload.Length);
            long before = _toExit.Dropped;
            _toExit.TryEnqueue(payload);
            long dropped = _toExit.Dropped - before;
            if (dropped > 0) Session._server.AddQueueFull((int)dropped);
        }

        private async Task SendLoopAsync()
        {
            CancellationToken token = _lifetime.Token;
            try
            {
                while (true)
                {
                    byte[]? datagram = await _toExit.DequeueAsync(token).ConfigureAwait(false);
                    if (datagram is null) return;
                    await _connection.SendAsync(datagram, token).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { }
            catch (Exception)
            {
                if (!token.IsCancellationRequested) Session.FailAssociation(this, FastTcpDatagramStatus.SocketFailed);
            }
        }

        private async Task ReceiveLoopAsync()
        {
            CancellationToken token = _lifetime.Token;
            byte[] buffer = new byte[Math.Max(Session.MaxPayloadBytes, 1)];
            try
            {
                while (!token.IsCancellationRequested)
                {
                    UdpExitReceiveResult result = await _connection.ReceiveAsync(buffer, token).ConfigureAwait(false);
                    if (result.Oversized) { Session._server.AddOversized(); continue; }
                    if (result.Length < 0 || result.Length > buffer.Length) { Session._server.AddOversized(); continue; }
                    Session._server.AddExitDatagram(result.Length);
                    if (Session.SendData(Id, 0, buffer.AsSpan(0, result.Length))) LastActivityMs = Environment.TickCount64;
                    else if (!Session.IsOpen) return;
                }
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { }
            catch (Exception)
            {
                if (!token.IsCancellationRequested) Session.FailAssociation(this, FastTcpDatagramStatus.SocketFailed);
            }
        }

        protected override async ValueTask DisposeCoreAsync()
        {
            try { _lifetime.Cancel(); } catch (ObjectDisposedException) { }
            _toExit.Complete();
            try { await _connection.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
    }

    private sealed class IcmpServerAssociation : ServerAssociation
    {
        private readonly IIcmpExitConnection _connection;
        private readonly CancellationTokenSource _lifetime;
        private readonly int _maxConcurrent;
        private int _pendingEchoes;

        internal IcmpServerAssociation(ServerSession session, ulong id, IPAddress remoteAddress, IIcmpExitConnection connection, FastTcpDatagramServerOptions options)
            : base(session, id, remoteAddress, options)
        {
            _connection = connection;
            _lifetime = CancellationTokenSource.CreateLinkedTokenSource(session.LifetimeToken);
            _maxConcurrent = options.MaxConcurrentEchoesPerAssociation;
        }

        internal override void OnDatagram(ulong counter, byte flags, byte[] payload)
        {
            if (payload.Length < FastTcpDatagramProtocol.CorrelationBytes) { Session._server.AddMalformed(); return; }
            int echoLength = payload.Length - FastTcpDatagramProtocol.CorrelationBytes;
            if (echoLength > Session.MaxPayloadBytes - FastTcpDatagramProtocol.CorrelationBytes) { Session._server.AddOversized(); return; }
            if (Interlocked.Increment(ref _pendingEchoes) > _maxConcurrent)
            {
                Interlocked.Decrement(ref _pendingEchoes);
                Session._server.AddQueueFull();
                return;
            }
            uint correlation = BinaryPrimitives.ReadUInt32BigEndian(payload.AsSpan(0, 4));
            byte[] echo = payload.AsSpan(4).ToArray();
            Session._server.AddClientDatagram(echoLength);
            _ = Task.Run(() => EchoAsync(correlation, echo));
        }

        private async Task EchoAsync(uint correlation, byte[] echoPayload)
        {
            try
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token);
                timeout.CancelAfter(Session.IcmpEchoTimeout);
                bool received = false;
                ReadOnlyMemory<byte> replyPayload = default;
                try
                {
                    IcmpEchoReply reply = await _connection.EchoAsync(echoPayload, timeout.Token).ConfigureAwait(false);
                    received = reply.Received;
                    replyPayload = reply.Payload;
                }
                catch (OperationCanceledException) when (_lifetime.IsCancellationRequested) { return; }
                catch (Exception) { received = false; }
                if (!Session.IsOpen) return;
                if (!received || replyPayload.Length > Session.MaxPayloadBytes - FastTcpDatagramProtocol.CorrelationBytes)
                {
                    if (received) Session._server.AddOversized();
                    byte[] noReply = new byte[FastTcpDatagramProtocol.CorrelationBytes];
                    BinaryPrimitives.WriteUInt32BigEndian(noReply, correlation);
                    Session.SendData(Id, FastTcpDatagramProtocol.NoReplyFlag, noReply);
                    return;
                }
                byte[] payload = new byte[FastTcpDatagramProtocol.CorrelationBytes + replyPayload.Length];
                BinaryPrimitives.WriteUInt32BigEndian(payload, correlation);
                replyPayload.Span.CopyTo(payload.AsSpan(FastTcpDatagramProtocol.CorrelationBytes));
                Session._server.AddExitDatagram(replyPayload.Length);
                if (Session.SendData(Id, 0, payload)) LastActivityMs = Environment.TickCount64;
            }
            finally
            {
                Interlocked.Decrement(ref _pendingEchoes);
            }
        }

        protected override async ValueTask DisposeCoreAsync()
        {
            try { _lifetime.Cancel(); } catch (ObjectDisposedException) { }
            try { await _connection.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
    }

    private sealed class ServerSession
    {
        internal readonly FastTcpDatagramServer _server;
        private readonly FastTcpAppearanceSessionTransport _transport;
        private readonly FastTcpDatagramServerOptions _options;
        internal TimeSpan IcmpEchoTimeout => _options.IcmpEchoTimeout;
        private readonly FastTcpDatagramKeys _keys;
        private readonly uint _flowId;
        private readonly IPEndPoint _remoteEndPoint;
        private readonly CancellationTokenSource _lifetime = new();
        private readonly object _gate = new();
        private readonly object _sendGate = new();
        private readonly Dictionary<ulong, ServerAssociation> _associations = new();
        private readonly Dictionary<Guid, OpenRecord> _openRecords = new();
        private readonly FastTcpDatagramReplayWindow _controlReplay = new();
        private readonly FastTcpDatagramRateLimiter _frameLimiter;
        private readonly byte[] _receiveBuffer;
        private readonly byte[] _sendFrameBuffer;
        private readonly byte[] _receivePlaintext;
        private readonly AesGcm _sendControlCipher;
        private readonly AesGcm _sendDataCipher;
        private readonly AesGcm _receiveControlCipher;
        private readonly AesGcm _receiveDataCipher;
        private long _lastActivityMs;
        private ulong _controlCounter;
        private ulong _dataCounter;
        private int _pendingOpens;
        private int _closed;
        private Task _sweepTask = Task.CompletedTask;

        internal ServerSession(FastTcpDatagramServer server, FastTcpAppearanceAcceptedClient client, FastTcpDatagramServerOptions options,
            byte[] admissionKey, ulong id)
        {
            _server = server;
            Id = id;
            _transport = client.Transport;
            _options = options;
            _remoteEndPoint = client.RemoteEndPoint;
            uint clientIsn = unchecked(_transport.InitialAcknowledgmentSequence - 1);
            uint serverIsn = unchecked(_transport.InitialSendSequence - 1);
            _keys = FastTcpDatagramKeys.Derive(admissionKey, clientIsn, serverIsn, client.RemoteEndPoint, client.LocalEndPoint);
            bool isIpv6 = client.LocalEndPoint.AddressFamily == AddressFamily.InterNetworkV6;
            MaxFrameBytes = FastTcpDatagramProtocol.GetMaxFrameBytes(_transport.MtuBytes, isIpv6, _transport.RecordLookEnabled, _transport.EnableTimestamps);
            MaxPayloadBytes = FastTcpDatagramProtocol.GetMaxPayloadBytes(_transport.MtuBytes, isIpv6, _transport.RecordLookEnabled, _transport.EnableTimestamps);
            _receiveBuffer = new byte[Math.Max(MaxFrameBytes, 256)];
            _sendFrameBuffer = new byte[MaxFrameBytes];
            _receivePlaintext = new byte[MaxPayloadBytes];
            _sendControlCipher = new AesGcm(_keys.ServerToClientControl.Span, FastTcpDatagramProtocol.AuthenticationTagBytes);
            _sendDataCipher = new AesGcm(_keys.ServerToClientData.Span, FastTcpDatagramProtocol.AuthenticationTagBytes);
            _receiveControlCipher = new AesGcm(_keys.ClientToServerControl.Span, FastTcpDatagramProtocol.AuthenticationTagBytes);
            _receiveDataCipher = new AesGcm(_keys.ClientToServerData.Span, FastTcpDatagramProtocol.AuthenticationTagBytes);
            _frameLimiter = new FastTcpDatagramRateLimiter(options.MaxFramesPerSecondPerSession);
            _flowId = unchecked((uint)id);
            _lastActivityMs = Environment.TickCount64;
        }

        internal ulong Id { get; }
        internal int MaxFrameBytes { get; }
        internal int MaxPayloadBytes { get; }
        internal bool IsOpen => Volatile.Read(ref _closed) == 0 && !_lifetime.IsCancellationRequested;
        internal CancellationToken LifetimeToken => _lifetime.Token;
        internal long LastActivityMs => Volatile.Read(ref _lastActivityMs);
        internal bool HasAssociations { get { lock (_gate) return _associations.Count > 0; } }

        internal void SendResetAndStop()
        {
            try { _transport.SendReset(); } catch (Exception) { }
            Stop();
        }

        internal async Task RunAsync()
        {
            _sweepTask = Task.Run(SweepLoopAsync);
            try
            {
                while (!_lifetime.IsCancellationRequested)
                {
                    int length = await _transport.ReceiveAsync(_receiveBuffer, _lifetime.Token).ConfigureAwait(false);
                    long now = Environment.TickCount64;
                    if (!_frameLimiter.TryAcquire(now)) { _server.AddRateLimited(); continue; }
                    HandleFrame(_receiveBuffer.AsSpan(0, length), now);
                }
            }
            catch (OperationCanceledException) when (_lifetime.IsCancellationRequested) { }
            catch (Exception) { }
            finally { await CleanupAsync().ConfigureAwait(false); }
        }

        internal void Stop()
        {
            if (Interlocked.Exchange(ref _closed, 1) != 0) return;
            try { _lifetime.Cancel(); } catch (ObjectDisposedException) { }
        }

        private bool SendFrame(FastTcpDatagramFrameType type, byte flags, ulong associationId, ReadOnlySpan<byte> payload)
        {
            bool control = type != FastTcpDatagramFrameType.Data;
            bool sent = false;
            bool fatal = false;
            lock (_sendGate)
            {
                if (Volatile.Read(ref _closed) != 0) return false;
                ulong next;
                if (control)
                {
                    if (_controlCounter == ulong.MaxValue) { fatal = true; return false; }
                    next = ++_controlCounter;
                }
                else
                {
                    if (_dataCounter == ulong.MaxValue) { fatal = true; return false; }
                    next = ++_dataCounter;
                }
                AesGcm cipher = control ? _sendControlCipher : _sendDataCipher;
                int wireLength = FastTcpDatagramProtocol.EncodeInto(_sendFrameBuffer, cipher,
                    FastTcpDatagramDirection.ServerToClient, type, flags, associationId, next, payload);
                try
                {
                    _transport.Send(_sendFrameBuffer.AsSpan(0, wireLength));
                    sent = true;
                }
                catch (InvalidOperationException)
                {
                    if (_transport.IsClosed) fatal = true;
                    else _server.AddQueueFull();
                }
                catch (Exception exception) when (exception is IOException or ObjectDisposedException)
                {
                    fatal = true;
                }
            }
            if (fatal) Stop();
            return sent;
        }

        internal bool SendData(ulong associationId, byte flags, ReadOnlySpan<byte> payload)
            => SendFrame(FastTcpDatagramFrameType.Data, flags, associationId, payload);

        private void SendOpenStatus(Guid nonce, ulong associationId, FastTcpDatagramStatus status)
        {
            byte[] payload = new byte[FastTcpDatagramProtocol.NonceBytes + 1];
            nonce.TryWriteBytes(payload.AsSpan(0, FastTcpDatagramProtocol.NonceBytes));
            payload[FastTcpDatagramProtocol.NonceBytes] = (byte)status;
            SendFrame(FastTcpDatagramFrameType.OpenStatus, 0, associationId, payload);
        }

        private void HandleFrame(ReadOnlySpan<byte> raw, long now)
        {
            if (raw.Length < FastTcpDatagramProtocol.HeaderLength) { _server.AddMalformed(); return; }
            var type = (FastTcpDatagramFrameType)raw[5];
            if (!Enum.IsDefined(type) || type == FastTcpDatagramFrameType.OpenStatus) { _server.AddMalformed(); return; }
            bool isData = type == FastTcpDatagramFrameType.Data;
            AesGcm cipher = isData ? _receiveDataCipher : _receiveControlCipher;
            if (!FastTcpDatagramProtocol.TryOpen(raw, cipher, FastTcpDatagramDirection.ClientToServer, _receivePlaintext,
                    out FastTcpDatagramFrameType frameType, out byte flags, out ulong associationId, out ulong counter,
                    out int payloadLength, out FastTcpDatagramProtocolError error))
            {
                if (error == FastTcpDatagramProtocolError.AuthenticationFailed) _server.AddAuthenticationFailure();
                else _server.AddMalformed();
                return;
            }
            if (!isData)
            {
                if (!_controlReplay.TryAccept(counter)) { _server.AddReplay(); return; }
            }
            Volatile.Write(ref _lastActivityMs, now);
            ReadOnlySpan<byte> payload = _receivePlaintext.AsSpan(0, payloadLength);
            switch (frameType)
            {
                case FastTcpDatagramFrameType.OpenUdp:
                case FastTcpDatagramFrameType.OpenIcmp:
                    HandleOpen(frameType, payload);
                    break;
                case FastTcpDatagramFrameType.Data:
                    HandleData(associationId, counter, flags, payloadLength == 0 ? [] : payload.ToArray(), now);
                    break;
                case FastTcpDatagramFrameType.Close:
                    HandleClose(associationId);
                    break;
                default:
                    _server.AddMalformed();
                    break;
            }
        }

        private void HandleOpen(FastTcpDatagramFrameType type, ReadOnlySpan<byte> payload)
        {
            if (payload.Length < FastTcpDatagramProtocol.NonceBytes + 1) { _server.AddMalformed(); return; }
            Guid nonce = new(payload[..FastTcpDatagramProtocol.NonceBytes]);
            ReadOnlySpan<byte> openBytes = payload[FastTcpDatagramProtocol.NonceBytes..];
            bool isUdp = type == FastTcpDatagramFrameType.OpenUdp;
            object? request = null;
            if (isUdp)
            {
                if (!UdpExitProtocol.TryDecodeClientMessage(openBytes, out UdpExitClientMessage? message, out _)
                    || message is not UdpExitClientMessage.Open open)
                {
                    _server.AddMalformed();
                    SendOpenStatus(nonce, 0, FastTcpDatagramStatus.InvalidRequest);
                    return;
                }
                request = open.Request;
            }
            else
            {
                if (!IcmpExitProtocol.TryDecodeClientMessage(openBytes, out IcmpExitClientMessage? message, out _)
                    || message is not IcmpExitClientMessage.Open open)
                {
                    _server.AddMalformed();
                    SendOpenStatus(nonce, 0, FastTcpDatagramStatus.InvalidRequest);
                    return;
                }
                request = open.Request;
            }
            OpenRecord? replay = null;
            OpenRecord? start = null;
            bool limit = false;
            lock (_gate)
            {
                if (_openRecords.TryGetValue(nonce, out OpenRecord? existing))
                {
                    if (existing.Completed) replay = existing;
                }
                else if (_openRecords.Count >= _options.MaxOpenRecordsPerFlow || _associations.Count >= _options.MaxAssociationsPerFlow
                    || _pendingOpens >= _options.MaxPendingOpensPerFlow)
                {
                    limit = true;
                }
                else
                {
                    start = new OpenRecord(isUdp, request!);
                    _openRecords[nonce] = start;
                    _pendingOpens++;
                }
            }
            if (replay is not null)
            {
                SendOpenStatus(nonce, replay.AssociationId, replay.Status);
                return;
            }
            if (limit)
            {
                _server.AddDeniedOpen();
                SendOpenStatus(nonce, 0, FastTcpDatagramStatus.LimitExceeded);
                return;
            }
            OpenRecord record = start!;
            _ = Task.Run(() => OpenAssociationAsync(nonce, record));
        }

        private async Task OpenAssociationAsync(Guid nonce, OpenRecord record)
        {
            FastTcpDatagramStatus status = FastTcpDatagramStatus.ConnectFailed;
            object? connection = null;
            bool closing = false;
            try
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(_lifetime.Token);
                timeout.CancelAfter(_options.ConnectTimeout);
                if (record.IsUdp)
                {
                    var request = (UdpExitRequest)record.Request;
                    bool allowed = false;
                    try
                    {
                        allowed = await _options.UdpAuthorizer.AuthorizeAsync(new UdpExitAuthorizationContext(_flowId, request), timeout.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (timeout.IsCancellationRequested) { status = FastTcpDatagramStatus.Timeout; }
                    catch (Exception) { allowed = false; }
                    if (allowed)
                    {
                        IUdpExitConnector? connector = _options.UdpConnector;
                        if (connector is null) status = FastTcpDatagramStatus.Denied;
                        else
                        {
                            try
                            {
                                IUdpExitConnection? opened = await connector.ConnectAsync(request, timeout.Token).ConfigureAwait(false);
                                if (opened is null) status = FastTcpDatagramStatus.ConnectFailed;
                                else { connection = opened; status = FastTcpDatagramStatus.Success; }
                            }
                            catch (OperationCanceledException) when (timeout.IsCancellationRequested) { status = FastTcpDatagramStatus.Timeout; }
                            catch (SocketException) { status = FastTcpDatagramStatus.ConnectFailed; }
                            catch (Exception) { status = FastTcpDatagramStatus.ConnectFailed; }
                        }
                    }
                    else if (status != FastTcpDatagramStatus.Timeout) status = FastTcpDatagramStatus.Denied;
                }
                else
                {
                    var request = (IcmpExitRequest)record.Request;
                    bool allowed = false;
                    try
                    {
                        allowed = await _options.IcmpAuthorizer.AuthorizeAsync(new IcmpExitAuthorizationContext(_flowId, request), timeout.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (timeout.IsCancellationRequested) { status = FastTcpDatagramStatus.Timeout; }
                    catch (Exception) { allowed = false; }
                    if (allowed)
                    {
                        IIcmpExitConnector? connector = _options.IcmpConnector;
                        if (connector is null) status = FastTcpDatagramStatus.Denied;
                        else
                        {
                            try
                            {
                                IIcmpExitConnection? opened = await connector.ConnectAsync(request, timeout.Token).ConfigureAwait(false);
                                if (opened is null) status = FastTcpDatagramStatus.ConnectFailed;
                                else { connection = opened; status = FastTcpDatagramStatus.Success; }
                            }
                            catch (OperationCanceledException) when (timeout.IsCancellationRequested) { status = FastTcpDatagramStatus.Timeout; }
                            catch (SocketException) { status = FastTcpDatagramStatus.ConnectFailed; }
                            catch (Exception) { status = FastTcpDatagramStatus.ConnectFailed; }
                        }
                    }
                    else if (status != FastTcpDatagramStatus.Timeout) status = FastTcpDatagramStatus.Denied;
                }
            }
            catch (OperationCanceledException) when (_lifetime.IsCancellationRequested) { closing = true; }
            catch (Exception) { status = FastTcpDatagramStatus.ConnectFailed; }
            if (closing || _lifetime.IsCancellationRequested || Volatile.Read(ref _closed) != 0)
            {
                lock (_gate) _pendingOpens--;
                await DisposeConnectionAsync(connection).ConfigureAwait(false);
                return;
            }
            ulong associationId = 0;
            ServerAssociation? association = null;
            if (status == FastTcpDatagramStatus.Success && connection is not null)
            {
                bool reserved = false;
                lock (_gate)
                {
                    if (Volatile.Read(ref _closed) == 0 && _associations.Count < _options.MaxAssociationsPerFlow && _server.TryReserveAssociation(_remoteEndPoint.Address))
                    {
                        reserved = true;
                        associationId = NextAssociationIdLocked();
                        association = record.IsUdp
                            ? new UdpServerAssociation(this, associationId, _remoteEndPoint.Address, (IUdpExitConnection)connection, _options)
                            : new IcmpServerAssociation(this, associationId, _remoteEndPoint.Address, (IIcmpExitConnection)connection, _options);
                        _associations[associationId] = association;
                        connection = null;
                    }
                }
                if (!reserved) { status = FastTcpDatagramStatus.LimitExceeded; _server.AddDeniedOpen(); }
                else if (record.IsUdp) _server.AddUdpAssociation();
                else _server.AddIcmpAssociation();
            }
            if (association is null)
            {
                await DisposeConnectionAsync(connection).ConfigureAwait(false);
                if (status == FastTcpDatagramStatus.Denied) _server.AddDeniedOpen();
                else if (status is not FastTcpDatagramStatus.Success) _server.AddFailedOpen();
            }
            lock (_gate)
            {
                record.Completed = true;
                record.Status = association is null && status == FastTcpDatagramStatus.Success ? FastTcpDatagramStatus.LimitExceeded : status;
                record.AssociationId = association is null ? 0 : associationId;
                record.ExpiresAtMs = Environment.TickCount64 + (long)_options.OpenCacheLifetime.TotalMilliseconds;
                _pendingOpens--;
            }
            if (IsOpen) SendOpenStatus(nonce, record.AssociationId, record.Status);
            association?.Start();
        }

        private static async ValueTask DisposeConnectionAsync(object? connection)
        {
            try
            {
                if (connection is IUdpExitConnection udp) await udp.DisposeAsync().ConfigureAwait(false);
                else if (connection is IIcmpExitConnection icmp) await icmp.DisposeAsync().ConfigureAwait(false);
            }
            catch (Exception) { }
        }

        private ulong NextAssociationIdLocked()
        {
            Span<byte> random = stackalloc byte[8];
            while (true)
            {
                RandomNumberGenerator.Fill(random);
                ulong id = BinaryPrimitives.ReadUInt64BigEndian(random);
                if (id != 0 && !_associations.ContainsKey(id)) return id;
            }
        }

        private void HandleData(ulong associationId, ulong counter, byte flags, byte[] payload, long now)
        {
            ServerAssociation? association;
            lock (_gate) _associations.TryGetValue(associationId, out association);
            if (association is null) { _server.AddMalformed(); return; }
            if (!association.Replay.TryAccept(counter)) { _server.AddReplay(); return; }
            if (!association.DataLimiter.TryAcquire(now)) { _server.AddRateLimited(); return; }
            association.LastActivityMs = now;
            association.OnDatagram(counter, flags, payload);
        }

        private void HandleClose(ulong associationId)
        {
            ServerAssociation? association;
            lock (_gate)
            {
                _associations.TryGetValue(associationId, out association);
                if (association is not null) _associations.Remove(associationId);
            }
            if (association is not null) _ = association.DisposeAsync();
        }

        internal void FailAssociation(ServerAssociation association, FastTcpDatagramStatus status)
        {
            bool removed;
            lock (_gate) removed = _associations.Remove(association.Id);
            if (!removed) return;
            byte[] payload = [(byte)status];
            SendFrame(FastTcpDatagramFrameType.Close, 0, association.Id, payload);
            _ = association.DisposeAsync();
        }

        private async Task SweepLoopAsync()
        {
            try
            {
                using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(250));
                while (await timer.WaitForNextTickAsync(_lifetime.Token).ConfigureAwait(false)) Sweep();
            }
            catch (OperationCanceledException) { }
            catch (Exception) { }
        }

        private void Sweep()
        {
            long now = Environment.TickCount64;
            long idleMs = (long)_options.IdleTimeout.TotalMilliseconds;
            List<ServerAssociation> expired = [];
            List<Guid>? removeRecords = null;
            lock (_gate)
            {
                foreach (KeyValuePair<Guid, OpenRecord> pair in _openRecords)
                {
                    if (pair.Value.Completed && now >= pair.Value.ExpiresAtMs) (removeRecords ??= []).Add(pair.Key);
                }
                if (removeRecords is not null) foreach (Guid key in removeRecords) _openRecords.Remove(key);
                foreach (ServerAssociation association in _associations.Values)
                {
                    if (now - association.LastActivityMs >= idleMs) expired.Add(association);
                }
            }
            foreach (ServerAssociation association in expired) FailAssociation(association, FastTcpDatagramStatus.Timeout);
            List<ServerSession>? idleSessions = null;
            foreach (ServerSession session in _server._sessions.Values)
            {
                if (now - session.LastActivityMs >= idleMs && !session.HasAssociations) (idleSessions ??= []).Add(session);
            }
            if (idleSessions is not null)
            {
                foreach (ServerSession session in idleSessions) session.SendResetAndStop();
            }
        }

        private async ValueTask CleanupAsync()
        {
            Stop();
            try { await _sweepTask.ConfigureAwait(false); } catch (Exception) { }
            List<ServerAssociation> associations;
            lock (_gate)
            {
                associations = [.. _associations.Values];
                _associations.Clear();
                _openRecords.Clear();
            }
            foreach (ServerAssociation association in associations)
            {
                try { await association.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            try { await _transport.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            lock (_sendGate)
            {
                _sendControlCipher.Dispose();
                _sendDataCipher.Dispose();
            }
            _receiveControlCipher.Dispose();
            _receiveDataCipher.Dispose();
        }
    }
}
