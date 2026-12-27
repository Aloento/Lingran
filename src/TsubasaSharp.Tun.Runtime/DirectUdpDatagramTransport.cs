using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using TsubasaSharp.Client.Net;

namespace TsubasaSharp.Tun.Runtime;

/// <summary>Bounds for <see cref="DirectUdpDatagramTransport"/>.</summary>
public sealed class DirectUdpTransportOptions
{
    /// <summary>Maximum concurrent per-local-port UDP sockets. Must be 1..65536. Default 1024.</summary>
    public int MaxSessions { get; init; } = 1024;

    /// <summary>Maximum replies buffered between the socket receive pumps and the NAT receiver. Default 1024.</summary>
    public int MaxPendingDatagrams { get; init; } = 1024;

    internal void Validate()
    {
        if (MaxSessions is < 1 or > 65536)
            throw new ArgumentOutOfRangeException(nameof(MaxSessions), MaxSessions, "Must be between 1 and 65536.");
        if (MaxPendingDatagrams is < 1 or > 65536)
            throw new ArgumentOutOfRangeException(nameof(MaxPendingDatagrams), MaxPendingDatagrams, "Must be between 1 and 65536.");
    }
}

/// <summary>Bounded snapshot of one <see cref="DirectUdpDatagramTransport"/>.</summary>
public readonly record struct DirectUdpTransportSnapshot
{
    public int ActiveSessions { get; init; }
    public int PeakSessions { get; init; }
    public long SessionsCreated { get; init; }
    public long SessionsClosed { get; init; }
    public long SessionsRejected { get; init; }
    public long SendRequests { get; init; }
    public long SendSuccesses { get; init; }
    public long SendFailures { get; init; }
    public long SendCancellations { get; init; }
    public long SendBytes { get; init; }
    public long ReceiveDatagrams { get; init; }
    public long ReceiveBytes { get; init; }
    public long ReceiveErrors { get; init; }
    public long ReceiveDropped { get; init; }
    public long CleanupFailures { get; init; }
}

/// <summary>
/// Direct UDP datagram transport for the pipeline's DIRECT NAT path. For every NAT-allocated local
/// port it creates one ephemeral UDP socket of the remote family, runs the optional
/// <see cref="ISocketProtector"/>, binds it to the wildcard address (kernel-chosen port) when the
/// protector has not already bound it, connects it to the fixed remote endpoint so replies from other
/// senders are filtered, and starts a receive
/// pump. Replies are copied into a bounded channel tagged with the NAT local port and original
/// remote endpoint. A send failure closes and removes that session; the NAT may retry by sending
/// again, which recreates a socket. No payload or destination is logged. Sessions persist until send
/// failure, receive failure, or disposal (NAT idle expiry is not signalled); their number is hard
/// bounded by <see cref="DirectUdpTransportOptions.MaxSessions"/>. With no protector, direct sockets
/// follow the host routing table and can loop back into the TUN.
/// </summary>
public sealed class DirectUdpDatagramTransport : IDatagramTransport, ISynchronousDatagramReplySink, IAsyncDisposable
{
    private const int MaximumUdpPayloadBytes = 65535;

    private readonly DirectUdpTransportOptions _options;
    private readonly ISocketProtector? _protector;
    private readonly Channel<UpstreamDatagram> _received;
    private readonly object _gate = new();
    private readonly object _sinkGate = new();
    private volatile Action<UpstreamDatagram>? _replySink;
    private readonly Dictionary<int, Session> _sessions = new();
    private int _disposed;
    private TaskCompletionSource? _disposeSignal;
    private int _activeSessions;
    private int _peakSessions;
    private long _sessionsCreated;
    private long _sessionsClosed;
    private long _sessionsRejected;
    private long _sendRequests;
    private long _sendSuccesses;
    private long _sendFailures;
    private long _sendCancellations;
    private long _sendBytes;
    private long _receiveDatagrams;
    private long _receiveBytes;
    private long _receiveErrors;
    private long _receiveDropped;
    private long _cleanupFailures;

    public DirectUdpDatagramTransport(DirectUdpTransportOptions? options = null, ISocketProtector? protector = null)
    {
        options ??= new DirectUdpTransportOptions();
        options.Validate();
        _options = options;
        _protector = protector;
        _received = Channel.CreateBounded<UpstreamDatagram>(new BoundedChannelOptions(options.MaxPendingDatagrams)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.Wait,
            AllowSynchronousContinuations = false,
        });
    }

    public DirectUdpTransportSnapshot GetSnapshot() => new()
    {
        ActiveSessions = Volatile.Read(ref _activeSessions),
        PeakSessions = Volatile.Read(ref _peakSessions),
        SessionsCreated = Interlocked.Read(ref _sessionsCreated),
        SessionsClosed = Interlocked.Read(ref _sessionsClosed),
        SessionsRejected = Interlocked.Read(ref _sessionsRejected),
        SendRequests = Interlocked.Read(ref _sendRequests),
        SendSuccesses = Interlocked.Read(ref _sendSuccesses),
        SendFailures = Interlocked.Read(ref _sendFailures),
        SendCancellations = Interlocked.Read(ref _sendCancellations),
        SendBytes = Interlocked.Read(ref _sendBytes),
        ReceiveDatagrams = Interlocked.Read(ref _receiveDatagrams),
        ReceiveBytes = Interlocked.Read(ref _receiveBytes),
        ReceiveErrors = Interlocked.Read(ref _receiveErrors),
        ReceiveDropped = Interlocked.Read(ref _receiveDropped),
        CleanupFailures = Interlocked.Read(ref _cleanupFailures),
    };

    public ValueTask SendAsync(int localPort, DatagramEndpoint remote, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
    {
        if ((uint)localPort > ushort.MaxValue)
            throw new ArgumentOutOfRangeException(nameof(localPort));
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (cancellationToken.IsCancellationRequested)
        {
            Interlocked.Increment(ref _sendCancellations);
            cancellationToken.ThrowIfCancellationRequested();
        }
        Interlocked.Increment(ref _sendRequests);
        if (payload.Length > MaximumUdpPayloadBytes)
        {
            Interlocked.Increment(ref _sendFailures);
            throw new ArgumentException("The UDP payload exceeds the maximum datagram size.", nameof(payload));
        }

        Session session;
        try
        {
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed != 0, this);
                if (_sessions.TryGetValue(localPort, out Session? existing))
                {
                    if (!existing.Remote.Equals(remote))
                        throw new InvalidOperationException("The UDP local port is already bound to a different remote endpoint.");
                    session = existing;
                }
                else
                {
                    if (_sessions.Count >= _options.MaxSessions)
                    {
                        Interlocked.Increment(ref _sessionsRejected);
                        throw new InvalidOperationException("The direct UDP transport session limit has been reached.");
                    }
                    session = CreateSession(localPort, remote);
                    _sessions.Add(localPort, session);
                    Interlocked.Increment(ref _sessionsCreated);
                    int active = Interlocked.Increment(ref _activeSessions);
                    int peak;
                    while (active > (peak = Volatile.Read(ref _peakSessions))
                        && Interlocked.CompareExchange(ref _peakSessions, active, peak) != peak)
                    {
                    }
                }
            }
        }
        catch (Exception)
        {
            Interlocked.Increment(ref _sendFailures);
            throw;
        }

        try
        {
            // A connected UDP send is a single non-blocking copy into the kernel socket buffer on the
            // normal path; completing it inline avoids a thread-pool continuation per forwarded packet.
            int sent = session.Socket.Send(payload.Span, SocketFlags.None);
            Interlocked.Increment(ref _sendSuccesses);
            Interlocked.Add(ref _sendBytes, sent);
        }
        catch (Exception)
        {
            Interlocked.Increment(ref _sendFailures);
            RetireSession(session);
            throw;
        }
        return default;
    }

    /// <summary>Hands replies to <paramref name="sink"/> on the receive path from now on; see <see cref="ISynchronousDatagramReplySink"/>.</summary>
    public bool TryAttachReplySink(Action<UpstreamDatagram> sink)
    {
        ArgumentNullException.ThrowIfNull(sink);
        List<UpstreamDatagram>? pending = null;
        lock (_sinkGate)
        {
            if (_replySink is not null) return false;
            while (_received.Reader.TryRead(out UpstreamDatagram queued))
                (pending ??= new List<UpstreamDatagram>()).Add(queued);
            _replySink = sink;
        }
        if (pending is not null)
            foreach (UpstreamDatagram queued in pending) sink(queued);
        return true;
    }

    private void DeliverReply(Session session, byte[] buffer, int received)
    {
        Action<UpstreamDatagram>? sink;
        lock (_sinkGate)
        {
            sink = _replySink;
            if (sink is null)
            {
                var queued = new UpstreamDatagram(session.LocalPort, session.Remote, buffer.AsMemory(0, received).ToArray());
                if (!_received.Writer.TryWrite(queued) && Volatile.Read(ref _disposed) == 0)
                    Interlocked.Increment(ref _receiveDropped);
                return;
            }
        }
        // The attached sink consumes the payload during this call; the receive buffer is reused afterwards.
        sink(new UpstreamDatagram(session.LocalPort, session.Remote, buffer.AsMemory(0, received)));
    }

    public async ValueTask<UpstreamDatagram?> ReceiveAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            while (await _received.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
            {
                if (_received.Reader.TryRead(out UpstreamDatagram datagram))
                    return datagram;
            }
            return null;
        }
        catch (ChannelClosedException)
        {
            return null;
        }
    }

    /// <summary>
    /// Closes and removes the session bound to <paramref name="localPort"/>, if any. Synchronous,
    /// idempotent and non-blocking: the receive pump observes cancellation and exits on its own.
    /// </summary>
    public void Release(int localPort)
    {
        Session? session;
        lock (_gate)
        {
            if (!_sessions.Remove(localPort, out session))
                return;
        }

        session.Close();
    }

    /// <summary>Closes every session socket, completes the reply channel and joins receive threads (bounded wait). Idempotent.</summary>
    public ValueTask DisposeAsync()
    {
        TaskCompletionSource signal;
        Session[] sessions;
        lock (_gate)
        {
            if (_disposeSignal is not null)
                return new ValueTask(_disposeSignal.Task);
            _disposed = 1;
            sessions = _sessions.Values.ToArray();
            _sessions.Clear();
            _disposeSignal = signal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        }
        foreach (Session session in sessions)
            session.Close();
        _received.Writer.TryComplete();
        long deadline = Environment.TickCount64 + 5000;
        foreach (Session session in sessions)
        {
            long remaining = deadline - Environment.TickCount64;
            if (remaining <= 0 || !session.ReceiveThread.Join((int)remaining))
            {
                Interlocked.Increment(ref _cleanupFailures);
                break;
            }
        }
        signal.TrySetResult();
        return new ValueTask(signal.Task);
    }

    private Session CreateSession(int localPort, DatagramEndpoint remote)
    {
        int remotePort = remote.Port;
        if (remotePort is < 1 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(remote), "The UDP remote port must be 1..65535.");

        var address = new IPAddress(remote.Address.GetAddressBytes());
        var socket = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            _protector?.Protect(socket);
            if (!socket.IsBound)
            {
                IPAddress any = address.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any;
                socket.Bind(new IPEndPoint(any, 0));
            }
            socket.Connect(new IPEndPoint(address, remotePort));
            // Bounded receive timeout lets the dedicated receive thread observe session close on every OS.
            socket.ReceiveTimeout = 250;
            return new Session(this, localPort, remote, socket);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private void ReceiveLoop(Session session)
    {
        var buffer = new byte[MaximumUdpPayloadBytes];
        try
        {
            while (!session.IsClosed)
            {
                int received;
                try
                {
                    received = session.Socket.Receive(buffer, SocketFlags.None);
                }
                catch (SocketException ex) when (ex.SocketErrorCode == SocketError.TimedOut)
                {
                    continue;
                }
                catch (ObjectDisposedException) when (session.IsClosed)
                {
                    break;
                }
                catch (SocketException) when (session.IsClosed)
                {
                    break;
                }
                catch (Exception)
                {
                    if (!session.IsClosed)
                        Interlocked.Increment(ref _receiveErrors);
                    break;
                }

                if (session.IsClosed)
                    break;
                Interlocked.Increment(ref _receiveDatagrams);
                Interlocked.Add(ref _receiveBytes, received);
                DeliverReply(session, buffer, received);
            }
        }
        catch (Exception)
        {
            Interlocked.Increment(ref _receiveErrors);
        }
        finally
        {
            RetireSession(session);
            session.DisposeTokenSource();
        }
    }

    private void RetireSession(Session session)
    {
        lock (_gate)
        {
            if (_sessions.TryGetValue(session.LocalPort, out Session? current) && ReferenceEquals(current, session))
                _sessions.Remove(session.LocalPort);
        }
        session.Close();
    }

    private sealed class Session
    {
        private readonly DirectUdpDatagramTransport _owner;
        private readonly Socket _socket;
        private readonly CancellationTokenSource _cts = new();
        private int _closed;

        public Session(DirectUdpDatagramTransport owner, int localPort, DatagramEndpoint remote, Socket socket)
        {
            _owner = owner;
            LocalPort = localPort;
            Remote = remote;
            _socket = socket;
            ReceiveThread = new Thread(() => owner.ReceiveLoop(this), 256 * 1024)
            {
                IsBackground = true,
                Name = "direct-udp-receive",
            };
            ReceiveThread.Start();
        }

        public int LocalPort { get; }
        public DatagramEndpoint Remote { get; }
        public Socket Socket => _socket;
        public CancellationToken Token => _cts.Token;
        public bool IsClosed => Volatile.Read(ref _closed) != 0;
        public Thread ReceiveThread { get; }

        public void Close()
        {
            if (Interlocked.Exchange(ref _closed, 1) != 0)
                return;
            try
            {
                _cts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
            _socket.Dispose();
            Interlocked.Increment(ref _owner._sessionsClosed);
            Interlocked.Decrement(ref _owner._activeSessions);
        }

        public void DisposeTokenSource()
        {
            try
            {
                _cts.Dispose();
            }
            catch (ObjectDisposedException)
            {
            }
        }
    }
}
