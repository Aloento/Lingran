using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading.Channels;
using Lingran.Exit;

namespace Lingran.ServerHost;

/// <summary>Bounds for server-side native UDP associations. All limits are enforced per association or per client address.</summary>
internal sealed class StreamCoreUdpAssociationServerOptions
{
    internal TimeSpan IdleTimeout { get; init; } = TimeSpan.FromMinutes(2);
    internal int MaxAssociations { get; init; } = 128;
    internal int MaxAssociationsPerIp { get; init; } = 16;
    internal int MaxPacketsPerSecond { get; init; } = 2000;
    internal int MaxQueuedDatagrams { get; init; } = 256;

    internal void Validate()
    {
        if (IdleTimeout < TimeSpan.FromMilliseconds(50) || IdleTimeout > TimeSpan.FromMinutes(30))
            throw new ArgumentOutOfRangeException(nameof(IdleTimeout));
        if (MaxAssociations is < 1 or > 4096) throw new ArgumentOutOfRangeException(nameof(MaxAssociations));
        if (MaxAssociationsPerIp is < 1 or > 4096) throw new ArgumentOutOfRangeException(nameof(MaxAssociationsPerIp));
        if (MaxPacketsPerSecond is < 1 or > 1_000_000) throw new ArgumentOutOfRangeException(nameof(MaxPacketsPerSecond));
        if (MaxQueuedDatagrams is < 1 or > 65_536) throw new ArgumentOutOfRangeException(nameof(MaxQueuedDatagrams));
    }
}

internal sealed record StreamCoreUdpAssociationStats(
    int ActiveAssociations,
    long AcceptedAssociations,
    long DeniedAssociations,
    long DatagramsToExit,
    long BytesToExit,
    long DatagramsFromClient,
    long BytesFromClient,
    long DatagramsFromExit,
    long BytesFromExit,
    long DroppedMalformed,
    long DroppedAuthFailed,
    long DroppedReplay,
    long DroppedWrongEndpoint,
    long DroppedRateLimited,
    long DroppedQueueFull,
    long DroppedOversized,
    long ClosedAssociations);

internal sealed class StreamCoreUdpAssociationHandle
{
    internal StreamCoreUdpAssociationHandle(
        ulong id, byte[] clientToServerKey, byte[] serverToClientKey, StreamCoreUdpAssociationServer owner)
    {
        Id = id;
        ClientToServerKey = clientToServerKey;
        ServerToClientKey = serverToClientKey;
        Owner = owner;
    }

    internal ulong Id { get; }
    internal byte[] ClientToServerKey { get; }
    internal byte[] ServerToClientKey { get; }
    internal StreamCoreUdpAssociationServer Owner { get; }
    internal StreamCoreUdpAssociation? Association { get; set; }
}

internal sealed record StreamCoreUdpOpenResult(
    UdpExitStatus Status,
    StreamCoreUdpAssociationHandle? Handle,
    StreamCoreUdpAssociation? Association);

/// <summary>
/// Owns server-side native UDP associations opened through an authenticated StreamCore TLS and admission control
/// session. User datagrams arrive as native LRUD packets on the shared UDP listener and are authenticated
/// with the per-association directional AES-256-GCM keys before any endpoint binding or upstream send.
/// </summary>
internal sealed class StreamCoreUdpAssociationServer : IAsyncDisposable
{
    private readonly IUdpExitAuthorizer _authorizer;
    private readonly IUdpExitConnector? _connector;
    private readonly TimeSpan _connectTimeout;
    private readonly StreamCoreUdpAssociationServerOptions _options;
    private readonly ConcurrentDictionary<ulong, StreamCoreUdpAssociation> _associations = new();
    private readonly object _admissionGate = new();
    private readonly Dictionary<IPAddress, int> _perIp = new();
    private long _accepted;
    private long _denied;
    private long _closed;
    private long _closedToExit, _closedBytesToExit, _closedFromClient, _closedBytesFromClient, _closedFromExit, _closedBytesFromExit;
    private long _closedMalformed, _closedAuth, _closedReplay, _closedWrongEndpoint, _closedRate, _closedQueueFull, _closedOversized;
    private int _disposed;

    internal StreamCoreUdpAssociationServer(
        IUdpExitAuthorizer authorizer,
        IUdpExitConnector? connector,
        TimeSpan connectTimeout,
        StreamCoreUdpAssociationServerOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(authorizer);
        _authorizer = authorizer;
        _connector = connector;
        _connectTimeout = connectTimeout;
        _options = options ?? new StreamCoreUdpAssociationServerOptions();
        _options.Validate();
    }

    internal int ActiveAssociations => _associations.Count;

    internal async ValueTask<StreamCoreUdpOpenResult> OpenAsync(
        uint flowId, UdpExitRequest request, IPAddress clientAddress, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(clientAddress);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        bool allowed;
        try
        {
            allowed = await _authorizer.AuthorizeAsync(
                new UdpExitAuthorizationContext(flowId, request), cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            allowed = false;
        }
        if (!allowed)
        {
            Interlocked.Increment(ref _denied);
            return new StreamCoreUdpOpenResult(UdpExitStatus.Denied, null, null);
        }
        if (_connector is null)
        {
            Interlocked.Increment(ref _denied);
            return new StreamCoreUdpOpenResult(UdpExitStatus.Denied, null, null);
        }

        IUdpExitConnection? connection = null;
        UdpExitStatus status = UdpExitStatus.ConnectFailed;
        try
        {
            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            connectCts.CancelAfter(_connectTimeout);
            connection = await _connector.ConnectAsync(request, connectCts.Token).ConfigureAwait(false);
            status = connection is null ? UdpExitStatus.ConnectFailed : UdpExitStatus.Success;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            status = UdpExitStatus.Timeout;
        }
        catch (SocketException)
        {
            status = UdpExitStatus.ConnectFailed;
        }
        catch (Exception)
        {
            status = UdpExitStatus.ConnectFailed;
        }
        if (status != UdpExitStatus.Success || connection is null)
        {
            if (connection is not null)
            {
                try { await connection.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            if (status != UdpExitStatus.Denied)
                Interlocked.Increment(ref _denied);
            return new StreamCoreUdpOpenResult(status, null, null);
        }

        StreamCoreUdpAssociationHandle? handle;
        lock (_admissionGate)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                handle = null;
                status = UdpExitStatus.SocketFailed;
            }
            else
            {
                _perIp.TryGetValue(clientAddress, out int perIp);
                if (_associations.Count >= _options.MaxAssociations || perIp >= _options.MaxAssociationsPerIp)
                {
                    handle = null;
                    status = UdpExitStatus.LimitExceeded;
                }
                else
                {
                    ulong id;
                    do
                    {
                        id = BinaryPrimitives.ReadUInt64BigEndian(RandomNumberGenerator.GetBytes(8));
                    } while (id == 0 || _associations.ContainsKey(id));
                    byte[] c2s = RandomNumberGenerator.GetBytes(UdpAssociationProtocol.KeyBytes);
                    byte[] s2c = RandomNumberGenerator.GetBytes(UdpAssociationProtocol.KeyBytes);
                    var association = new StreamCoreUdpAssociation(this, id, connection, c2s, s2c, clientAddress, _options);
                    handle = new StreamCoreUdpAssociationHandle(id, c2s, s2c, this) { Association = association };
                    _associations[id] = association;
                    _perIp[clientAddress] = perIp + 1;
                    connection = null;
                }
            }
        }
        if (handle is null)
        {
            if (connection is not null)
            {
                try { await connection.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            }
            if (status == UdpExitStatus.LimitExceeded) Interlocked.Increment(ref _denied);
            return new StreamCoreUdpOpenResult(status, null, null);
        }
        Interlocked.Increment(ref _accepted);
        return new StreamCoreUdpOpenResult(UdpExitStatus.Success, handle, handle.Association);
    }

    internal void HandleDatagram(
        ReadOnlySpan<byte> datagram,
        IPEndPoint remoteEndPoint,
        Func<IPEndPoint, ReadOnlyMemory<byte>, CancellationToken, ValueTask> sendAsync)
    {
        if (Volatile.Read(ref _disposed) != 0)
            return;
        if (datagram.Length < UdpAssociationProtocol.DatagramHeaderLength + UdpAssociationProtocol.AuthenticationTagBytes
            || !UdpAssociationProtocol.HasDatagramMagic(datagram))
            return;
        if (datagram[4] != (byte)UdpDatagramDirection.ClientToServer)
            return;
        ulong id = BinaryPrimitives.ReadUInt64BigEndian(datagram.Slice(5, UdpAssociationProtocol.AssociationIdBytes));
        if (id == 0 || !_associations.TryGetValue(id, out StreamCoreUdpAssociation? association))
            return;
        association.HandleClientDatagram(datagram, remoteEndPoint, sendAsync);
    }

    internal void OnAssociationClosed(StreamCoreUdpAssociation association)
    {
        if (_associations.TryRemove(association.Id, out _))
        {
            lock (_admissionGate)
            {
                if (_perIp.TryGetValue(association.ClientAddress, out int count))
                {
                    if (count <= 1) _perIp.Remove(association.ClientAddress);
                    else _perIp[association.ClientAddress] = count - 1;
                }
            }
            long toExit = 0, bytesToExit = 0, fromClient = 0, bytesFromClient = 0, fromExit = 0, bytesFromExit = 0;
            long malformed = 0, auth = 0, replay = 0, wrongEndpoint = 0, rate = 0, queueFull = 0, oversized = 0;
            association.AddStats(ref toExit, ref bytesToExit, ref fromClient, ref bytesFromClient, ref fromExit, ref bytesFromExit,
                ref malformed, ref auth, ref replay, ref wrongEndpoint, ref rate, ref queueFull, ref oversized);
            Interlocked.Add(ref _closedToExit, toExit);
            Interlocked.Add(ref _closedBytesToExit, bytesToExit);
            Interlocked.Add(ref _closedFromClient, fromClient);
            Interlocked.Add(ref _closedBytesFromClient, bytesFromClient);
            Interlocked.Add(ref _closedFromExit, fromExit);
            Interlocked.Add(ref _closedBytesFromExit, bytesFromExit);
            Interlocked.Add(ref _closedMalformed, malformed);
            Interlocked.Add(ref _closedAuth, auth);
            Interlocked.Add(ref _closedReplay, replay);
            Interlocked.Add(ref _closedWrongEndpoint, wrongEndpoint);
            Interlocked.Add(ref _closedRate, rate);
            Interlocked.Add(ref _closedQueueFull, queueFull);
            Interlocked.Add(ref _closedOversized, oversized);
            Interlocked.Increment(ref _closed);
        }
    }

    internal StreamCoreUdpAssociationStats GetStats()
    {
        long toExit = Interlocked.Read(ref _closedToExit);
        long bytesToExit = Interlocked.Read(ref _closedBytesToExit);
        long fromClient = Interlocked.Read(ref _closedFromClient);
        long bytesFromClient = Interlocked.Read(ref _closedBytesFromClient);
        long fromExit = Interlocked.Read(ref _closedFromExit);
        long bytesFromExit = Interlocked.Read(ref _closedBytesFromExit);
        long malformed = Interlocked.Read(ref _closedMalformed);
        long auth = Interlocked.Read(ref _closedAuth);
        long replay = Interlocked.Read(ref _closedReplay);
        long wrongEndpoint = Interlocked.Read(ref _closedWrongEndpoint);
        long rate = Interlocked.Read(ref _closedRate);
        long queueFull = Interlocked.Read(ref _closedQueueFull);
        long oversized = Interlocked.Read(ref _closedOversized);
        foreach (StreamCoreUdpAssociation association in _associations.Values)
            association.AddStats(ref toExit, ref bytesToExit, ref fromClient, ref bytesFromClient, ref fromExit, ref bytesFromExit,
                ref malformed, ref auth, ref replay, ref wrongEndpoint, ref rate, ref queueFull, ref oversized);
        return new StreamCoreUdpAssociationStats(
            _associations.Count, Interlocked.Read(ref _accepted), Interlocked.Read(ref _denied),
            toExit, bytesToExit, fromClient, bytesFromClient, fromExit, bytesFromExit,
            malformed, auth, replay, wrongEndpoint, rate, queueFull, oversized, Interlocked.Read(ref _closed));
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        foreach (StreamCoreUdpAssociation association in _associations.Values)
        {
            try { await association.CloseAsync().ConfigureAwait(false); } catch (Exception) { }
        }
        _associations.Clear();
        lock (_admissionGate) { _perIp.Clear(); }
    }
}

internal sealed class StreamCoreUdpAssociation
{
    private readonly StreamCoreUdpAssociationServer _owner;
    private readonly IUdpExitConnection _connection;
    private readonly byte[] _clientToServerKey;
    private readonly byte[] _serverToClientKey;
    private readonly StreamCoreUdpAssociationServerOptions _options;
    private readonly Channel<byte[]> _inbound;
    private readonly UdpReplayWindow _replay = new();
    private readonly object _endpointGate = new();
    private readonly object _rateGate = new();
    private readonly TaskCompletionSource _completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly CancellationTokenSource _cts = new();
    private IPEndPoint? _clientEndpoint;
    private Func<IPEndPoint, ReadOnlyMemory<byte>, CancellationToken, ValueTask>? _sendAsync;
    private long _lastActivityTicks = Stopwatch.GetTimestamp();
    private double _tokens;
    private long _tokensTicks;
    private ulong _outboundCounter;
    private int _started;
    private int _closed;
    private int _cleanupStarted;
    private Task? _pumps;
    private long _datagramsFromClient, _bytesFromClient, _datagramsToExit, _bytesToExit, _datagramsFromExit, _bytesFromExit;
    private long _droppedMalformed, _droppedAuthFailed, _droppedReplay, _droppedWrongEndpoint, _droppedRateLimited, _droppedQueueFull, _droppedOversized;

    internal StreamCoreUdpAssociation(
        StreamCoreUdpAssociationServer owner,
        ulong id,
        IUdpExitConnection connection,
        byte[] clientToServerKey,
        byte[] serverToClientKey,
        IPAddress clientAddress,
        StreamCoreUdpAssociationServerOptions options)
    {
        _owner = owner;
        Id = id;
        ClientAddress = clientAddress;
        _connection = connection;
        _clientToServerKey = clientToServerKey;
        _serverToClientKey = serverToClientKey;
        _options = options;
        _inbound = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(options.MaxQueuedDatagrams)
        {
            SingleReader = true,
            SingleWriter = true,
            FullMode = BoundedChannelFullMode.Wait,
        });
        _tokens = options.MaxPacketsPerSecond;
        _tokensTicks = Stopwatch.GetTimestamp();
    }

    internal ulong Id { get; }
    internal IPAddress ClientAddress { get; }
    internal Task CompletionTask => _completion.Task;

    internal void Start(CancellationToken sessionToken)
    {
        if (Interlocked.Exchange(ref _started, 1) != 0) return;
        var linked = CancellationTokenSource.CreateLinkedTokenSource(sessionToken, _cts.Token);
        _pumps = Task.Run(async () =>
        {
            try
            {
                Task inbound = RunInboundAsync(linked.Token);
                Task outbound = RunOutboundAsync(linked.Token);
                Task watchdog = RunWatchdogAsync(linked.Token);
                await Task.WhenAny(inbound, outbound, watchdog).ConfigureAwait(false);
                try { linked.Cancel(); } catch (ObjectDisposedException) { }
                await IgnoreAsync(inbound).ConfigureAwait(false);
                await IgnoreAsync(outbound).ConfigureAwait(false);
                await IgnoreAsync(watchdog).ConfigureAwait(false);
            }
            finally
            {
                RequestStop();
                if (Interlocked.Exchange(ref _cleanupStarted, 1) == 0)
                {
                    try { await _connection.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
                    _owner.OnAssociationClosed(this);
                    _completion.TrySetResult();
                }
                linked.Dispose();
            }
        });
    }

    private void RequestStop()
    {
        try { _cts.Cancel(); } catch (ObjectDisposedException) { }
        _inbound.Writer.TryComplete();
    }

    internal void HandleClientDatagram(
        ReadOnlySpan<byte> datagram,
        IPEndPoint remoteEndPoint,
        Func<IPEndPoint, ReadOnlyMemory<byte>, CancellationToken, ValueTask> sendAsync)
    {
        if (Volatile.Read(ref _closed) != 0) return;
        if (!UdpAssociationProtocol.TryOpenDatagram(
                datagram, _clientToServerKey, UdpDatagramDirection.ClientToServer,
                out ulong id, out ulong counter, out byte[]? payload, out UdpAssociationProtocolError error)
            || payload is null || id != Id)
        {
            if (error is UdpAssociationProtocolError.AuthenticationFailed or UdpAssociationProtocolError.InvalidAssociation or UdpAssociationProtocolError.InvalidKind)
                Interlocked.Increment(ref _droppedAuthFailed);
            else if (error == UdpAssociationProtocolError.Oversized)
                Interlocked.Increment(ref _droppedOversized);
            else
                Interlocked.Increment(ref _droppedMalformed);
            return;
        }
        lock (_endpointGate)
        {
            if (_clientEndpoint is null)
            {
                // Bind only after a valid AEAD packet, so unauthenticated datagrams can never direct traffic.
                _clientEndpoint = new IPEndPoint(remoteEndPoint.Address, remoteEndPoint.Port);
                _sendAsync = sendAsync;
            }
            else if (!_clientEndpoint.Equals(remoteEndPoint))
            {
                Interlocked.Increment(ref _droppedWrongEndpoint);
                return;
            }
        }
        if (!_replay.TryAccept(counter))
        {
            Interlocked.Increment(ref _droppedReplay);
            return;
        }
        if (!AllowPacket())
        {
            Interlocked.Increment(ref _droppedRateLimited);
            return;
        }
        if (!_inbound.Writer.TryWrite(payload))
        {
            Interlocked.Increment(ref _droppedQueueFull);
            return;
        }
        Volatile.Write(ref _lastActivityTicks, Stopwatch.GetTimestamp());
        Interlocked.Increment(ref _datagramsFromClient);
        Interlocked.Add(ref _bytesFromClient, payload.Length);
    }

    private bool AllowPacket()
    {
        long now = Stopwatch.GetTimestamp();
        lock (_rateGate)
        {
            double elapsed = (double)(now - _tokensTicks) / Stopwatch.Frequency;
            _tokensTicks = now;
            _tokens = Math.Min(_options.MaxPacketsPerSecond, _tokens + elapsed * _options.MaxPacketsPerSecond);
            if (_tokens < 1.0) return false;
            _tokens -= 1.0;
            return true;
        }
    }

    private async Task RunInboundAsync(CancellationToken cancellationToken)
    {
        try
        {
            while (await _inbound.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
            {
                while (_inbound.Reader.TryRead(out byte[]? payload))
                {
                    await _connection.SendAsync(payload, cancellationToken).ConfigureAwait(false);
                    Volatile.Write(ref _lastActivityTicks, Stopwatch.GetTimestamp());
                    Interlocked.Increment(ref _datagramsToExit);
                    Interlocked.Add(ref _bytesToExit, payload.Length);
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (Exception)
        {
        }
    }

    private async Task RunOutboundAsync(CancellationToken cancellationToken)
    {
        IPEndPoint? clientEndpoint;
        while ((clientEndpoint = Volatile.Read(ref _clientEndpoint)) is null)
            await Task.Delay(5, cancellationToken).ConfigureAwait(false);
        byte[] buffer = new byte[UdpAssociationProtocol.MaxPlaintextPayloadBytes];
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                UdpExitReceiveResult result;
                try
                {
                    result = await _connection.ReceiveAsync(buffer, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception)
                {
                    break;
                }
                if (result.Oversized || result.Length > UdpAssociationProtocol.MaxPlaintextPayloadBytes)
                {
                    Interlocked.Increment(ref _droppedOversized);
                    continue;
                }
                Func<IPEndPoint, ReadOnlyMemory<byte>, CancellationToken, ValueTask>? send;
                lock (_endpointGate)
                {
                    send = _sendAsync;
                    clientEndpoint = _clientEndpoint;
                }
                if (send is null || clientEndpoint is null) break;
                ulong counter = ++_outboundCounter;
                byte[] packet = UdpAssociationProtocol.EncodeDatagram(
                    Id, UdpDatagramDirection.ServerToClient, counter, buffer.AsMemory(0, result.Length), _serverToClientKey);
                try
                {
                    await send(clientEndpoint, packet, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception)
                {
                    break;
                }
                Volatile.Write(ref _lastActivityTicks, Stopwatch.GetTimestamp());
                Interlocked.Increment(ref _datagramsFromExit);
                Interlocked.Add(ref _bytesFromExit, result.Length);
            }
        }
        finally
        {
            try { _cts.Cancel(); } catch (ObjectDisposedException) { }
        }
    }

    private async Task RunWatchdogAsync(CancellationToken cancellationToken)
    {
        double quarter = _options.IdleTimeout.TotalMilliseconds / 4.0;
        TimeSpan interval = TimeSpan.FromMilliseconds(Math.Clamp(quarter, 5.0, 1000.0));
        try
        {
            using var timer = new PeriodicTimer(interval);
            while (await timer.WaitForNextTickAsync(cancellationToken).ConfigureAwait(false))
            {
                long last = Volatile.Read(ref _lastActivityTicks);
                if (Stopwatch.GetElapsedTime(last) >= _options.IdleTimeout)
                {
                    try { _cts.Cancel(); } catch (ObjectDisposedException) { }
                    return;
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    internal async ValueTask CloseAsync()
    {
        if (Interlocked.Exchange(ref _closed, 1) == 0)
            RequestStop();
        if (Interlocked.Exchange(ref _cleanupStarted, 1) == 0)
        {
            try { await _connection.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
            _owner.OnAssociationClosed(this);
            Task? pumps = Volatile.Read(ref _pumps);
            if (pumps is not null)
            {
                try { await pumps.ConfigureAwait(false); } catch (Exception) { }
            }
            _completion.TrySetResult();
        }
        else
        {
            await _completion.Task.ConfigureAwait(false);
        }
    }

    internal void AddStats(
        ref long toExit, ref long bytesToExit, ref long fromClient, ref long bytesFromClient,
        ref long fromExit, ref long bytesFromExit, ref long malformed, ref long auth, ref long replay,
        ref long wrongEndpoint, ref long rate, ref long queueFull, ref long oversized)
    {
        toExit += Interlocked.Read(ref _datagramsToExit);
        bytesToExit += Interlocked.Read(ref _bytesToExit);
        fromClient += Interlocked.Read(ref _datagramsFromClient);
        bytesFromClient += Interlocked.Read(ref _bytesFromClient);
        fromExit += Interlocked.Read(ref _datagramsFromExit);
        bytesFromExit += Interlocked.Read(ref _bytesFromExit);
        malformed += Interlocked.Read(ref _droppedMalformed);
        auth += Interlocked.Read(ref _droppedAuthFailed);
        replay += Interlocked.Read(ref _droppedReplay);
        wrongEndpoint += Interlocked.Read(ref _droppedWrongEndpoint);
        rate += Interlocked.Read(ref _droppedRateLimited);
        queueFull += Interlocked.Read(ref _droppedQueueFull);
        oversized += Interlocked.Read(ref _droppedOversized);
    }

    private static async Task IgnoreAsync(Task task)
    {
        try { await task.ConfigureAwait(false); } catch (Exception) { }
    }
}
