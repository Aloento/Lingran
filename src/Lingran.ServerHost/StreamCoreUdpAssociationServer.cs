using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading.Channels;
using Lingran.Exit;

namespace Lingran.ServerHost;

/// <summary>Bounds for server-side native UDP and ICMP associations. All limits are enforced per association or per client address.</summary>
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
    long ClosedAssociations,
    long DroppedUnknownAssociation,
    long EchoRequests,
    long EchoReplies,
    long EchoTimeouts,
    int PeakQueuedDatagrams);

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
/// Owns server-side native UDP and ICMP/ICMPv6 echo associations opened through authenticated StreamCore TLS and
/// admission control sessions. Client payloads travel as native LRUD packets on the shared UDP listener and are
/// authenticated with per-association directional AES-256-GCM keys before any endpoint binding or upstream send.
/// ICMP echo requests are routed to the system ICMP connector and their replies return as encrypted LRUD datagrams.
/// </summary>
internal sealed class StreamCoreUdpAssociationServer : IAsyncDisposable
{
    private const int IcmpTagBytes = 8;
    private readonly IUdpExitAuthorizer _udpAuthorizer;
    private readonly IUdpExitConnector? _udpConnector;
    private readonly IIcmpExitAuthorizer _icmpAuthorizer;
    private readonly IIcmpExitConnector? _icmpConnector;
    private readonly TimeSpan _connectTimeout;
    private readonly StreamCoreUdpAssociationServerOptions _options;
    private readonly ConcurrentDictionary<ulong, StreamCoreUdpAssociation> _associations = new();
    private readonly object _admissionGate = new();
    private readonly Dictionary<IPAddress, int> _perIp = new();
    private long _accepted;
    private long _denied;
    private long _closed;
    private long _droppedUnknownAssociation;
    private long _closedToExit, _closedBytesToExit, _closedFromClient, _closedBytesFromClient, _closedFromExit, _closedBytesFromExit;
    private long _closedMalformed, _closedAuth, _closedReplay, _closedWrongEndpoint, _closedRate, _closedQueueFull, _closedOversized;
    private long _closedEchoRequests, _closedEchoReplies, _closedEchoTimeouts;
    private int _closedPeakQueued;
    private int _disposed;

    internal StreamCoreUdpAssociationServer(
        IUdpExitAuthorizer authorizer,
        IUdpExitConnector? connector,
        TimeSpan connectTimeout,
        StreamCoreUdpAssociationServerOptions? options = null)
        : this(authorizer, connector, DenyAllIcmpExitAuthorizer.Instance, null, connectTimeout, options)
    {
    }

    internal StreamCoreUdpAssociationServer(
        IUdpExitAuthorizer udpAuthorizer,
        IUdpExitConnector? udpConnector,
        IIcmpExitAuthorizer icmpAuthorizer,
        IIcmpExitConnector? icmpConnector,
        TimeSpan connectTimeout,
        StreamCoreUdpAssociationServerOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(udpAuthorizer);
        ArgumentNullException.ThrowIfNull(icmpAuthorizer);
        _udpAuthorizer = udpAuthorizer;
        _udpConnector = udpConnector;
        _icmpAuthorizer = icmpAuthorizer;
        _icmpConnector = icmpConnector;
        _connectTimeout = connectTimeout;
        _options = options ?? new StreamCoreUdpAssociationServerOptions();
        _options.Validate();
    }

    internal int ActiveAssociations => _associations.Count;

    internal ValueTask<StreamCoreUdpOpenResult> OpenAsync(
        uint flowId, UdpExitRequest request, IPAddress clientAddress, CancellationToken cancellationToken)
        => OpenAssociationAsync(flowId, request, null, clientAddress, cancellationToken);

    internal ValueTask<StreamCoreUdpOpenResult> OpenIcmpAsync(
        uint flowId, IcmpExitRequest request, IPAddress clientAddress, CancellationToken cancellationToken)
        => OpenAssociationAsync(flowId, null, request, clientAddress, cancellationToken);

    private async ValueTask<StreamCoreUdpOpenResult> OpenAssociationAsync(
        uint flowId, UdpExitRequest? udpRequest, IcmpExitRequest? icmpRequest, IPAddress clientAddress, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        bool allowed;
        try
        {
            allowed = icmpRequest is not null
                ? await _icmpAuthorizer.AuthorizeAsync(new IcmpExitAuthorizationContext(flowId, icmpRequest), cancellationToken).ConfigureAwait(false)
                : await _udpAuthorizer.AuthorizeAsync(new UdpExitAuthorizationContext(flowId, udpRequest!), cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            allowed = false;
        }
        if (!allowed || (icmpRequest is not null ? _icmpConnector is null : _udpConnector is null))
        {
            Interlocked.Increment(ref _denied);
            return new StreamCoreUdpOpenResult(UdpExitStatus.Denied, null, null);
        }

        IUdpExitConnection? udpConnection = null;
        IIcmpExitConnection? icmpConnection = null;
        UdpExitStatus status = UdpExitStatus.ConnectFailed;
        try
        {
            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            connectCts.CancelAfter(_connectTimeout);
            if (icmpRequest is not null)
            {
                icmpConnection = await _icmpConnector!.ConnectAsync(icmpRequest, connectCts.Token).ConfigureAwait(false);
                status = icmpConnection is null ? UdpExitStatus.ConnectFailed : UdpExitStatus.Success;
            }
            else
            {
                udpConnection = await _udpConnector!.ConnectAsync(udpRequest!, connectCts.Token).ConfigureAwait(false);
                status = udpConnection is null ? UdpExitStatus.ConnectFailed : UdpExitStatus.Success;
            }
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
        if (status != UdpExitStatus.Success || (udpConnection is null && icmpConnection is null))
        {
            await DisposeQuietlyAsync(udpConnection, icmpConnection).ConfigureAwait(false);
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
                    var association = new StreamCoreUdpAssociation(this, id, udpConnection, icmpConnection, c2s, s2c, clientAddress, _options);
                    handle = new StreamCoreUdpAssociationHandle(id, c2s, s2c, this) { Association = association };
                    udpConnection = null;
                    icmpConnection = null;
                    _associations[id] = association;
                    _perIp[clientAddress] = perIp + 1;
                }
            }
        }
        if (handle is null)
        {
            await DisposeQuietlyAsync(udpConnection, icmpConnection).ConfigureAwait(false);
            if (status == UdpExitStatus.LimitExceeded) Interlocked.Increment(ref _denied);
            return new StreamCoreUdpOpenResult(status, null, null);
        }
        Interlocked.Increment(ref _accepted);
        return new StreamCoreUdpOpenResult(UdpExitStatus.Success, handle, handle.Association);
    }

    private static async ValueTask DisposeQuietlyAsync(IUdpExitConnection? udp, IIcmpExitConnection? icmp)
    {
        if (udp is not null)
        {
            try { await udp.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
        if (icmp is not null)
        {
            try { await icmp.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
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
        {
            Interlocked.Increment(ref _droppedUnknownAssociation);
            return;
        }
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
            long echoRequests = 0, echoReplies = 0, echoTimeouts = 0;
            int peakQueued = 0;
            association.AddStats(ref toExit, ref bytesToExit, ref fromClient, ref bytesFromClient, ref fromExit, ref bytesFromExit,
                ref malformed, ref auth, ref replay, ref wrongEndpoint, ref rate, ref queueFull, ref oversized,
                ref echoRequests, ref echoReplies, ref echoTimeouts, ref peakQueued);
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
            Interlocked.Add(ref _closedEchoRequests, echoRequests);
            Interlocked.Add(ref _closedEchoReplies, echoReplies);
            Interlocked.Add(ref _closedEchoTimeouts, echoTimeouts);
            UpdatePeakQueued(ref _closedPeakQueued, peakQueued);
            Interlocked.Increment(ref _closed);
        }
    }

    private static void UpdatePeakQueued(ref int peakField, int candidate)
    {
        int current = Volatile.Read(ref peakField);
        while (candidate > current)
        {
            int previous = Interlocked.CompareExchange(ref peakField, candidate, current);
            if (previous == current) return;
            current = previous;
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
        long echoRequests = Interlocked.Read(ref _closedEchoRequests);
        long echoReplies = Interlocked.Read(ref _closedEchoReplies);
        long echoTimeouts = Interlocked.Read(ref _closedEchoTimeouts);
        int peakQueued = Volatile.Read(ref _closedPeakQueued);
        foreach (StreamCoreUdpAssociation association in _associations.Values)
        {
            long activeEchoRequests = 0, activeEchoReplies = 0, activeEchoTimeouts = 0;
            int activePeak = 0;
            association.AddStats(ref toExit, ref bytesToExit, ref fromClient, ref bytesFromClient, ref fromExit, ref bytesFromExit,
                ref malformed, ref auth, ref replay, ref wrongEndpoint, ref rate, ref queueFull, ref oversized,
                ref activeEchoRequests, ref activeEchoReplies, ref activeEchoTimeouts, ref activePeak);
            echoRequests += activeEchoRequests;
            echoReplies += activeEchoReplies;
            echoTimeouts += activeEchoTimeouts;
            if (activePeak > peakQueued) peakQueued = activePeak;
        }
        return new StreamCoreUdpAssociationStats(
            _associations.Count, Interlocked.Read(ref _accepted), Interlocked.Read(ref _denied),
            toExit, bytesToExit, fromClient, bytesFromClient, fromExit, bytesFromExit,
            malformed, auth, replay, wrongEndpoint, rate, queueFull, oversized, Interlocked.Read(ref _closed),
            Interlocked.Read(ref _droppedUnknownAssociation), echoRequests, echoReplies, echoTimeouts, peakQueued);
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
    private const int IcmpTagBytes = 8;
    private readonly StreamCoreUdpAssociationServer _owner;
    private readonly IUdpExitConnection? _udpConnection;
    private readonly IIcmpExitConnection? _icmpConnection;
    private readonly UdpAssociationCipher _cipher;
    private readonly StreamCoreUdpAssociationServerOptions _options;
    private readonly Channel<PooledPayload> _inbound;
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
    private int _queued;
    private int _peakQueued;
    private Task? _pumps;
    private long _datagramsFromClient, _bytesFromClient, _datagramsToExit, _bytesToExit, _datagramsFromExit, _bytesFromExit;
    private long _droppedMalformed, _droppedAuthFailed, _droppedReplay, _droppedWrongEndpoint, _droppedRateLimited, _droppedQueueFull, _droppedOversized;
    private long _echoRequests, _echoReplies, _echoTimeouts;

    private readonly struct PooledPayload
    {
        internal PooledPayload(byte[] buffer, int length) { Buffer = buffer; Length = length; }
        internal byte[] Buffer { get; }
        internal int Length { get; }
    }

    internal StreamCoreUdpAssociation(
        StreamCoreUdpAssociationServer owner,
        ulong id,
        IUdpExitConnection? udpConnection,
        IIcmpExitConnection? icmpConnection,
        byte[] clientToServerKey,
        byte[] serverToClientKey,
        IPAddress clientAddress,
        StreamCoreUdpAssociationServerOptions options)
    {
        _owner = owner;
        Id = id;
        ClientAddress = clientAddress;
        _udpConnection = udpConnection;
        _icmpConnection = icmpConnection;
        _cipher = new UdpAssociationCipher(serverToClientKey, clientToServerKey);
        _options = options;
        _inbound = Channel.CreateBounded<PooledPayload>(new BoundedChannelOptions(options.MaxQueuedDatagrams)
        {
            SingleReader = true,
            SingleWriter = false,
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
                Task outbound = _udpConnection is not null ? RunOutboundAsync(linked.Token) : WaitForCancellationAsync(linked.Token);
                Task watchdog = RunWatchdogAsync(linked.Token);
                await Task.WhenAny(inbound, outbound, watchdog).ConfigureAwait(false);
                try { linked.Cancel(); } catch (ObjectDisposedException) { }
                await IgnoreAsync(inbound).ConfigureAwait(false);
                await IgnoreAsync(outbound).ConfigureAwait(false);
                await IgnoreAsync(watchdog).ConfigureAwait(false);
            }
            finally
            {
                Interlocked.Exchange(ref _closed, 1);
                RequestStop();
                if (Interlocked.Exchange(ref _cleanupStarted, 1) == 0)
                {
                    try { await DisposeConnectionAsync().ConfigureAwait(false); } catch (Exception) { }
                    _cipher.Dispose();
                    _owner.OnAssociationClosed(this);
                    _completion.TrySetResult();
                }
                linked.Dispose();
            }
        });
    }

    private async ValueTask DisposeConnectionAsync()
    {
        if (_udpConnection is not null)
        {
            try { await _udpConnection.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
        if (_icmpConnection is not null)
        {
            try { await _icmpConnection.DisposeAsync().ConfigureAwait(false); } catch (Exception) { }
        }
    }

    private static async Task WaitForCancellationAsync(CancellationToken cancellationToken)
    {
        try { await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false); }
        catch (OperationCanceledException) { }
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
        if (datagram.Length < UdpAssociationProtocol.DatagramHeaderLength
            || !UdpAssociationProtocol.HasDatagramMagic(datagram)
            || datagram[4] != (byte)UdpDatagramDirection.ClientToServer)
        {
            Interlocked.Increment(ref _droppedMalformed);
            return;
        }
        int declared = BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(UdpAssociationProtocol.DatagramHeaderLength - 2, 2));
        byte[] plaintext = ArrayPool<byte>.Shared.Rent(Math.Max(1, declared));
        bool opened;
        ulong id = 0;
        ulong counter = 0;
        int length = 0;
        UdpAssociationProtocolError error;
        try
        {
            opened = _cipher.TryDecrypt(datagram, UdpDatagramDirection.ClientToServer, plaintext,
                out id, out counter, out length, out error);
        }
        catch (ObjectDisposedException)
        {
            ArrayPool<byte>.Shared.Return(plaintext);
            return;
        }
        if (!opened)
        {
            if (error is UdpAssociationProtocolError.AuthenticationFailed or UdpAssociationProtocolError.InvalidAssociation or UdpAssociationProtocolError.InvalidKind)
                Interlocked.Increment(ref _droppedAuthFailed);
            else if (error == UdpAssociationProtocolError.Oversized)
                Interlocked.Increment(ref _droppedOversized);
            else
                Interlocked.Increment(ref _droppedMalformed);
            ArrayPool<byte>.Shared.Return(plaintext);
            return;
        }
        if (id != Id)
        {
            Interlocked.Increment(ref _droppedAuthFailed);
            ArrayPool<byte>.Shared.Return(plaintext);
            return;
        }
        if (_icmpConnection is not null && length < IcmpTagBytes)
        {
            Interlocked.Increment(ref _droppedMalformed);
            ArrayPool<byte>.Shared.Return(plaintext);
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
                ArrayPool<byte>.Shared.Return(plaintext);
                return;
            }
        }
        if (!_replay.TryAccept(counter))
        {
            Interlocked.Increment(ref _droppedReplay);
            ArrayPool<byte>.Shared.Return(plaintext);
            return;
        }
        if (!AllowPacket())
        {
            Interlocked.Increment(ref _droppedRateLimited);
            ArrayPool<byte>.Shared.Return(plaintext);
            return;
        }
        int depth = Interlocked.Increment(ref _queued);
        UpdatePeak(ref _peakQueued, depth);
        if (!_inbound.Writer.TryWrite(new PooledPayload(plaintext, length)))
        {
            Interlocked.Decrement(ref _queued);
            Interlocked.Increment(ref _droppedQueueFull);
            ArrayPool<byte>.Shared.Return(plaintext);
            return;
        }
        Volatile.Write(ref _lastActivityTicks, Stopwatch.GetTimestamp());
        Interlocked.Increment(ref _datagramsFromClient);
        Interlocked.Add(ref _bytesFromClient, _icmpConnection is not null ? length - IcmpTagBytes : length);
    }

    private static void UpdatePeak(ref int peakField, int candidate)
    {
        int current = Volatile.Read(ref peakField);
        while (candidate > current)
        {
            int previous = Interlocked.CompareExchange(ref peakField, candidate, current);
            if (previous == current) return;
            current = previous;
        }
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
                while (_inbound.Reader.TryRead(out PooledPayload item))
                {
                    Interlocked.Decrement(ref _queued);
                    byte[] buffer = item.Buffer;
                    try
                    {
                        if (_udpConnection is not null)
                        {
                            await _udpConnection.SendAsync(new ReadOnlyMemory<byte>(buffer, 0, item.Length), cancellationToken).ConfigureAwait(false);
                            Volatile.Write(ref _lastActivityTicks, Stopwatch.GetTimestamp());
                            Interlocked.Increment(ref _datagramsToExit);
                            Interlocked.Add(ref _bytesToExit, item.Length);
                        }
                        else
                        {
                            await HandleIcmpRequestAsync(item, cancellationToken).ConfigureAwait(false);
                        }
                    }
                    finally
                    {
                        ArrayPool<byte>.Shared.Return(buffer);
                    }
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        catch (Exception)
        {
        }
        finally
        {
            while (_inbound.Reader.TryRead(out PooledPayload rest))
            {
                Interlocked.Decrement(ref _queued);
                ArrayPool<byte>.Shared.Return(rest.Buffer);
            }
        }
    }

    private async Task HandleIcmpRequestAsync(PooledPayload item, CancellationToken cancellationToken)
    {
        IIcmpExitConnection connection = _icmpConnection!;
        int echoLength = item.Length - IcmpTagBytes;
        ulong tag = BinaryPrimitives.ReadUInt64BigEndian(item.Buffer.AsSpan(0, IcmpTagBytes));
        Interlocked.Increment(ref _echoRequests);
        Interlocked.Increment(ref _datagramsToExit);
        Interlocked.Add(ref _bytesToExit, echoLength);
        IcmpEchoReply reply = await connection.EchoAsync(
            new ReadOnlyMemory<byte>(item.Buffer, IcmpTagBytes, echoLength), cancellationToken).ConfigureAwait(false);
        if (!reply.Received)
        {
            Interlocked.Increment(ref _echoTimeouts);
            return;
        }
        int replyLength = reply.Payload.Length;
        if (replyLength > UdpAssociationProtocol.MaxPlaintextPayloadBytes - IcmpTagBytes)
        {
            Interlocked.Increment(ref _droppedOversized);
            return;
        }
        Interlocked.Increment(ref _echoReplies);
        int plainLength = IcmpTagBytes + replyLength;
        byte[] plain = ArrayPool<byte>.Shared.Rent(Math.Max(1, plainLength));
        byte[] packet = ArrayPool<byte>.Shared.Rent(
            UdpAssociationProtocol.DatagramHeaderLength + plainLength + UdpAssociationProtocol.AuthenticationTagBytes);
        try
        {
            BinaryPrimitives.WriteUInt64BigEndian(plain.AsSpan(0, IcmpTagBytes), tag);
            reply.Payload.Span.CopyTo(plain.AsSpan(IcmpTagBytes));
            Func<IPEndPoint, ReadOnlyMemory<byte>, CancellationToken, ValueTask>? send;
            IPEndPoint? clientEndpoint;
            lock (_endpointGate)
            {
                send = _sendAsync;
                clientEndpoint = _clientEndpoint;
            }
            if (send is null || clientEndpoint is null) return;
            ulong counter = ++_outboundCounter;
            int wireLength = _cipher.Encrypt(packet, Id, UdpDatagramDirection.ServerToClient, counter, plain.AsSpan(0, plainLength));
            await send(clientEndpoint, new ReadOnlyMemory<byte>(packet, 0, wireLength), cancellationToken).ConfigureAwait(false);
            Volatile.Write(ref _lastActivityTicks, Stopwatch.GetTimestamp());
            Interlocked.Increment(ref _datagramsFromExit);
            Interlocked.Add(ref _bytesFromExit, replyLength);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(plain);
            ArrayPool<byte>.Shared.Return(packet);
        }
    }

    private async Task RunOutboundAsync(CancellationToken cancellationToken)
    {
        IPEndPoint? clientEndpoint;
        while ((clientEndpoint = Volatile.Read(ref _clientEndpoint)) is null)
            await Task.Delay(5, cancellationToken).ConfigureAwait(false);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(UdpAssociationProtocol.MaxPlaintextPayloadBytes);
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                UdpExitReceiveResult result;
                try
                {
                    result = await _udpConnection!.ReceiveAsync(
                        buffer.AsMemory(0, UdpAssociationProtocol.MaxPlaintextPayloadBytes), cancellationToken).ConfigureAwait(false);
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
                byte[] packet = ArrayPool<byte>.Shared.Rent(
                    UdpAssociationProtocol.DatagramHeaderLength + result.Length + UdpAssociationProtocol.AuthenticationTagBytes);
                try
                {
                    ulong counter = ++_outboundCounter;
                    int wireLength = _cipher.Encrypt(
                        packet, Id, UdpDatagramDirection.ServerToClient, counter, new ReadOnlySpan<byte>(buffer, 0, result.Length));
                    try
                    {
                        await send(clientEndpoint, new ReadOnlyMemory<byte>(packet, 0, wireLength), cancellationToken).ConfigureAwait(false);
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
                finally
                {
                    ArrayPool<byte>.Shared.Return(packet);
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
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
            await DisposeConnectionAsync().ConfigureAwait(false);
            Task? pumps = Volatile.Read(ref _pumps);
            if (pumps is not null)
            {
                try { await pumps.ConfigureAwait(false); } catch (Exception) { }
            }
            _cipher.Dispose();
            _owner.OnAssociationClosed(this);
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
        ref long wrongEndpoint, ref long rate, ref long queueFull, ref long oversized,
        ref long echoRequests, ref long echoReplies, ref long echoTimeouts, ref int peakQueued)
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
        echoRequests += Interlocked.Read(ref _echoRequests);
        echoReplies += Interlocked.Read(ref _echoReplies);
        echoTimeouts += Interlocked.Read(ref _echoTimeouts);
        int peak = Volatile.Read(ref _peakQueued);
        if (peak > peakQueued) peakQueued = peak;
    }

    private static async Task IgnoreAsync(Task task)
    {
        try { await task.ConfigureAwait(false); } catch (Exception) { }
    }
}
