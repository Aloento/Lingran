using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using Lingran.StreamCore;

namespace Lingran.StreamCore.Blackbox.Tests;

/// <summary>Per-session bounded inbox over one shared unconnected UDP listener socket.</summary>
internal sealed class UdpSessionTransport : IStreamCoreDatagramTransport
{
    private readonly Channel<byte[]> _inbound = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions
    {
        SingleReader = true,
        SingleWriter = false,
        AllowSynchronousContinuations = false,
    });
    private readonly CancellationTokenSource _disposeCts = new();
    private readonly Socket _sharedSocket;
    private readonly IPEndPoint _remote;
    private readonly SemaphoreSlim _sendGate;
    private int _disposed;

    public UdpSessionTransport(Socket sharedSocket, IPEndPoint remote, SemaphoreSlim sendGate)
    {
        _sharedSocket = sharedSocket;
        _remote = remote;
        _sendGate = sendGate;
    }

    public async ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken)
    {
        if (Volatile.Read(ref _disposed) != 0) throw new ObjectDisposedException(nameof(UdpSessionTransport));
        await _sendGate.WaitAsync(cancellationToken);
        try
        {
            byte[] copy = datagram.ToArray();
            await _sharedSocket.SendToAsync(copy.AsMemory(), SocketFlags.None, _remote, cancellationToken);
        }
        finally
        {
            _sendGate.Release();
        }
    }

    public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        if (Volatile.Read(ref _disposed) != 0) throw new ObjectDisposedException(nameof(UdpSessionTransport));
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _disposeCts.Token);
        try
        {
            while (await _inbound.Reader.WaitToReadAsync(linked.Token))
            {
                if (_inbound.Reader.TryRead(out byte[]? packet))
                {
                    int count = Math.Min(packet.Length, buffer.Length);
                    packet.AsSpan(0, count).CopyTo(buffer.Span);
                    return count;
                }
            }
            throw new OperationCanceledException("Transport completed.", _disposeCts.Token);
        }
        catch (ChannelClosedException)
        {
            throw new OperationCanceledException("Transport completed.", _disposeCts.Token);
        }
    }

    public void Offer(byte[] packet)
    {
        if (Volatile.Read(ref _disposed) == 0)
        {
            _inbound.Writer.TryWrite(packet);
        }
    }

    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _inbound.Writer.TryComplete();
            _disposeCts.Cancel();
        }
        return ValueTask.CompletedTask;
    }
}

/// <summary>
/// Test-side shared UDP listener: demuxes by (remote address, remote port, SessionId) parsed through the public
/// StreamCoreWire.TryParsePacketInfo API, mirroring the product shared-listener contract.
/// </summary>
internal sealed class SharedUdpDemuxListener : IAsyncDisposable
{
    private readonly Socket _socket;
    private readonly SemaphoreSlim _sendGate = new(1, 1);
    private readonly ConcurrentDictionary<RouteKey, UdpSessionTransport> _routes = new();
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _loop;
    private long _demuxDrops;

    public SharedUdpDemuxListener()
    {
        _socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        _socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        EndPoint = (IPEndPoint)_socket.LocalEndPoint!;
        _loop = Task.Run(() => ReceiveLoopAsync(_cts.Token));
    }

    public IPEndPoint EndPoint { get; }
    public long DemuxDrops => Interlocked.Read(ref _demuxDrops);

    public UdpSessionTransport Register(IPEndPoint remoteEndPoint, StreamCoreSessionId sessionId)
    {
        var transport = new UdpSessionTransport(_socket, remoteEndPoint, _sendGate);
        if (!_routes.TryAdd(new RouteKey(remoteEndPoint.Address, remoteEndPoint.Port, sessionId), transport))
        {
            throw new InvalidOperationException("Duplicate route registered.");
        }
        return transport;
    }

    private async Task ReceiveLoopAsync(CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[8192];
        EndPoint any = new IPEndPoint(IPAddress.Any, 0);
        while (!cancellationToken.IsCancellationRequested)
        {
            SocketReceiveFromResult result;
            try
            {
                result = await _socket.ReceiveFromAsync(buffer.AsMemory(), SocketFlags.None, any, cancellationToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (SocketException ex) when (ex.SocketErrorCode is SocketError.ConnectionReset or SocketError.ConnectionRefused)
            {
                // Windows reports ICMP port-unreachable from an earlier SendTo as a connection reset on this shared
                // unconnected UDP socket; it is not a listener failure. Ignore and keep receiving.
                continue;
            }
            var remote = (IPEndPoint)result.RemoteEndPoint;
            ReadOnlySpan<byte> datagram = buffer.AsSpan(0, result.ReceivedBytes);
            if (!StreamCoreWire.TryParsePacketInfo(datagram, out StreamCorePacketInfo info))
            {
                Interlocked.Increment(ref _demuxDrops);
                continue;
            }
            if (!_routes.TryGetValue(new RouteKey(remote.Address, remote.Port, info.SessionId), out UdpSessionTransport? transport))
            {
                Interlocked.Increment(ref _demuxDrops);
                continue;
            }
            transport.Offer(datagram.ToArray());
        }
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        _socket.Dispose();
        try
        {
            await _loop;
        }
        catch (OperationCanceledException)
        {
        }
        foreach (KeyValuePair<RouteKey, UdpSessionTransport> route in _routes)
        {
            await route.Value.DisposeAsync();
        }
        _sendGate.Dispose();
        _cts.Dispose();
    }

    private readonly record struct RouteKey(IPAddress Address, int Port, StreamCoreSessionId SessionId);
}
