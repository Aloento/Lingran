using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.Transport;

/// <summary>
/// UDP socket carrier for one remote flow. It binds an ephemeral local endpoint and owns a
/// single serialized receive loop; callers may construct it directly for primary or extra paths.
/// </summary>
internal sealed class UdpSocketDatagramCarrier : ITransportDatagramCarrier
{
    private readonly Socket _socket;
    private readonly IPEndPoint? _remote;
    private readonly string _name;
    private readonly CancellationTokenSource _cts = new();
    private int _closed;
    private int _started;

    public UdpSocketDatagramCarrier(string name, AddressFamily family, IPEndPoint? remote, Action<Socket>? configureSocket = null)
    {
        if (family is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw new ArgumentException("UDP carrier supports IPv4 or IPv6", nameof(family));
        if (remote != null && remote.AddressFamily != family)
            throw new ArgumentException("remote endpoint family differs from the carrier family", nameof(remote));
        _name = name;
        _remote = remote;
        _socket = new Socket(family, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            configureSocket?.Invoke(_socket);
            if (family == AddressFamily.InterNetworkV6) _socket.DualMode = false;
            _socket.Bind(new IPEndPoint(family == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0));
        }
        catch
        {
            _socket.Dispose();
            throw;
        }
    }

    /// <summary>Starts the receive loop after the owner has subscribed to DatagramReceived.</summary>
    internal void Start()
    {
        ObjectDisposedException.ThrowIf(!IsOpen, this);
        if (Interlocked.Exchange(ref _started, 1) == 0) _ = ReceiveLoopAsync();
    }

    public string Name => _name;
    public bool IsOpen => Volatile.Read(ref _closed) == 0;
    public IPEndPoint LocalEndPoint => (IPEndPoint)_socket.LocalEndPoint!;
    public IPEndPoint? RemoteEndPoint => _remote;

    public event Action<ReadOnlyMemory<byte>>? DatagramReceived;
    public event Action<Exception?>? Closed;

    public ValueTask SendAsync(ReadOnlyMemory<byte> wire, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!IsOpen) throw new ObjectDisposedException(_name);
        if (_remote == null) throw new InvalidOperationException("UDP carrier has no remote endpoint to send to");
        if (wire.Length > 65507) throw new ArgumentOutOfRangeException(nameof(wire), "UDP payload exceeds 65507 bytes");
        try
        {
            _socket.SendTo(wire.Span, SocketFlags.None, _remote);
        }
        catch (ObjectDisposedException)
        {
            throw new ObjectDisposedException(_name);
        }
        catch (SocketException ex)
        {
            Close(ex);
            throw;
        }
        return ValueTask.CompletedTask;
    }

    private async Task ReceiveLoopAsync()
    {
        byte[] buffer = new byte[65535];
        EndPoint any = new IPEndPoint(_socket.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        try
        {
            while (Volatile.Read(ref _closed) == 0)
            {
                SocketReceiveFromResult result;
                try
                {
                    result = await _socket.ReceiveFromAsync(buffer, SocketFlags.None, any, _cts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) { break; }
                catch (ObjectDisposedException) { break; }
                catch (SocketException ex)
                {
                    if (Volatile.Read(ref _closed) != 0) break;
                    if (ex.SocketErrorCode is SocketError.ConnectionReset or SocketError.TimedOut or SocketError.WouldBlock) continue;
                    Close(ex);
                    return;
                }
                if (result.ReceivedBytes <= 0) continue;
                if (_remote != null && !Equals(result.RemoteEndPoint, _remote)) continue;
                byte[] received = buffer.AsSpan(0, result.ReceivedBytes).ToArray();
                Action<ReadOnlyMemory<byte>>? handler = DatagramReceived;
                if (handler == null) continue;
                try { handler(received); }
                catch (Exception ex) { Close(ex); return; }
            }
            Close(null);
        }
        finally
        {
            Close(null);
        }
    }

    private void Close(Exception? error)
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0) return;
        try { _cts.Cancel(); } catch (ObjectDisposedException) { }
        try { _socket.Dispose(); } catch (ObjectDisposedException) { }
        try { Closed?.Invoke(error); } catch { /* host close handlers cannot break carrier cleanup */ }
    }

    public ValueTask DisposeAsync()
    {
        Close(null);
        return ValueTask.CompletedTask;
    }
}
