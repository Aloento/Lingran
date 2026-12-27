using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.Transport;

/// <summary>
/// UDP socket carrier for one remote flow. It binds an ephemeral local endpoint and owns a
/// single serialized receive loop on its own thread; callers may construct it directly for
/// primary or extra paths.
/// </summary>
internal sealed class UdpSocketDatagramCarrier : ITransportDatagramCarrier, ITransportCarrierInfo
{
    private readonly Socket _socket;
    private readonly IPEndPoint? _remote;
    private readonly string _name;
    private int _closed;
    private int _started;
    private BlockingDatagramPump? _pump;

    public UdpSocketDatagramCarrier(string name, AddressFamily family, IPEndPoint? remote, Action<Socket>? configureSocket = null)
    {
        if (family is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw new ArgumentException("UDP carrier supports IPv4 or IPv6", nameof(family));
        if (remote != null && remote.AddressFamily != family)
            throw new ArgumentException("remote endpoint family differs from the carrier family", nameof(family));
        _name = name;
        _remote = remote;
        _socket = new Socket(family, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            UdpDatagramOptions.TryEnableDontFragment(_socket);
            if (family == AddressFamily.InterNetworkV6) _socket.DualMode = true;
            configureSocket?.Invoke(_socket);
            _socket.Bind(new IPEndPoint(family == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0));
        }
        catch
        {
            _socket.Dispose();
            throw;
        }
    }

    /// <summary>Starts the receive thread after the owner has subscribed to DatagramReceived.</summary>
    internal void Start()
    {
        ObjectDisposedException.ThrowIf(!IsOpen, this);
        if (Interlocked.Exchange(ref _started, 1) != 0) return;
        _socket.ReceiveTimeout = 250;
        var pump = new BlockingDatagramPump("udp-" + _name, ReceiveOnce, OnDatagram, 0, null, OnPumpFault);
        _pump = pump;
        pump.Start();
    }

    public string Name => _name;
    public bool IsOpen => Volatile.Read(ref _closed) == 0;
    public IPEndPoint LocalEndPoint => (IPEndPoint)_socket.LocalEndPoint!;
    public IPEndPoint? RemoteEndPoint => _remote;
    TransportCarrierKind ITransportCarrierInfo.Kind => TransportCarrierKind.Udp;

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

    /// <summary>
    /// Synchronous best-effort send used by the session loops for UDP paths: the datagram pays no
    /// channel hand-off or thread-pool wake. A socket failure retires the carrier on the thread pool
    /// and the caller keeps its lock.
    /// </summary>
    internal bool TrySend(ReadOnlyMemory<byte> wire) => TrySend(wire.Span);

    /// <summary>Sends one wire datagram synchronously from a borrowed buffer; nothing is retained after the call.</summary>
    internal bool TrySend(ReadOnlySpan<byte> wire)
    {
        if (Volatile.Read(ref _closed) != 0) return false;
        IPEndPoint? remote = _remote;
        if (remote == null) return false;
        try
        {
            _socket.SendTo(wire, SocketFlags.None, remote);
            return true;
        }
        catch (ObjectDisposedException) { return false; }
        catch (SocketException ex)
        {
            ThreadPool.UnsafeQueueUserWorkItem(static state => state.Carrier.Close(state.Error), (Carrier: this, Error: ex), preferLocal: false);
            return false;
        }
    }

    private int ReceiveOnce(Span<byte> buffer, out EndPoint remote)
    {
        EndPoint endpoint = new IPEndPoint(_socket.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        int received = _socket.ReceiveFrom(buffer, SocketFlags.None, ref endpoint);
        remote = endpoint;
        return received;
    }

    private void OnDatagram(ReadOnlySpan<byte> datagram, EndPoint remote)
    {
        if (Volatile.Read(ref _closed) != 0) return;
        if (_remote != null && !Equals(remote, _remote)) return;
        Action<ReadOnlyMemory<byte>>? handler = DatagramReceived;
        if (handler == null) return;
        byte[] received = datagram.ToArray();
        try { handler(received); }
        catch (Exception ex) { Close(ex); }
    }

    private void OnPumpFault(Exception ex) => Close(ex);

    private void Close(Exception? error)
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0) return;
        _pump?.Stop();
        try { _socket.Dispose(); } catch (ObjectDisposedException) { }
        try { Closed?.Invoke(error); } catch { /* host close handlers cannot break carrier cleanup */ }
    }

    public ValueTask DisposeAsync()
    {
        Close(null);
        _pump?.Dispose();
        return ValueTask.CompletedTask;
    }
}
