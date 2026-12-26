using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using TsubasaSharp.Obfs;
using TsubasaSharp.Transport;

namespace TsubasaSharp.Cli;

/// <summary>
/// UDP ingress for a latest relay. One bound socket receives every client flow; each remote
/// endpoint gets a latest-transport carrier. Plain latest wires pass through unchanged while
/// PSK-obfuscated wires are detected by successfully unwrapping a valid latest packet; replies
/// use the same wrapper as that remote's most recent accepted datagram. This is the relay-side
/// per-client auto-detection, so a plain server answers both plain and --obfs clients.
/// </summary>
internal sealed class RelayUdpFront : IAsyncDisposable
{
    private sealed class InboundCarrier : ITransportDatagramCarrier, ITransportCarrierInfo
    {
        public const int ModePlain = 0;
        public const int ModeLong = 1;
        public const int ModeShort = 2;

        private readonly RelayUdpFront _front;
        private readonly IPEndPoint _remote;
        private int _closed;
        private int _mode;

        public InboundCarrier(RelayUdpFront front, IPEndPoint remote, int mode)
        {
            _front = front;
            _remote = remote;
            Volatile.Write(ref _mode, mode);
        }

        public string Name => "udp-inbound-" + _remote;
        public bool IsOpen => Volatile.Read(ref _closed) == 0 && Volatile.Read(ref _front._disposed) == 0;
        public IPEndPoint LocalEndPoint => _front.LocalEndPoint;
        public IPEndPoint? RemoteEndPoint => new(_remote.Address, _remote.Port);
        public TransportCarrierKind Kind => TransportCarrierKind.Udp;
        public event Action<ReadOnlyMemory<byte>>? DatagramReceived;
        public event Action<Exception?>? Closed;

        public int Mode => Volatile.Read(ref _mode);
        public void SetMode(int mode) => Volatile.Write(ref _mode, mode);

        public void Deliver(byte[] inner)
        {
            if (Volatile.Read(ref _closed) != 0) return;
            DatagramReceived?.Invoke(inner);
        }

        public ValueTask SendAsync(ReadOnlyMemory<byte> wire, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!IsOpen) throw new ObjectDisposedException(Name);
            if (!_front.Send(_remote, wire.Span, Mode))
                throw new ObjectDisposedException(Name);
            return ValueTask.CompletedTask;
        }

        public void Close(Exception? error)
        {
            if (Interlocked.Exchange(ref _closed, 1) != 0) return;
            _front.Remove(_remote, this);
            try { Closed?.Invoke(error); } catch { }
        }

        public ValueTask DisposeAsync()
        {
            Close(null);
            return ValueTask.CompletedTask;
        }
    }

    private readonly Socket _socket;
    private readonly IPEndPoint _local;
    private readonly UdpTransportServer _server;
    private readonly ObfsCodec _obfs;
    private readonly object _gate = new();
    private readonly Dictionary<IPEndPoint, InboundCarrier> _carriers = new();
    private readonly CancellationTokenSource _stop = new();
    private Task? _loop;
    private int _disposed;

    public RelayUdpFront(IPEndPoint listen, UdpTransportServer server, ObfsCodec obfs)
    {
        ArgumentNullException.ThrowIfNull(listen);
        ArgumentNullException.ThrowIfNull(server);
        ArgumentNullException.ThrowIfNull(obfs);
        if (listen.Address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw new ArgumentException("relay UDP listen endpoint must be IPv4 or IPv6", nameof(listen));
        _server = server;
        _obfs = obfs;
        _socket = new Socket(listen.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            _socket.Bind(listen);
        }
        catch
        {
            _socket.Dispose();
            _stop.Dispose();
            throw;
        }
        _local = (IPEndPoint)_socket.LocalEndPoint!;
    }

    public IPEndPoint LocalEndPoint => new(_local.Address, _local.Port);

    public void Start(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        cancellationToken.ThrowIfCancellationRequested();
        if (_loop is not null) throw new InvalidOperationException("relay UDP front was already started");
        _loop = Task.Run(() => ReceiveLoopAsync(_stop.Token));
    }

    private async Task ReceiveLoopAsync(CancellationToken ct)
    {
        byte[] buffer = GC.AllocateUninitializedArray<byte>(65535);
        EndPoint any = new IPEndPoint(_local.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        while (!ct.IsCancellationRequested)
        {
            SocketReceiveFromResult result;
            try
            {
                result = await _socket.ReceiveFromAsync(buffer.AsMemory(), SocketFlags.None, any, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (SocketException ex) when (ct.IsCancellationRequested || ex.SocketErrorCode is SocketError.OperationAborted or SocketError.Interrupted) { break; }
            catch (SocketException ex)
            {
                CliLog.Error("relay", $"udp ingress receive failed: {ex.Message}");
                break;
            }
            if (result.ReceivedBytes <= 0 || result.RemoteEndPoint is not IPEndPoint remote) continue;
            byte[] datagram = buffer.AsSpan(0, result.ReceivedBytes).ToArray();
            try
            {
                await HandleDatagramAsync(remote, datagram, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception ex)
            {
                if (!ct.IsCancellationRequested) CliLog.Error("relay", $"udp ingress datagram from {remote} failed: {ex.Message}");
            }
        }
    }

    private async Task HandleDatagramAsync(IPEndPoint remote, byte[] datagram, CancellationToken ct)
    {
        InboundCarrier? existing;
        lock (_gate) _carriers.TryGetValue(remote, out existing);
        byte[]? inner = Unwrap(datagram, existing?.Mode ?? InboundCarrier.ModePlain, out int mode);
        if (inner is null) return;
        InboundCarrier? carrier;
        bool created = false;
        lock (_gate)
        {
            if (!_carriers.TryGetValue(remote, out carrier))
            {
                carrier = new InboundCarrier(this, remote, mode);
                _carriers.Add(remote, carrier);
                created = true;
            }
        }
        carrier.SetMode(mode);
        if (created)
        {
            try
            {
                await _server.AcceptCarrierAsync(carrier, TransportCarrierKind.Udp).ConfigureAwait(false);
            }
            catch
            {
                carrier.Close(null);
                throw;
            }
        }
        carrier.Deliver(inner);
    }

    private byte[]? Unwrap(byte[] datagram, int previousMode, out int mode)
    {
        // A handshake init is long-Obfs wrapped. Once Cap312 is negotiated the very next
        // packet (the PQ upgrade) and all session data are short-Obfs wrapped, so an
        // obfuscated remote changes form during one session. Try the form that remote is
        // expected to use next first, then the other wrappers, and finally the bare wire.
        if (previousMode != InboundCarrier.ModePlain && TryUnwrapShort(datagram, out byte[]? shortInner))
        {
            mode = InboundCarrier.ModeShort;
            return shortInner;
        }
        if (previousMode == InboundCarrier.ModePlain && IsLatestWire(datagram))
        {
            mode = InboundCarrier.ModePlain;
            return datagram;
        }
        if (_obfs.TryUnwrap(datagram, out byte[]? longInner) && IsLatestWire(longInner))
        {
            mode = InboundCarrier.ModeLong;
            return longInner;
        }
        if (TryUnwrapShort(datagram, out byte[]? fallbackShort))
        {
            mode = InboundCarrier.ModeShort;
            return fallbackShort;
        }
        if (IsLatestWire(datagram))
        {
            mode = InboundCarrier.ModePlain;
            return datagram;
        }
        mode = previousMode;
        return null;
    }

    private bool TryUnwrapShort(byte[] datagram, out byte[]? inner)
    {
        inner = null;
        if (!_obfs.TryUnwrapShort(datagram, out byte[] decoded) || !IsLatestWire(decoded)) return false;
        inner = decoded;
        return true;
    }

    private bool IsLatestWire(ReadOnlySpan<byte> wire)
    {
        if (wire.Length < 24) return false;
        uint sid = BinaryPrimitives.ReadUInt32BigEndian(wire);
        if (sid == 0) return wire.Length >= 72 && wire.Length <= 65535;
        if (Volatile.Read(ref _disposed) != 0) return false;
        try
        {
            foreach (ServerSessionInfo session in _server.Sessions)
                if (session.SessionId == sid) return true;
        }
        catch (ObjectDisposedException) { }
        return false;
    }

    private bool Send(IPEndPoint remote, ReadOnlySpan<byte> wire, int mode)
    {
        byte[] datagram = mode switch
        {
            InboundCarrier.ModeShort => _obfs.WrapShort(wire),
            InboundCarrier.ModeLong => _obfs.Wrap(wire),
            _ => wire.ToArray(),
        };
        try
        {
            _socket.SendTo(datagram, SocketFlags.None, remote);
            return true;
        }
        catch (ObjectDisposedException) { return false; }
        catch (SocketException)
        {
            // A UDP send failure belongs to this client's path; other clients remain healthy.
            return false;
        }
    }

    private void Remove(IPEndPoint remote, InboundCarrier carrier)
    {
        lock (_gate)
        {
            if (_carriers.TryGetValue(remote, out InboundCarrier? existing) && ReferenceEquals(existing, carrier))
                _carriers.Remove(remote);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try { _stop.Cancel(); } catch (ObjectDisposedException) { }
        try { _socket.Dispose(); } catch (ObjectDisposedException) { }
        if (_loop is not null)
        {
            try { await _loop.ConfigureAwait(false); } catch (Exception) { }
        }
        List<InboundCarrier> carriers;
        lock (_gate)
        {
            carriers = new List<InboundCarrier>(_carriers.Values);
            _carriers.Clear();
        }
        foreach (InboundCarrier carrier in carriers) carrier.Close(null);
        _stop.Dispose();
    }
}
