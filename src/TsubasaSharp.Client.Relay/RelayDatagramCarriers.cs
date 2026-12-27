using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using TsubasaSharp.Obfs;
using TsubasaSharp.Look;
using TsubasaSharp.FakeTcp;
using TsubasaSharp.Transport;

namespace TsubasaSharp.Client.Relay;

/// <summary>
/// Latest-transport carrier around one UDP socket. The relay client uses it only when an outer
/// obfuscation layer must wrap the carrier; plain clients keep the transport's own UDP carrier.
/// Received datagrams are copied before delivery and the socket receive loop is already waiting
/// when the transport subscribes, because the transport sends its first handshake only from StartAsync.
/// </summary>
internal sealed class RelayUdpSocketCarrier : ITransportDatagramCarrier, ITransportCarrierInfo
{
    private readonly Socket _socket;
    private readonly IPEndPoint? _remote;
    private readonly string _name;
    private readonly EndPoint _any;
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _receiveTask;
    private int _closed;

    public RelayUdpSocketCarrier(string name, AddressFamily family, IPEndPoint? remote)
    {
        if (family is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            throw new ArgumentException("UDP carrier supports IPv4 or IPv6", nameof(family));
        if (remote is not null && remote.AddressFamily != family)
            throw new ArgumentException("remote endpoint family differs from the carrier family", nameof(family));
        _name = name;
        _remote = remote;
        _any = new IPEndPoint(family == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        _socket = new Socket(family, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            if (family == AddressFamily.InterNetworkV6) _socket.DualMode = false;
            _socket.Bind(_any);
        }
        catch
        {
            _socket.Dispose();
            _stop.Dispose();
            throw;
        }
        LocalEndPoint = (IPEndPoint)_socket.LocalEndPoint!;
        _receiveTask = Task.Run(ReceiveLoopAsync);
    }

    public string Name => _name;
    public bool IsOpen => Volatile.Read(ref _closed) == 0;
    public IPEndPoint LocalEndPoint { get; }
    public IPEndPoint? RemoteEndPoint => _remote is null ? null : new IPEndPoint(_remote.Address, _remote.Port);
    public TransportCarrierKind Kind => TransportCarrierKind.Udp;
    public event Action<ReadOnlyMemory<byte>>? DatagramReceived;
    public event Action<Exception?>? Closed;

    public ValueTask SendAsync(ReadOnlyMemory<byte> wire, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!IsOpen) throw new ObjectDisposedException(_name);
        if (_remote is null) throw new InvalidOperationException("UDP carrier has no remote endpoint to send to");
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
        byte[] buffer = GC.AllocateUninitializedArray<byte>(65535);
        while (Volatile.Read(ref _closed) == 0)
        {
            SocketReceiveFromResult result;
            try
            {
                result = await _socket.ReceiveFromAsync(buffer.AsMemory(), SocketFlags.None, _any, _stop.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException ex) when (Volatile.Read(ref _closed) != 0 || ex.SocketErrorCode is SocketError.OperationAborted or SocketError.Interrupted)
            {
                break;
            }
            catch (SocketException ex)
            {
                Close(ex);
                break;
            }
            if (result.ReceivedBytes <= 0) continue;
            if (_remote is not null && !_remote.Equals(result.RemoteEndPoint)) continue;
            byte[] datagram = buffer.AsSpan(0, result.ReceivedBytes).ToArray();
            try
            {
                DatagramReceived?.Invoke(datagram);
            }
            catch (Exception ex)
            {
                Close(ex);
                break;
            }
        }
    }

    private void Close(Exception? error)
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0) return;
        try { _stop.Cancel(); } catch (ObjectDisposedException) { }
        try { _socket.Dispose(); } catch (ObjectDisposedException) { }
        try { Closed?.Invoke(error); } catch { /* host close handlers cannot break carrier cleanup */ }
    }

    public async ValueTask DisposeAsync()
    {
        Close(null);
        try { await _receiveTask.ConfigureAwait(false); } catch (Exception) { }
        _stop.Dispose();
    }
}

/// <summary>
/// QUIC look session data around the raw UDP carrier that completed the look handshake. Outgoing
/// latest packets get the client short-header look shaper (epoch header plus eight-byte connection
/// ID); incoming look packets are unmasked and their connection ID validated before Transport sees
/// them. Handshake datagrams never pass through this decorator. The inner carrier is owned.
/// </summary>
internal sealed class LookDatagramCarrier : ITransportDatagramCarrier, ITransportCarrierInfo
{
    private readonly ITransportDatagramCarrier _inner;
    private readonly QuicLookDataShaper _shaper;
    private int _closed;

    public LookDatagramCarrier(ITransportDatagramCarrier inner, QuicLookDataShaper shaper)
    {
        ArgumentNullException.ThrowIfNull(inner);
        ArgumentNullException.ThrowIfNull(shaper);
        _inner = inner;
        _shaper = shaper;
        _inner.DatagramReceived += OnInnerDatagram;
        _inner.Closed += OnInnerClosed;
    }

    public string Name => "look-" + _inner.Name;
    public bool IsOpen => Volatile.Read(ref _closed) == 0 && _inner.IsOpen;
    public IPEndPoint LocalEndPoint => _inner is ITransportCarrierInfo info ? info.LocalEndPoint : new IPEndPoint(IPAddress.Any, 0);
    public IPEndPoint? RemoteEndPoint => _inner is ITransportCarrierInfo info ? info.RemoteEndPoint : null;
    public TransportCarrierKind Kind => _inner is ITransportCarrierInfo info ? info.Kind : TransportCarrierKind.Other;
    public event Action<ReadOnlyMemory<byte>>? DatagramReceived;
    public event Action<Exception?>? Closed;

    public ValueTask SendAsync(ReadOnlyMemory<byte> wire, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!IsOpen) throw new ObjectDisposedException(Name);
        byte[] shaped = _shaper.Wrap(wire.Span);
        return _inner.SendAsync(shaped, cancellationToken);
    }

    private void OnInnerDatagram(ReadOnlyMemory<byte> datagram)
    {
        if (Volatile.Read(ref _closed) != 0) return;
        if (!_shaper.TryUnwrap(datagram.Span, out byte[] inner) || inner.Length == 0) return;
        DatagramReceived?.Invoke(inner);
    }

    private void OnInnerClosed(Exception? error)
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0) return;
        try { Closed?.Invoke(error); } catch { }
    }

    public async ValueTask DisposeAsync()
    {
        _inner.DatagramReceived -= OnInnerDatagram;
        _inner.Closed -= OnInnerClosed;
        Interlocked.Exchange(ref _closed, 1);
        await _inner.DisposeAsync().ConfigureAwait(false);
    }
}

/// <summary>
/// TLS application-data record layer around an established fake-TCP look flow. Each latest
/// transport packet is one masked TLS record; inbound records are unmasked and validated as a
/// single complete record before the transport sees the inner packet. The inner carrier is
/// owned and the record shaper is keyed only by the PSK and negotiated short-header size.
/// </summary>
internal sealed class TlsRecordDatagramCarrier : ITransportDatagramCarrier, ITransportCarrierInfo
{
    private readonly ITransportDatagramCarrier _inner;
    private readonly TlsLookRecordShaper _shaper;
    private int _closed;

    public TlsRecordDatagramCarrier(ITransportDatagramCarrier inner, TlsLookRecordShaper shaper)
    {
        ArgumentNullException.ThrowIfNull(inner);
        ArgumentNullException.ThrowIfNull(shaper);
        _inner = inner;
        _shaper = shaper;
        _inner.DatagramReceived += OnInnerDatagram;
        _inner.Closed += OnInnerClosed;
    }

    public string Name => "tls-look-" + _inner.Name;
    public bool IsOpen => Volatile.Read(ref _closed) == 0 && _inner.IsOpen;
    public IPEndPoint LocalEndPoint => _inner is ITransportCarrierInfo info ? info.LocalEndPoint : new IPEndPoint(IPAddress.Any, 0);
    public IPEndPoint? RemoteEndPoint => _inner is ITransportCarrierInfo info ? info.RemoteEndPoint : null;
    public TransportCarrierKind Kind => _inner is ITransportCarrierInfo info ? info.Kind : TransportCarrierKind.Other;
    public event Action<ReadOnlyMemory<byte>>? DatagramReceived;
    public event Action<Exception?>? Closed;

    public ValueTask SendAsync(ReadOnlyMemory<byte> wire, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!IsOpen) throw new ObjectDisposedException(Name);
        return _inner.SendAsync(_shaper.Wrap(wire.Span), cancellationToken);
    }

    private void OnInnerDatagram(ReadOnlyMemory<byte> datagram)
    {
        if (Volatile.Read(ref _closed) != 0) return;
        if (!_shaper.TryUnwrap(datagram.Span, out byte[]? packet) || packet is null || packet.Length == 0) return;
        DatagramReceived?.Invoke(packet);
    }

    private void OnInnerClosed(Exception? error)
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0) return;
        try { Closed?.Invoke(error); } catch { }
    }

    public async ValueTask DisposeAsync()
    {
        _inner.DatagramReceived -= OnInnerDatagram;
        _inner.Closed -= OnInnerClosed;
        Interlocked.Exchange(ref _closed, 1);
        await _inner.DisposeAsync().ConfigureAwait(false);
    }
}

/// <summary>
/// Outer obfuscation as a latest-transport carrier decorator. Every wire datagram sent to the
/// peer is wrapped with <see cref="ObfsCodec"/> and every received datagram is unwrapped before
/// the transport sees it. The inner carrier is owned; the caller-owned codec is never disposed here.
/// Invalid wrapper lengths or an invalid inner datagram are dropped without raising a transport fault.
/// </summary>
internal sealed class ObfsDatagramCarrier : ITransportDatagramCarrier, ITransportCarrierInfo
{
    private readonly ITransportDatagramCarrier _inner;
    private readonly ObfsCodec _obfs;
    private int _closed;
    private int _shortHeaders;

    public ObfsDatagramCarrier(ITransportDatagramCarrier inner, ObfsCodec obfs)
    {
        ArgumentNullException.ThrowIfNull(inner);
        ArgumentNullException.ThrowIfNull(obfs);
        _inner = inner;
        _obfs = obfs;
        _inner.DatagramReceived += OnInnerDatagram;
        _inner.Closed += OnInnerClosed;
    }

    public string Name => "obfs-" + _inner.Name;
    public bool IsOpen => Volatile.Read(ref _closed) == 0 && _inner.IsOpen;
    public IPEndPoint LocalEndPoint => _inner is ITransportCarrierInfo info ? info.LocalEndPoint : new IPEndPoint(IPAddress.Any, 0);
    public IPEndPoint? RemoteEndPoint => _inner is ITransportCarrierInfo info ? info.RemoteEndPoint : null;
    public TransportCarrierKind Kind => _inner is ITransportCarrierInfo info ? info.Kind : TransportCarrierKind.Other;
    public event Action<ReadOnlyMemory<byte>>? DatagramReceived;
    public event Action<Exception?>? Closed;

    public ValueTask SendAsync(ReadOnlyMemory<byte> wire, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!IsOpen) throw new ObjectDisposedException(Name);
        // Before the handshake, and for its init/response, the header is the long wire form
        // and must be long-wrapped. Cap312 makes every later session packet (including the
        // PQ upgrade immediately after the hello response) use a short header: wrap only its
        // eight-byte header and leave the ciphertext and AEAD tag untouched, like upstream.
        bool shortHeader = wire.Length >= 24 && BinaryPrimitives.ReadUInt32BigEndian(wire.Span) != 0;
        if (shortHeader) Volatile.Write(ref _shortHeaders, 1);
        ObfsPrefixStyle style = ObfsCodec.ResolveForWire(_obfs.PrefixStyle, Kind == TransportCarrierKind.FakeTcp);
        byte[] wrapped = shortHeader ? _obfs.WrapShort(wire.Span, style) : _obfs.Wrap(wire.Span, style);
        return _inner.SendAsync(wrapped, cancellationToken);
    }

    private void OnInnerDatagram(ReadOnlyMemory<byte> datagram)
    {
        if (Volatile.Read(ref _closed) != 0) return;
        byte[] payload;
        try
        {
            bool unwrapped = Volatile.Read(ref _shortHeaders) != 0
                ? _obfs.TryUnwrapShort(datagram.Span, out byte[] plaintext)
                : _obfs.TryUnwrap(datagram.Span, out plaintext);
            if (!unwrapped) return;
            payload = plaintext;
        }
        catch (ObjectDisposedException)
        {
            return;
        }
        if (payload.Length == 0) return;
        DatagramReceived?.Invoke(payload);
    }

    private void OnInnerClosed(Exception? error)
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0) return;
        try { Closed?.Invoke(error); } catch { }
    }

    public async ValueTask DisposeAsync()
    {
        _inner.DatagramReceived -= OnInnerDatagram;
        _inner.Closed -= OnInnerClosed;
        Interlocked.Exchange(ref _closed, 1);
        await _inner.DisposeAsync().ConfigureAwait(false);
    }
}
