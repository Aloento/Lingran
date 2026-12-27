using System.Net;
using System.Net.Sockets;
using TsubasaSharp.FakeTcp;

namespace TsubasaSharp.DatagramCarrier;

/// <summary>Datagram listener operations needed by the accepted-flow carrier adapter.</summary>
internal interface IFakeTcpListenerWire
{
    AddressFamily AddressFamily { get; }
    IPEndPoint LocalEndPoint { get; }
    int Port { get; }
    int PeerCount { get; }
    ValueTask<DatagramTcpDatagram?> ReceiveAsync(CancellationToken cancellationToken);

    /// <summary>Blocking receive for the listener pump's dedicated thread; test wires fall back to their signal task.</summary>
    DatagramTcpDatagram? ReceiveBlocking(CancellationToken cancellationToken) =>
        ReceiveAsync(cancellationToken).AsTask().GetAwaiter().GetResult();

    bool Send(IPEndPoint remote, ReadOnlyMemory<byte> datagram);
    bool SetUsesCap312(IPEndPoint remote, bool value);
    bool ClosePeer(IPEndPoint remote);
    bool IsPeerEstablished(IPEndPoint remote);
    void Close();

    bool Send(TcpAddress remote, ushort port, ReadOnlyMemory<byte> datagram) =>
        Send(new IPEndPoint(remote.ToIPAddress(), port), datagram);
    bool SetUsesCap312(TcpAddress remote, ushort port, bool value) =>
        SetUsesCap312(new IPEndPoint(remote.ToIPAddress(), port), value);
    bool ClosePeer(TcpAddress remote, ushort port) =>
        ClosePeer(new IPEndPoint(remote.ToIPAddress(), port));
    bool IsPeerEstablished(TcpAddress remote, ushort port) =>
        IsPeerEstablished(new IPEndPoint(remote.ToIPAddress(), port));
    int RemoteMaximumSegmentSize(TcpAddress remote, ushort port) => TlsLookWire.SegmentLength;

    /// <summary>
    /// Installs a direct datagram sink when the wire supports it. Returns false so the
    /// adapter keeps its receive pump for wires that only expose ReceiveBlocking.
    /// </summary>
    bool TryInstallDatagramSink(Action<DatagramTcpDatagram> sink, Action<Exception?> closed) => false;
}

/// <summary>Adapts the real DatagramTcpListener to the listener wire boundary.</summary>
internal sealed class DatagramTcpListenerWire : IFakeTcpListenerWire
{
    private readonly DatagramTcpListener _listener;
    private readonly IPEndPoint _localEndPoint;

    public DatagramTcpListenerWire(DatagramTcpListener listener, IPEndPoint localEndPoint)
    {
        ArgumentNullException.ThrowIfNull(listener);
        ArgumentNullException.ThrowIfNull(localEndPoint);
        _listener = listener;
        _localEndPoint = localEndPoint;
    }

    public AddressFamily AddressFamily => _localEndPoint.AddressFamily;
    public IPEndPoint LocalEndPoint => _localEndPoint;
    public int Port => _listener.Port;
    public int PeerCount => _listener.PeerCount;

    public async ValueTask<DatagramTcpDatagram?> ReceiveAsync(CancellationToken cancellationToken)
    {
        return await _listener.ReceiveAsync(cancellationToken).ConfigureAwait(false);
    }

    public DatagramTcpDatagram? ReceiveBlocking(CancellationToken cancellationToken) =>
        _listener.ReceiveBlocking(cancellationToken);

    public bool Send(IPEndPoint remote, ReadOnlyMemory<byte> datagram) =>
        _listener.SendTo(remote, datagram.Span);

    public bool SetUsesCap312(IPEndPoint remote, bool value) => _listener.SetPeerUsesCap312(remote, value);

    public bool ClosePeer(IPEndPoint remote) => _listener.ClosePeer(remote);

    public bool IsPeerEstablished(IPEndPoint remote) => _listener.IsPeerEstablished(remote);
    public int RemoteMaximumSegmentSize(TcpAddress remote, ushort port) =>
        _listener.GetPeerMaximumSegmentSize(new TcpFlowEndPoint(remote, port));
    public bool Send(TcpAddress remote, ushort port, ReadOnlyMemory<byte> datagram) =>
        _listener.SendTo(new TcpFlowEndPoint(remote, port), datagram.Span, lastInRun: true);
    public bool SetUsesCap312(TcpAddress remote, ushort port, bool value) =>
        _listener.SetPeerUsesCap312(new TcpFlowEndPoint(remote, port), value);
    public bool ClosePeer(TcpAddress remote, ushort port) =>
        _listener.ClosePeer(new TcpFlowEndPoint(remote, port));
    public bool IsPeerEstablished(TcpAddress remote, ushort port) =>
        _listener.IsPeerEstablished(new TcpFlowEndPoint(remote, port));

    public bool TryInstallDatagramSink(Action<DatagramTcpDatagram> sink, Action<Exception?> closed)
    {
        _listener.SetReceiveSink(sink, closed);
        return true;
    }

    public void Close() => _listener.Dispose();
}
