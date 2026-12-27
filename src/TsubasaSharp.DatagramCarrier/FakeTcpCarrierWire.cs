using System.Net;
using System.Net.Sockets;
using TsubasaSharp.FakeTcp;

namespace TsubasaSharp.DatagramCarrier;

/// <summary>Minimal datagram boundary used by the carrier so it can be driven by a real or in-memory wire.</summary>
internal interface IFakeTcpCarrierWire
{
    AddressFamily AddressFamily { get; }
    IPEndPoint LocalEndPoint { get; }
    IPEndPoint RemoteEndPoint { get; }
    bool IsOpen { get; }
    ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken);
    ValueTask<byte[]?> ReceiveAsync(CancellationToken cancellationToken);
    void SetUsesCap312(bool value);
    void Close();

    /// <summary>One synchronous send attempt for wires that finish inline without parking work on the thread pool.</summary>
    bool TrySend(ReadOnlyMemory<byte> datagram);

    /// <summary>Blocking receive for the carrier's dedicated receive thread; test wires fall back to their signal task.</summary>
    byte[]? ReceiveBlocking(CancellationToken cancellationToken) =>
        ReceiveAsync(cancellationToken).AsTask().GetAwaiter().GetResult();
}

/// <summary>Adapts the established unreliable DatagramTcpConnection to the carrier wire boundary.</summary>
internal sealed class DatagramTcpConnectionWire : IFakeTcpCarrierWire
{
    private readonly DatagramTcpConnection _connection;

    public DatagramTcpConnectionWire(DatagramTcpConnection connection)
    {
        ArgumentNullException.ThrowIfNull(connection);
        _connection = connection;
    }

    public AddressFamily AddressFamily => _connection.AddressFamily;
    public IPEndPoint LocalEndPoint => _connection.LocalIPEndPoint;
    public IPEndPoint RemoteEndPoint => _connection.RemoteIPEndPoint;
    public bool IsOpen => !_connection.IsClosed;

    public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        _connection.Send(datagram.Span);
        return ValueTask.CompletedTask;
    }

    public async ValueTask<byte[]?> ReceiveAsync(CancellationToken cancellationToken)
    {
        return await _connection.ReceiveAsync(cancellationToken).ConfigureAwait(false);
    }

    public void SetUsesCap312(bool value) => _connection.UsesCap312 = value;

    public bool TrySend(ReadOnlyMemory<byte> datagram)
    {
        _connection.Send(datagram.Span);
        return true;
    }

    public byte[]? ReceiveBlocking(CancellationToken cancellationToken) => _connection.ReceiveBlocking(cancellationToken);

    public void Close() => _connection.Close();
}
