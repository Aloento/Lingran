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
    int RemoteMaximumSegmentSize => TlsLookWire.SegmentLength;
    bool ReassembleIncoming { get => false; set { } }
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

/// <summary>Push-driven wire used by accepted listener flows. Datagrams stay in the flow queue until a subscriber is attached, so the carrier needs no receive thread of its own.</summary>
internal interface IInlineFakeTcpCarrierWire : IFakeTcpCarrierWire
{
    /// <summary>Takes the next queued payload without waiting; reports a closed flow once its queue is empty.</summary>
    bool TryTakeInline(out byte[]? payload, out bool ended, out Exception? error);

    /// <summary>True once the flow is closed and no queued payload remains.</summary>
    bool InlineEnded { get; }

    /// <summary>True once the flow is closed, whether or not payloads are still queued.</summary>
    bool InlineClosed { get; }

    /// <summary>The terminal receive failure of a closed flow, matching what the blocking receive would throw.</summary>
    Exception? InlineCloseError { get; }

    void AttachInlineCarrier(FakeTcpDatagramCarrier carrier);
}

/// <summary>Adapts the established unreliable DatagramTcpConnection to the carrier wire boundary.</summary>
internal sealed class DatagramTcpConnectionWire : IFakeTcpCarrierWire, IInlineFakeTcpCarrierWire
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
    public int RemoteMaximumSegmentSize => _connection.RemoteMaximumSegmentSize;
    public bool ReassembleIncoming
    {
        get => _connection.ReassembleIncoming;
        set => _connection.ReassembleIncoming = value;
    }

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

    public void AttachInlineCarrier(FakeTcpDatagramCarrier carrier)
    {
        ArgumentNullException.ThrowIfNull(carrier);
        _connection.AttachInlineNotifications(carrier.OnInlineWireChanged);
    }

    public bool TryTakeInline(out byte[]? payload, out bool ended, out Exception? error) =>
        _connection.TryTakeInline(out payload, out ended, out error);

    public bool InlineEnded => _connection.InlineEnded;
    public bool InlineClosed => _connection.InlineClosed;
    public Exception? InlineCloseError => _connection.InlineCloseError;
}
