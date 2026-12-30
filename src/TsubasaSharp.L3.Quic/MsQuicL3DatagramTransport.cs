using Meziantou.Framework.MsQuic;

namespace TsubasaSharp.L3.Quic;

/// <summary>Adapts a real MsQuic connection to the transport-neutral datagram contract.</summary>
internal sealed class MsQuicL3DatagramTransport : IL3DatagramTransport
{
    private readonly MsQuicConnection _connection;

    internal MsQuicL3DatagramTransport(MsQuicConnection connection) => _connection = connection;

    public bool IsSendEnabled => _connection.IsDatagramSendEnabled;
    public int MaxDatagramSendSize => _connection.MaxDatagramSendSize;

    public ValueTask SendDatagramAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default) =>
        new(_connection.SendDatagramAsync(datagram, cancellationToken));

    public ValueTask<byte[]> ReceiveDatagramAsync(CancellationToken cancellationToken = default) =>
        _connection.ReceiveDatagramAsync(cancellationToken);
}
