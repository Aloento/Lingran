namespace Lingran.FastTcp.Transparent;

/// <summary>
/// Narrows an <see cref="IPacketChannel"/> to TCP segments whose destination port matches the configured port.
/// Packets for any other destination port, and non-TCP or malformed packets seen on the interface, are counted and
/// dropped before the FastTcp engine so the harness never answers traffic outside its own target port.
/// </summary>
public sealed class TcpDestinationPortPacketChannel : IPacketChannel
{
    private readonly IPacketChannel _inner;
    private readonly int _destinationPort;
    private long _droppedPackets;

    public TcpDestinationPortPacketChannel(IPacketChannel inner, int destinationPort)
    {
        ArgumentNullException.ThrowIfNull(inner);
        if (destinationPort is < 1 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(destinationPort), destinationPort, "The TCP destination port must be between 1 and 65535.");
        }

        _inner = inner;
        _destinationPort = destinationPort;
    }

    public int DestinationPort => _destinationPort;
    public long DroppedPackets => Interlocked.Read(ref _droppedPackets);

    public async ValueTask<CapturedPacket> ReceiveAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            CapturedPacket packet = await _inner.ReceiveAsync(cancellationToken).ConfigureAwait(false);
            if (FastTcpPacketCodec.TryParse(packet.Data, out FastTcpPacket parsed, out _) && parsed.DestinationPort == _destinationPort)
            {
                return packet;
            }

            Interlocked.Increment(ref _droppedPackets);
        }
    }

    public ValueTask SendReplyAsync(byte[] packet, bool loopback, CancellationToken cancellationToken)
    {
        return _inner.SendReplyAsync(packet, loopback, cancellationToken);
    }

    public ValueTask DisposeAsync()
    {
        return _inner.DisposeAsync();
    }
}
