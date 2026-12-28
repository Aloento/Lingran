using System.Threading.Channels;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.H3Client.Tests;

/// <summary>Test observer that copies inbound packets, preserving arrival order for assertions.</summary>
internal sealed class H3RecordingCarrierObserver : ITs1CarrierObserver
{
    private readonly Channel<byte[]> _packets = Channel.CreateUnbounded<byte[]>(
        new UnboundedChannelOptions { SingleReader = true, SingleWriter = true });
    private readonly TaskCompletionSource<Ts1CarrierClosure> _closed =
        new(TaskCreationOptions.RunContinuationsAsynchronously);

    public Task<Ts1CarrierClosure> Closed => _closed.Task;

    public ValueTask<byte[]> ReadPacketAsync(CancellationToken cancellationToken = default) =>
        _packets.Reader.ReadAsync(cancellationToken);

    public void OnPacket(ReadOnlyMemory<byte> packet)
    {
        if (!_packets.Writer.TryWrite(packet.ToArray()))
        {
            throw new InvalidOperationException("The carrier delivered a packet after closure.");
        }
    }

    public void OnClosed(Ts1CarrierClosure closure)
    {
        _closed.TrySetResult(closure);
        _packets.Writer.TryComplete();
    }
}
