using System.Buffers;

namespace TsubasaSharp.HttpLane.Hosting;

/// <summary>One complete inbound/outbound packet copy rented from the shared pool for bounded adapter queues.</summary>
internal readonly struct PooledPacket
{
    private PooledPacket(byte[] buffer, int length)
    {
        Buffer = buffer;
        Length = length;
    }

    private byte[]? Buffer { get; }

    private int Length { get; }

    public ReadOnlyMemory<byte> Memory => Buffer.AsMemory(0, Length);

    public static PooledPacket Copy(ReadOnlyMemory<byte> source)
    {
        if (source.IsEmpty) return default;
        byte[] buffer = ArrayPool<byte>.Shared.Rent(source.Length);
        source.Span.CopyTo(buffer);
        return new PooledPacket(buffer, source.Length);
    }

    public void Return()
    {
        if (Buffer is not null) ArrayPool<byte>.Shared.Return(Buffer);
    }
}