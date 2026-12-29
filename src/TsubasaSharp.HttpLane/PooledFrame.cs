using System.Buffers;

namespace TsubasaSharp.HttpLane;

/// <summary>One encoded TS1 frame rented from the shared array pool. Ownership transfers to a bounded queue.</summary>
internal readonly struct PooledFrame
{
    public PooledFrame(byte[] buffer, int length)
    {
        Buffer = buffer;
        Length = length;
    }

    public byte[] Buffer { get; }

    public int Length { get; }

    public ReadOnlyMemory<byte> Memory => Buffer.AsMemory(0, Length);

    public void Return()
    {
        if (Buffer is not null) ArrayPool<byte>.Shared.Return(Buffer);
    }
}
