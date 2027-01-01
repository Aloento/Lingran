namespace Lingran.FastTcp;

/// <summary>Internal FIFO byte queue backed by exact-size chunks. Callers serialize access.</summary>
internal sealed class ByteQueue
{
    private readonly Queue<byte[]> _chunks = new();
    private int _headOffset;
    private int _count;

    public int Count => _count;

    public void Append(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return;
        }

        byte[] copy = data.ToArray();
        _chunks.Enqueue(copy);
        _count += copy.Length;
    }

    public int CopyTo(Span<byte> destination, int maxBytes)
    {
        int wanted = Math.Min(Math.Min(maxBytes, destination.Length), _count);
        int copied = 0;
        int chunkIndex = 0;
        int skip = _headOffset;
        foreach (byte[] chunk in _chunks)
        {
            int available = chunk.Length - (chunkIndex == 0 ? skip : 0);
            int take = Math.Min(available, wanted - copied);
            if (take > 0)
            {
                chunk.AsSpan(chunkIndex == 0 ? skip : 0, take).CopyTo(destination.Slice(copied, take));
                copied += take;
            }

            if (copied == wanted)
            {
                break;
            }

            chunkIndex++;
        }

        return copied;
    }

    public void Consume(int count)
    {
        if (count < 0 || count > _count)
        {
            throw new ArgumentOutOfRangeException(nameof(count));
        }

        while (count > 0)
        {
            byte[] head = _chunks.Peek();
            int available = head.Length - _headOffset;
            if (count < available)
            {
                _headOffset += count;
                _count -= count;
                return;
            }

            _chunks.Dequeue();
            count -= available;
            _count -= available;
            _headOffset = 0;
        }
    }

    public void Clear()
    {
        _chunks.Clear();
        _headOffset = 0;
        _count = 0;
    }
}
