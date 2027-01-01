using System.Buffers.Binary;

namespace Lingran.UdpCarrier;

/// <summary>Deterministic payload pattern used by benchmarks and verification (not a wire feature).</summary>
public static class PayloadPattern
{
    public const int MaxLength = 1500;
    private static readonly byte[] Pattern = Build();

    private static byte[] Build()
    {
        byte[] p = new byte[MaxLength];
        for (int i = 0; i < p.Length; i++) p[i] = (byte)((i * 31 + (i >> 8) * 17 + 7) & 0xFF);
        return p;
    }

    public static ReadOnlySpan<byte> Span(int length) => Pattern.AsSpan(0, Math.Min(length, MaxLength));

    public static void FillDatagram(Span<byte> destination, ulong counter)
    {
        if (destination.Length < 8) throw new ArgumentException("Payload must be at least 8 bytes.", nameof(destination));
        BinaryPrimitives.WriteUInt64LittleEndian(destination.Slice(0, 8), counter);
        Pattern.AsSpan(0, destination.Length - 8).CopyTo(destination.Slice(8));
    }

    public static bool VerifyDatagram(ReadOnlySpan<byte> payload, out ulong counter)
    {
        counter = 0;
        if (payload.Length < 8 || payload.Length > MaxLength) return false;
        counter = BinaryPrimitives.ReadUInt64LittleEndian(payload.Slice(0, 8));
        return payload.Slice(8).SequenceEqual(Pattern.AsSpan(0, payload.Length - 8));
    }

    public static byte ByteAt(long absoluteOffset)
    {
        int i = (int)(absoluteOffset % MaxLength);
        if (i < 0) i += MaxLength;
        return Pattern[i];
    }
}

/// <summary>Compact duplicate-detecting validator for echoed datagram counters (bitset sized for local runs).</summary>
public sealed class DatagramVerifier
{
    private readonly ulong[] _seen = new ulong[1 << 16]; // 4,194,304 counters
    private const ulong Capacity = 4_194_304;
    private long _verified;
    private long _corrupted;
    private long _duplicates;
    private long _outOfRange;

    public long Verified => _verified;
    public long Corrupted => _corrupted;
    public long Duplicates => _duplicates;
    public long OutOfRange => _outOfRange;
    public long VerifiedBytes { get; private set; }

    public void OnPayload(ReadOnlySpan<byte> payload)
    {
        if (!PayloadPattern.VerifyDatagram(payload, out ulong counter))
        {
            _corrupted++;
            return;
        }
        if (counter >= Capacity)
        {
            _outOfRange++;
            _verified++;
            VerifiedBytes += payload.Length;
            return;
        }
        int word = (int)(counter >> 6);
        ulong bit = 1UL << (int)(counter & 63);
        if ((_seen[word] & bit) != 0)
        {
            _duplicates++;
            return;
        }
        _seen[word] |= bit;
        _verified++;
        VerifiedBytes += payload.Length;
    }

    /// <summary>Counts verified, in-capacity counters in [lo, hi): datagrams accepted in that range that were delivered by now.</summary>
    public long CountDeliveredInRange(ulong lo, ulong hi)
    {
        if (lo >= Capacity) return 0;
        if (hi > Capacity) hi = Capacity;
        if (hi <= lo) return 0;
        long count = 0;
        ulong i = lo;
        while (i < hi)
        {
            int word = (int)(i >> 6);
            int startBit = (int)(i & 63);
            ulong span = hi - i;
            int endBit = span >= 64 ? 64 : startBit + (int)span;
            ulong mask = endBit == 64 ? ulong.MaxValue : ((1UL << endBit) - 1);
            mask &= ~((1UL << startBit) - 1);
            count += System.Numerics.BitOperations.PopCount(_seen[word] & mask);
            i += 64 - (ulong)startBit;
        }
        return count;
    }
}

/// <summary>Ordered byte-pattern verifier for reliable stream tests/benchmarks.</summary>
public sealed class StreamVerifier
{
    private long _offset;
    private long _verified;
    private long _corrupted;

    public long VerifiedBytes => _verified;
    public long CorruptedBytes => _corrupted;
    public long ExpectedOffset => _offset;

    public void OnPayload(ReadOnlySpan<byte> payload)
    {
        for (int i = 0; i < payload.Length; i++)
        {
            if (payload[i] != PayloadPattern.ByteAt(_offset)) _corrupted++;
            _offset++;
            _verified++;
        }
    }
}
