using System.Buffers.Binary;
using System.Security.Cryptography;

namespace TsubasaSharp.QuicLook;

/// <summary>Random byte source used by the look-profile generator; production uses OS CSPRNG.</summary>
public abstract class LookRandomSource
{
    public abstract void Fill(Span<byte> destination);

    public virtual uint NextUInt32()
    {
        Span<byte> bytes = stackalloc byte[4];
        Fill(bytes);
        return BinaryPrimitives.ReadUInt32BigEndian(bytes);
    }

    public int NextInt(int maxExclusive)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxExclusive);
        if (maxExclusive == 1) return 0;
        ulong range = (ulong)maxExclusive;
        ulong limit = (1UL << 32) % range;
        uint value;
        do
        {
            value = NextUInt32();
        }
        while (value < limit);
        return (int)(value % range);
    }

    public void Shuffle<T>(IList<T> items)
    {
        ArgumentNullException.ThrowIfNull(items);
        for (int i = items.Count - 1; i > 0; i--)
        {
            int j = NextInt(i + 1);
            (items[i], items[j]) = (items[j], items[i]);
        }
    }
}

/// <summary>Production CSPRNG-backed random source.</summary>
public sealed class CryptoLookRandomSource : LookRandomSource
{
    public static CryptoLookRandomSource Instance { get; } = new();
    private CryptoLookRandomSource() { }
    public override void Fill(Span<byte> destination) => RandomNumberGenerator.Fill(destination);
}

/// <summary>Deterministic non-cryptographic source for reproducible presentation tests only.</summary>
internal sealed class SeededLookRandomSource : LookRandomSource
{
    private ulong _state;

    public SeededLookRandomSource(ulong seed)
    {
        _state = seed == 0 ? 0x9e3779b97f4a7c15UL : seed;
    }

    public override void Fill(Span<byte> destination)
    {
        for (int i = 0; i < destination.Length; i++) destination[i] = (byte)(NextUInt64() >> 56);
    }

    public override uint NextUInt32() => (uint)(NextUInt64() >> 32);

    private ulong NextUInt64()
    {
        _state += 0x9e3779b97f4a7c15UL;
        ulong z = _state;
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9UL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebUL;
        return z ^ (z >> 31);
    }
}