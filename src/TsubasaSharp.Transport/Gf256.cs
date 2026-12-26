using System.Buffers.Binary;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;

namespace TsubasaSharp.Transport;

/// <summary>GF(256) arithmetic with the upstream polynomial 0x11D, repair seeds and the standard repair coefficients.</summary>
internal static class Gf256
{
    private static readonly byte[] ExpTable = BuildExp();
    private static readonly byte[] LogTable = BuildLog(ExpTable);
    private static readonly byte[] MulTable = BuildMulTable();
    private static readonly byte[] LowNibbleTable = BuildNibbleTable(high: false);
    private static readonly byte[] HighNibbleTable = BuildNibbleTable(high: true);

    private static byte[] BuildExp()
    {
        var exp = new byte[512];
        int x = 1;
        for (int i = 0; i < 255; i++)
        {
            exp[i] = (byte)x;
            x <<= 1;
            if ((x & 0x100) != 0) x ^= 0x11D;
        }
        for (int i = 255; i < 512; i++) exp[i] = exp[i - 255];
        return exp;
    }

    private static byte[] BuildLog(byte[] exp)
    {
        var log = new byte[256];
        for (int i = 0; i < 255; i++) log[exp[i]] = (byte)i;
        return log;
    }

    private static byte[] BuildMulTable()
    {
        var table = new byte[65536];
        for (int a = 1; a < 256; a++)
        {
            for (int b = 1; b < 256; b++) table[(a << 8) | b] = ExpTable[LogTable[a] + LogTable[b]];
        }
        return table;
    }

    private static byte[] BuildNibbleTable(bool high)
    {
        var table = new byte[256 * 16];
        for (int a = 0; a < 256; a++)
        {
            for (int n = 0; n < 16; n++)
            {
                int b = high ? n << 4 : n;
                table[(a << 4) | n] = b == 0 || a == 0 ? (byte)0 : ExpTable[LogTable[a] + LogTable[b]];
            }
        }
        return table;
    }

    public static byte Mul(byte a, byte b) => MulTable[(a << 8) | b];
    public static byte Inv(byte a) => a == 0 ? throw new DivideByZeroException() : ExpTable[255 - LogTable[a]];

    /// <summary>Upstream RepairSeed(gen, repair ordinal): a 64-bit finalizer over gen &lt;&lt; 32 | ordinal.</summary>
    public static uint RepairSeed(uint generation, int repairIndex)
    {
        ulong z = ((ulong)generation << 32) | (uint)repairIndex;
        unchecked
        {
            z = (z ^ (z >> 33)) * 0xff51afd7ed558ccdUL;
            z = (z ^ (z >> 33)) * 0xc4ceb9fe1a85ec53UL;
            z ^= z >> 33;
        }
        return (uint)z;
    }

    /// <summary>Fills the standard (non-mixed) repair coefficients from a seed.</summary>
    public static void FillCoefficients(Span<byte> destination, uint seed)
    {
        ulong s = ((ulong)seed << 1) | 1;
        for (int i = 0; i < destination.Length; i++)
        {
            unchecked
            {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
            }
            byte c = (byte)s;
            destination[i] = c == 0 ? (byte)1 : c;
        }
    }

    /// <summary>destination ^= source * factor over GF(256). The hot loop uses the nibble-table SIMD form (AVX2/SSSE3) with a 64 KiB table fallback.</summary>
    public static void XorScaled(Span<byte> destination, ReadOnlySpan<byte> source, byte factor)
    {
        if (factor == 0) return;
        int n = Math.Min(destination.Length, source.Length);
        if (n == 0) return;
        ref byte d = ref System.Runtime.InteropServices.MemoryMarshal.GetReference(destination);
        ref byte s = ref System.Runtime.InteropServices.MemoryMarshal.GetReference(source);
        int i = 0;
        if (factor == 1)
        {
            if (Avx.IsSupported)
            {
                while (i + 32 <= n) { Vector256.StoreUnsafe(Vector256.LoadUnsafe(ref d, (nuint)i) ^ Vector256.LoadUnsafe(ref s, (nuint)i), ref d, (nuint)i); i += 32; }
            }
            else if (Sse2.IsSupported)
            {
                while (i + 16 <= n) { Vector128.StoreUnsafe(Vector128.LoadUnsafe(ref d, (nuint)i) ^ Vector128.LoadUnsafe(ref s, (nuint)i), ref d, (nuint)i); i += 16; }
            }
            while (i + 8 <= n) { ulong sv = System.Runtime.CompilerServices.Unsafe.ReadUnaligned<ulong>(ref System.Runtime.CompilerServices.Unsafe.Add(ref s, i)); ulong dv = System.Runtime.CompilerServices.Unsafe.ReadUnaligned<ulong>(ref System.Runtime.CompilerServices.Unsafe.Add(ref d, i)); System.Runtime.CompilerServices.Unsafe.WriteUnaligned(ref System.Runtime.CompilerServices.Unsafe.Add(ref d, i), dv ^ sv); i += 8; }
            for (; i < n; i++) System.Runtime.CompilerServices.Unsafe.Add(ref d, i) ^= System.Runtime.CompilerServices.Unsafe.Add(ref s, i);
            return;
        }
        if (Avx2.IsSupported)
        {
            Vector256<byte> lo = Vector256.Create(Vector128.LoadUnsafe(ref LowNibbleTable[factor << 4]), Vector128.LoadUnsafe(ref LowNibbleTable[factor << 4]));
            Vector256<byte> hi = Vector256.Create(Vector128.LoadUnsafe(ref HighNibbleTable[factor << 4]), Vector128.LoadUnsafe(ref HighNibbleTable[factor << 4]));
            Vector256<byte> mask = Vector256.Create((byte)0x0F);
            while (i + 32 <= n)
            {
                Vector256<byte> data = Vector256.LoadUnsafe(ref s, (nuint)i);
                Vector256<byte> low = data & mask;
                Vector256<byte> high = Vector256.ShiftRightLogical(data.AsUInt16(), 4).AsByte() & mask;
                Vector256<byte> product = Avx2.Shuffle(lo, low) ^ Avx2.Shuffle(hi, high);
                Vector256.StoreUnsafe(Vector256.LoadUnsafe(ref d, (nuint)i) ^ product, ref d, (nuint)i);
                i += 32;
            }
        }
        if (Ssse3.IsSupported && i + 16 <= n)
        {
            Vector128<byte> lo = Vector128.LoadUnsafe(ref LowNibbleTable[factor << 4]);
            Vector128<byte> hi = Vector128.LoadUnsafe(ref HighNibbleTable[factor << 4]);
            Vector128<byte> mask = Vector128.Create((byte)0x0F);
            while (i + 16 <= n)
            {
                Vector128<byte> data = Vector128.LoadUnsafe(ref s, (nuint)i);
                Vector128<byte> low = data & mask;
                Vector128<byte> high = Ssse3.ShiftRightLogical(data.AsUInt16(), 4).AsByte() & mask;
                Vector128<byte> product = Ssse3.Shuffle(lo, low) ^ Ssse3.Shuffle(hi, high);
                Vector128.StoreUnsafe(Vector128.LoadUnsafe(ref d, (nuint)i) ^ product, ref d, (nuint)i);
                i += 16;
            }
        }
        int factorShift = factor << 8;
        ref byte d0 = ref d;
        ref byte s0 = ref s;
        for (; i < n; i++) System.Runtime.CompilerServices.Unsafe.Add(ref d0, i) ^= MulTable[factorShift | System.Runtime.CompilerServices.Unsafe.Add(ref s0, i)];
    }
}

/// <summary>
/// Solves one generation of up to 256 source symbols over GF(256) with incremental Gaussian elimination.
/// Rows are folded into the pivot basis as they arrive, so a generation is solved the moment its rank
/// reaches k instead of rebuilding the whole matrix on every extra repair.
/// </summary>
internal sealed class GfBlockDecoder
{
    private readonly int _k;
    private readonly int _e;
    private byte[][]? _pivots;
    private byte[][]? _right;
    private int _rank;
    private int _rows;
    private bool _solved;
    private bool _reduced;

    public GfBlockDecoder(int k, int e)
    {
        if (k < 1 || k > 256) throw new ArgumentOutOfRangeException(nameof(k));
        if (e < 1 || e > 65535) throw new ArgumentOutOfRangeException(nameof(e));
        _k = k;
        _e = e;
    }

    public int K => _k;
    public int E => _e;
    public int Rows => _rows;
    public int Rank => _rank;

    public void AddSource(int index, ReadOnlySpan<byte> symbol)
    {
        if (index < 0 || index >= _k) throw new ArgumentOutOfRangeException(nameof(index));
        if (symbol.Length != _e) throw new ArgumentException("symbol length is not E", nameof(symbol));
        AddSourceOwned(index, symbol.ToArray());
    }

    /// <summary>Adds a source symbol taking ownership of the array (no copy).</summary>
    public void AddSourceOwned(int index, byte[] symbol)
    {
        if (index < 0 || index >= _k) throw new ArgumentOutOfRangeException(nameof(index));
        if (symbol.Length != _e) throw new ArgumentException("symbol length is not E", nameof(symbol));
        _rows++;
        if (_solved) return;
        var row = new byte[_k];
        row[index] = 1;
        Insert(row, symbol);
    }

    public void AddRepair(uint seed, ReadOnlySpan<byte> coded)
    {
        if (coded.Length != _e) throw new ArgumentException("repair length is not E", nameof(coded));
        AddRepairOwned(seed, coded.ToArray());
    }

    /// <summary>Adds a repair symbol taking ownership of the array (no copy).</summary>
    public void AddRepairOwned(uint seed, byte[] coded)
    {
        if (coded.Length != _e) throw new ArgumentException("repair length is not E", nameof(coded));
        _rows++;
        if (_solved) return;
        var row = new byte[_k];
        Gf256.FillCoefficients(row, seed);
        Insert(row, coded);
    }

    private void Insert(byte[] row, byte[] right)
    {
        _pivots ??= new byte[_k][];
        _right ??= new byte[_k][];
        for (int col = 0; col < _k; col++)
        {
            byte factor = row[col];
            if (factor == 0) continue;
            byte[]? pivotRow = _pivots[col];
            if (pivotRow == null)
            {
                if (factor != 1)
                {
                    byte inverse = Gf256.Inv(factor);
                    row[col] = 1;
                    for (int c = col + 1; c < _k; c++) row[c] = Gf256.Mul(row[c], inverse);
                    Scale(right, inverse);
                }
                _pivots[col] = row;
                _right[col] = right;
                _rank++;
                _solved = _rank == _k;
                return;
            }
            row[col] = 0;
            for (int c = col + 1; c < _k; c++) row[c] ^= Gf256.Mul(factor, pivotRow[c]);
            Gf256.XorScaled(right, _right[col], factor);
        }
    }

    /// <summary>Returns the k solved source symbols when the rank reached k; false while underdetermined.</summary>
    public bool TrySolve(out byte[][]? sources)
    {
        sources = null;
        if (!_solved) return false;
        if (!_reduced)
        {
            byte[][] pivots = _pivots!;
            byte[][] right = _right!;
            for (int col = _k - 1; col >= 0; col--)
            {
                byte[] row = pivots[col];
                for (int c = col + 1; c < _k; c++)
                {
                    byte factor = row[c];
                    if (factor == 0) continue;
                    Gf256.XorScaled(right[col], right[c], factor);
                    row[c] = 0;
                }
                row[col] = 1;
            }
            _reduced = true;
        }
        byte[][] solved = _right!;
        foreach (byte[] row in solved)
            if (row.Length != _e) throw new InvalidOperationException("solver returned an invalid symbol");
        sources = solved;
        return true;
    }

    private static void Scale(byte[] data, byte factor)
    {
        if (factor == 1) return;
        for (int i = 0; i < data.Length; i++) data[i] = Gf256.Mul(data[i], factor);
    }
}