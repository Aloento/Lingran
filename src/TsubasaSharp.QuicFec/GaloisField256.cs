using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.Arm;
using System.Runtime.Intrinsics.X86;

namespace TsubasaSharp.QuicFec;

/// <summary>
/// GF(2^8) arithmetic with fixed irreducible polynomial 0x11D and generator 2,
/// plus a small SIMD-accelerated multiply-add kernel used by the Cauchy codec.
/// The tables are generated at type initialization; no third-party code is used.
/// </summary>
public static class GaloisField256
{
    /// <summary>Irreducible polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D).</summary>
    public const int Polynomial = 0x11D;

    /// <summary>Generator of the multiplicative group (2).</summary>
    public const byte Generator = 2;

    private const int Order = 255;
    private static readonly byte[] ExponentTable = new byte[Order * 2];
    private static readonly byte[] LogTable = new byte[256];
    private static readonly byte[] MultiplyTable = new byte[256 * 256];
    private static readonly byte[] NibbleLowTable = new byte[256 * 16];
    private static readonly byte[] NibbleHighTable = new byte[256 * 16];

    static GaloisField256()
    {
        int value = 1;
        for (int i = 0; i < Order; i++)
        {
            ExponentTable[i] = (byte)value;
            LogTable[value] = (byte)i;
            value = MultiplyByGenerator((byte)value);
        }
        if (value != 1)
            throw new InvalidOperationException("GF(256) generator 2 did not cycle after 255 steps.");
        for (int i = Order; i < ExponentTable.Length; i++)
            ExponentTable[i] = ExponentTable[i - Order];
        for (int a = 0; a < 256; a++)
        {
            for (int b = 0; b < 256; b++)
            {
                MultiplyTable[(a << 8) | b] = a == 0 || b == 0
                    ? (byte)0
                    : ExponentTable[LogTable[a] + LogTable[b]];
            }
        }
        for (int coeff = 0; coeff < 256; coeff++)
        {
            for (int nibble = 0; nibble < 16; nibble++)
            {
                NibbleLowTable[(coeff << 4) | nibble] = MultiplyTable[(coeff << 8) | nibble];
                NibbleHighTable[(coeff << 4) | nibble] = MultiplyTable[(coeff << 8) | (nibble << 4)];
            }
        }
    }

    private static int MultiplyByGenerator(byte value)
    {
        int doubled = value << 1;
        if ((doubled & 0x100) != 0) doubled ^= Polynomial;
        return doubled & 0xFF;
    }

    /// <summary>Returns the acceleration path used by <see cref="MultiplyAdd"/> and <see cref="MultiplyInPlace"/>.</summary>
    public static string AccelerationName => Avx2.IsSupported
        ? "avx2-nibble"
        : AdvSimd.Arm64.IsSupported ? "advsimd-nibble" : "scalar-table";

    /// <summary>Adds two field elements (XOR).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte Add(byte a, byte b) => (byte)(a ^ b);

    /// <summary>Multiplies two field elements using the generated 256x256 table.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte Multiply(byte a, byte b) => MultiplyTable[(a << 8) | b];

    /// <summary>Returns the multiplicative inverse of a non-zero field element.</summary>
    public static byte Inverse(byte value)
    {
        if (value == 0) throw new DivideByZeroException("Zero has no multiplicative inverse in GF(256).");
        return ExponentTable[Order - LogTable[value]];
    }

    /// <summary>Raises a field element to an integer power (used by tests and diagnostics).</summary>
    public static byte Pow(byte value, int exponent)
    {
        if (exponent < 0) throw new ArgumentOutOfRangeException(nameof(exponent));
        byte result = 1;
        byte factor = value;
        while (exponent > 0)
        {
            if ((exponent & 1) != 0) result = Multiply(result, factor);
            factor = Multiply(factor, factor);
            exponent >>= 1;
        }
        return result;
    }

    /// <summary>Computes dst[0..src.Length) ^= coeff * src[0..src.Length) without allocating.</summary>
    public static void MultiplyAdd(byte coeff, ReadOnlySpan<byte> source, Span<byte> destination)
    {
        if (source.Length > destination.Length)
            throw new ArgumentException("The destination span is shorter than the source span.", nameof(destination));
        if (coeff == 0 || source.IsEmpty) return;
        if (Avx2.IsSupported && source.Length >= 32)
        {
            MultiplyAddAvx2(coeff, source, destination);
            return;
        }
        if (AdvSimd.Arm64.IsSupported && source.Length >= 16)
        {
            MultiplyAddAdvSimd(coeff, source, destination);
            return;
        }
        ref byte src = ref MemoryMarshal.GetReference(source);
        ref byte dst = ref MemoryMarshal.GetReference(destination);
        int length = source.Length;
        for (int i = 0; i < length; i++)
            Unsafe.Add(ref dst, i) ^= MultiplyTable[(coeff << 8) | Unsafe.Add(ref src, i)];
    }

    /// <summary>Multiplies every byte of the span by coeff in place without allocating.</summary>
    public static void MultiplyInPlace(byte coeff, Span<byte> values)
    {
        if (values.IsEmpty) return;
        if (coeff == 1) return;
        if (coeff == 0)
        {
            values.Clear();
            return;
        }
        if (Avx2.IsSupported && values.Length >= 32)
        {
            MultiplyInPlaceAvx2(coeff, values);
            return;
        }
        if (AdvSimd.Arm64.IsSupported && values.Length >= 16)
        {
            MultiplyInPlaceAdvSimd(coeff, values);
            return;
        }
        ref byte dst = ref MemoryMarshal.GetReference(values);
        int length = values.Length;
        for (int i = 0; i < length; i++)
            Unsafe.Add(ref dst, i) = MultiplyTable[(coeff << 8) | Unsafe.Add(ref dst, i)];
    }

    private static void BuildNibbleTables(byte coeff, out Vector256<byte> lowTable, out Vector256<byte> highTable)
    {
        Vector128<byte> low128 = LoadLowNibbleTable(coeff);
        Vector128<byte> high128 = LoadHighNibbleTable(coeff);
        lowTable = Vector256.Create(low128, low128);
        highTable = Vector256.Create(high128, high128);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<byte> LoadLowNibbleTable(byte coeff)
        => Vector128.LoadUnsafe(ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(NibbleLowTable), coeff << 4));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<byte> LoadHighNibbleTable(byte coeff)
        => Vector128.LoadUnsafe(ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(NibbleHighTable), coeff << 4));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<byte> MultiplyVectorAdvSimd(Vector128<byte> value, Vector128<byte> lowTable, Vector128<byte> highTable)
    {
        Vector128<byte> mask = Vector128.Create((byte)0x0F);
        Vector128<byte> lowIndex = AdvSimd.And(value, mask);
        Vector128<byte> highIndex = AdvSimd.And(AdvSimd.ShiftRightLogical(value, 4), mask);
        return AdvSimd.Xor(
            AdvSimd.Arm64.VectorTableLookup(lowTable, lowIndex),
            AdvSimd.Arm64.VectorTableLookup(highTable, highIndex));
    }

    private static void MultiplyAddAdvSimd(byte coeff, ReadOnlySpan<byte> source, Span<byte> destination)
    {
        Vector128<byte> lowTable = LoadLowNibbleTable(coeff);
        Vector128<byte> highTable = LoadHighNibbleTable(coeff);
        ref byte src = ref MemoryMarshal.GetReference(source);
        ref byte dst = ref MemoryMarshal.GetReference(destination);
        int length = source.Length;
        int i = 0;
        for (; i <= length - 16; i += 16)
        {
            Vector128<byte> value = Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref src, i));
            Vector128<byte> product = MultiplyVectorAdvSimd(value, lowTable, highTable);
            Vector128<byte> current = Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref dst, i));
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref dst, i), AdvSimd.Xor(current, product));
        }
        for (; i < length; i++)
            Unsafe.Add(ref dst, i) ^= MultiplyTable[(coeff << 8) | Unsafe.Add(ref src, i)];
    }

    private static void MultiplyInPlaceAdvSimd(byte coeff, Span<byte> values)
    {
        Vector128<byte> lowTable = LoadLowNibbleTable(coeff);
        Vector128<byte> highTable = LoadHighNibbleTable(coeff);
        ref byte dst = ref MemoryMarshal.GetReference(values);
        int length = values.Length;
        int i = 0;
        for (; i <= length - 16; i += 16)
        {
            Vector128<byte> current = Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref dst, i));
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref dst, i), MultiplyVectorAdvSimd(current, lowTable, highTable));
        }
        for (; i < length; i++)
            Unsafe.Add(ref dst, i) = MultiplyTable[(coeff << 8) | Unsafe.Add(ref dst, i)];
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector256<byte> MultiplyVector(Vector256<byte> value, Vector256<byte> lowTable, Vector256<byte> highTable)
    {
        Vector256<byte> mask = Vector256.Create((byte)0x0F);
        Vector256<byte> lowIndex = Avx2.And(value, mask);
        Vector256<byte> highIndex = Avx2.And(Avx2.ShiftRightLogical(value.AsUInt16(), 4).AsByte(), mask);
        return Avx2.Xor(Avx2.Shuffle(lowTable, lowIndex), Avx2.Shuffle(highTable, highIndex));
    }

    private static void MultiplyAddAvx2(byte coeff, ReadOnlySpan<byte> source, Span<byte> destination)
    {
        BuildNibbleTables(coeff, out Vector256<byte> lowTable, out Vector256<byte> highTable);
        ref byte src = ref MemoryMarshal.GetReference(source);
        ref byte dst = ref MemoryMarshal.GetReference(destination);
        int length = source.Length;
        int i = 0;
        for (; i <= length - 32; i += 32)
        {
            Vector256<byte> product = MultiplyVector(Unsafe.ReadUnaligned<Vector256<byte>>(ref Unsafe.Add(ref src, i)), lowTable, highTable);
            Vector256<byte> current = Unsafe.ReadUnaligned<Vector256<byte>>(ref Unsafe.Add(ref dst, i));
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref dst, i), Avx2.Xor(current, product));
        }
        for (; i < length; i++)
            Unsafe.Add(ref dst, i) ^= MultiplyTable[(coeff << 8) | Unsafe.Add(ref src, i)];
    }

    private static void MultiplyInPlaceAvx2(byte coeff, Span<byte> values)
    {
        BuildNibbleTables(coeff, out Vector256<byte> lowTable, out Vector256<byte> highTable);
        ref byte dst = ref MemoryMarshal.GetReference(values);
        int length = values.Length;
        int i = 0;
        for (; i <= length - 32; i += 32)
        {
            Vector256<byte> current = Unsafe.ReadUnaligned<Vector256<byte>>(ref Unsafe.Add(ref dst, i));
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref dst, i), MultiplyVector(current, lowTable, highTable));
        }
        for (; i < length; i++)
            Unsafe.Add(ref dst, i) = MultiplyTable[(coeff << 8) | Unsafe.Add(ref dst, i)];
    }
}
