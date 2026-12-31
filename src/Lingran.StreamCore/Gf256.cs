using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.Arm;
using System.Runtime.Intrinsics.X86;

namespace Lingran.StreamCore;

/// <summary>Clean-room GF(256) batch kernel for the G0 experiment. Field polynomial is 0x11D.</summary>
internal static class G0Gf256
{
    private const int FieldPolynomial = 0x11D;
    private static readonly byte[] MultiplyTable = new byte[65536];
    private static readonly byte[] InverseTable = new byte[256];
    private static readonly byte[] LowNibbles = new byte[256 * 16];
    private static readonly byte[] HighNibbles = new byte[256 * 16];
    private static readonly Vector128<byte>[] Low128 = new Vector128<byte>[256];
    private static readonly Vector128<byte>[] High128 = new Vector128<byte>[256];
    private static readonly Vector256<byte>[] Low256 = new Vector256<byte>[256];
    private static readonly Vector256<byte>[] High256 = new Vector256<byte>[256];

    static G0Gf256()
    {
        byte[] exp = new byte[512];
        byte[] log = new byte[256];
        int x = 1;
        for (int i = 0; i < 255; i++)
        {
            exp[i] = (byte)x;
            log[x] = (byte)i;
            x <<= 1;
            if ((x & 0x100) != 0) x ^= FieldPolynomial;
        }
        for (int i = 255; i < 512; i++) exp[i] = exp[i - 255];
        for (int a = 1; a < 256; a++)
        {
            InverseTable[a] = exp[(255 - log[a]) % 255];
            for (int b = 1; b < 256; b++)
                MultiplyTable[(a << 8) | b] = exp[log[a] + log[b]];
        }
        for (int c = 0; c < 256; c++)
        {
            for (int n = 0; n < 16; n++)
            {
                LowNibbles[(c * 16) + n] = MultiplyTable[(c << 8) | n];
                HighNibbles[(c * 16) + n] = MultiplyTable[(c << 8) | (n << 4)];
            }
        }
        ref byte lowBase = ref LowNibbles[0];
        ref byte highBase = ref HighNibbles[0];
        for (int c = 0; c < 256; c++)
        {
            Low128[c] = Vector128.LoadUnsafe(ref lowBase, (nuint)(c * 16));
            High128[c] = Vector128.LoadUnsafe(ref highBase, (nuint)(c * 16));
            Low256[c] = Vector256.Create(Low128[c], Low128[c]);
            High256[c] = Vector256.Create(High128[c], High128[c]);
        }
    }

    public static string Acceleration => Avx2.IsSupported ? "avx2-nibble-batch"
        : AdvSimd.Arm64.IsSupported ? "advsimd-nibble-batch" : "scalar-table";

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte Multiply(byte a, byte b) => MultiplyTable[(a << 8) | b];

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static byte Inverse(byte a) => InverseTable[a];

    /// <summary>Adds source_i * coeff[t,i] into destination_t for every source and target.</summary>
    /// <remarks>Sources: sourceCount * sourceStride; destinations: targetCount * targetStride; coefficients: targetCount * sourceCount.</remarks>
    public static void AddMulBatch(byte[] sources, int sourceCount, int sourceStride, byte[] destinations, int targetStride, int targetCount, byte[] coefficients)
    {
        ArgumentNullException.ThrowIfNull(sources);
        ArgumentNullException.ThrowIfNull(destinations);
        ArgumentNullException.ThrowIfNull(coefficients);
        if (sourceCount <= 0 || targetCount <= 0) return;
        if (sourceStride < targetStride || sourceStride % 32 != 0 || targetStride % 32 != 0)
            throw new ArgumentException("G0 batch kernel expects 32-byte aligned strides and sourceStride >= targetStride.");
        if (sources.Length < sourceCount * sourceStride || destinations.Length < targetCount * targetStride || coefficients.Length < targetCount * sourceCount)
            throw new ArgumentException("A G0 batch buffer is too small.");
        if (Avx2.IsSupported) AddMulBatchAvx2(sources, sourceCount, sourceStride, destinations, targetStride, targetCount, coefficients);
        else if (AdvSimd.Arm64.IsSupported) AddMulBatchAdvSimd(sources, sourceCount, sourceStride, destinations, targetStride, targetCount, coefficients);
        else AddMulBatchScalar(sources, sourceCount, sourceStride, destinations, targetStride, targetCount, coefficients);
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static void AddMulBatchAvx2(byte[] sources, int sourceCount, int sourceStride, byte[] destinations, int targetStride, int targetCount, byte[] coefficients)
    {
        ref byte srcBase = ref System.Runtime.InteropServices.MemoryMarshal.GetArrayDataReference(sources);
        ref byte dstBase = ref System.Runtime.InteropServices.MemoryMarshal.GetArrayDataReference(destinations);
        Vector256<byte> mask = Vector256.Create((byte)0x0F);
        for (int i = 0; i < sourceCount; i++)
        {
            int srcOffset = i * sourceStride;
            for (int off = 0; off < targetStride; off += 32)
            {
                Vector256<byte> value = Unsafe.ReadUnaligned<Vector256<byte>>(ref Unsafe.Add(ref srcBase, srcOffset + off));
                Vector256<byte> lowIndex = Avx2.And(value, mask);
                Vector256<byte> highIndex = Avx2.And(Avx2.ShiftRightLogical(value.AsUInt16(), 4).AsByte(), mask);
                for (int t = 0; t < targetCount; t++)
                {
                    byte coefficient = coefficients[(t * sourceCount) + i];
                    Vector256<byte> product = Avx2.Xor(
                        Avx2.Shuffle(Low256[coefficient], lowIndex),
                        Avx2.Shuffle(High256[coefficient], highIndex));
                    int dstOffset = (t * targetStride) + off;
                    Vector256<byte> current = Unsafe.ReadUnaligned<Vector256<byte>>(ref Unsafe.Add(ref dstBase, dstOffset));
                    Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstBase, dstOffset), Avx2.Xor(current, product));
                }
            }
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void AddMulBatchAdvSimd(byte[] sources, int sourceCount, int sourceStride, byte[] destinations, int targetStride, int targetCount, byte[] coefficients)
    {
        ref byte srcBase = ref System.Runtime.InteropServices.MemoryMarshal.GetArrayDataReference(sources);
        ref byte dstBase = ref System.Runtime.InteropServices.MemoryMarshal.GetArrayDataReference(destinations);
        Vector128<byte> mask = Vector128.Create((byte)0x0F);
        for (int i = 0; i < sourceCount; i++)
        {
            int srcOffset = i * sourceStride;
            for (int off = 0; off < targetStride; off += 16)
            {
                Vector128<byte> value = Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref srcBase, srcOffset + off));
                Vector128<byte> lowIndex = AdvSimd.And(value, mask);
                Vector128<byte> highIndex = AdvSimd.And(AdvSimd.ShiftRightLogical(value, 4), mask);
                for (int t = 0; t < targetCount; t++)
                {
                    byte coefficient = coefficients[(t * sourceCount) + i];
                    Vector128<byte> product = AdvSimd.Xor(
                        AdvSimd.Arm64.VectorTableLookup(Low128[coefficient], lowIndex),
                        AdvSimd.Arm64.VectorTableLookup(High128[coefficient], highIndex));
                    int dstOffset = (t * targetStride) + off;
                    Vector128<byte> current = Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref dstBase, dstOffset));
                    Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstBase, dstOffset), AdvSimd.Xor(current, product));
                }
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static void AddMulBatchScalar(byte[] sources, int sourceCount, int sourceStride, byte[] destinations, int targetStride, int targetCount, byte[] coefficients)
    {
        for (int i = 0; i < sourceCount; i++)
        {
            int srcOffset = i * sourceStride;
            for (int t = 0; t < targetCount; t++)
            {
                byte coefficient = coefficients[(t * sourceCount) + i];
                ref byte src = ref sources[srcOffset];
                ref byte dst = ref destinations[(t * targetStride)];
                for (int off = 0; off < targetStride; off++)
                    Unsafe.Add(ref dst, off) ^= Multiply(coefficient, Unsafe.Add(ref src, off));
            }
        }
    }

    /// <summary>Single-target SIMD row kernel used only as the row-major comparison baseline.</summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static void AddMulRow(byte[] sources, int sourceCount, int sourceStride, byte[] destination, int destinationOffset, int length, byte[] coefficients, int coefficientOffset)
    {
        if (length % 32 != 0) throw new ArgumentException("Length must be a multiple of 32 bytes.");
        if (Avx2.IsSupported)
        {
            ref byte srcBase = ref System.Runtime.InteropServices.MemoryMarshal.GetArrayDataReference(sources);
            Vector256<byte> mask = Vector256.Create((byte)0x0F);
            for (int i = 0; i < sourceCount; i++)
            {
                byte coefficient = coefficients[coefficientOffset + i];
                ref byte dst = ref destination[destinationOffset];
                int srcOffset = i * sourceStride;
                for (int off = 0; off < length; off += 32)
                {
                    Vector256<byte> value = Unsafe.ReadUnaligned<Vector256<byte>>(ref Unsafe.Add(ref srcBase, srcOffset + off));
                    Vector256<byte> lowIndex = Avx2.And(value, mask);
                    Vector256<byte> highIndex = Avx2.And(Avx2.ShiftRightLogical(value.AsUInt16(), 4).AsByte(), mask);
                    Vector256<byte> product = Avx2.Xor(Avx2.Shuffle(Low256[coefficient], lowIndex), Avx2.Shuffle(High256[coefficient], highIndex));
                    Vector256<byte> current = Unsafe.ReadUnaligned<Vector256<byte>>(ref Unsafe.Add(ref dst, off));
                    Unsafe.WriteUnaligned(ref Unsafe.Add(ref dst, off), Avx2.Xor(current, product));
                }
            }
            return;
        }
        if (AdvSimd.Arm64.IsSupported)
        {
            ref byte srcBase = ref System.Runtime.InteropServices.MemoryMarshal.GetArrayDataReference(sources);
            Vector128<byte> mask = Vector128.Create((byte)0x0F);
            for (int i = 0; i < sourceCount; i++)
            {
                byte coefficient = coefficients[coefficientOffset + i];
                ref byte dst = ref destination[destinationOffset];
                int srcOffset = i * sourceStride;
                for (int off = 0; off < length; off += 16)
                {
                    Vector128<byte> value = Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref srcBase, srcOffset + off));
                    Vector128<byte> lowIndex = AdvSimd.And(value, mask);
                    Vector128<byte> highIndex = AdvSimd.And(AdvSimd.ShiftRightLogical(value, 4), mask);
                    Vector128<byte> product = AdvSimd.Xor(
                        AdvSimd.Arm64.VectorTableLookup(Low128[coefficient], lowIndex),
                        AdvSimd.Arm64.VectorTableLookup(High128[coefficient], highIndex));
                    Vector128<byte> current = Unsafe.ReadUnaligned<Vector128<byte>>(ref Unsafe.Add(ref dst, off));
                    Unsafe.WriteUnaligned(ref Unsafe.Add(ref dst, off), AdvSimd.Xor(current, product));
                }
            }
            return;
        }
        for (int i = 0; i < sourceCount; i++)
        {
            byte coefficient = coefficients[coefficientOffset + i];
            for (int off = 0; off < length; off++)
                destination[destinationOffset + off] ^= Multiply(coefficient, sources[(i * sourceStride) + off]);
        }
    }

    /// <summary>Independent slow multiplication used by self-tests to verify the tables.</summary>
    public static byte SlowMultiply(byte a, byte b)
    {
        int result = 0;
        int x = a;
        int y = b;
        while (y != 0)
        {
            if ((y & 1) != 0) result ^= x;
            y >>= 1;
            x <<= 1;
            if ((x & 0x100) != 0) x ^= FieldPolynomial;
        }
        return (byte)result;
    }
}
