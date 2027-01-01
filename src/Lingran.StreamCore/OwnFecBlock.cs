namespace Lingran.StreamCore;

/// <summary>Clean-room systematic Cauchy block codec with a source-major batch encoder and small-loss recovery plan.</summary>
internal sealed class OwnFecBlock
{
    public int K { get; }
    public int R { get; }
    public int SymbolBytes { get; }
    public int Stride { get; }
    public byte[] Data { get; }
    public byte[] Parity { get; }
    public byte[] Coefficients { get; }

    public OwnFecBlock(int k, int r, int symbolBytes)
    {
        if (k is < 1 or > 64) throw new ArgumentOutOfRangeException(nameof(k));
        if (r is < 1 or > 96) throw new ArgumentOutOfRangeException(nameof(r));
        if (k + r > 255) throw new ArgumentOutOfRangeException(nameof(r), "k + r must not exceed 255.");
        if (symbolBytes is < 1 or > StreamCoreWire.WireMaxSymbolBytes) throw new ArgumentOutOfRangeException(nameof(symbolBytes));
        K = k;
        R = r;
        SymbolBytes = symbolBytes;
        Stride = (symbolBytes + 63) & ~63;
        Data = new byte[checked(k * Stride)];
        Parity = new byte[checked(r * Stride)];
        Coefficients = new byte[checked(r * k)];
        for (int row = 0; row < r; row++)
        {
            for (int source = 0; source < k; source++)
            {
                int denominator = (source ^ (k + row)) & 0xFF;
                Coefficients[(row * k) + source] = G0Gf256.Inverse((byte)denominator);
            }
        }
    }

    public long AppBytesPerBlock => (long)K * SymbolBytes;

    public void SetSymbol(int index, ReadOnlySpan<byte> symbol)
    {
        if ((uint)index >= (uint)K) throw new ArgumentOutOfRangeException(nameof(index));
        if (symbol.Length > SymbolBytes) throw new ArgumentException("Symbol is longer than SymbolBytes.", nameof(symbol));
        int offset = index * Stride;
        Array.Clear(Data, offset, Stride);
        symbol.CopyTo(Data.AsSpan(offset, symbol.Length));
    }

    /// <summary>
    /// Copies contiguous application bytes into strided source symbols, zeroing each symbol's tail padding and
    /// every unused source symbol. A reused block is therefore encoded exactly like a freshly allocated one without
    /// clearing the whole K*Stride data area up front.
    /// </summary>
    public void LoadPending(ReadOnlySpan<byte> pending, int dataCount)
    {
        if (dataCount < 1 || dataCount > K) throw new ArgumentOutOfRangeException(nameof(dataCount));
        if (pending.Length < 1 || pending.Length > dataCount * SymbolBytes) throw new ArgumentOutOfRangeException(nameof(pending));
        int offset = 0;
        for (int i = 0; i < dataCount; i++)
        {
            int length = Math.Min(SymbolBytes, pending.Length - offset);
            int dataOffset = i * Stride;
            if (length > 0)
            {
                pending.Slice(offset, length).CopyTo(Data.AsSpan(dataOffset, length));
                offset += length;
            }
            if (length < Stride) Data.AsSpan(dataOffset + length, Stride - length).Clear();
        }
        if (dataCount < K) Data.AsSpan(dataCount * Stride, (K - dataCount) * Stride).Clear();
    }

    public void EncodeBatch()
    {
        Array.Clear(Parity);
        G0Gf256.AddMulBatch(Data, K, Stride, Parity, Stride, R, Coefficients);
    }

    public void EncodeRowMajor()
    {
        Array.Clear(Parity);
        for (int row = 0; row < R; row++)
            G0Gf256.AddMulRow(Data, K, Stride, Parity, row * Stride, Stride, Coefficients, row * K);
    }

    public bool ParityEquals(OwnFecBlock other)
    {
        if (other.K != K || other.R != R || other.SymbolBytes != SymbolBytes) return false;
        for (int i = 0; i < R; i++)
        {
            if (!Parity.AsSpan(i * Stride, SymbolBytes).SequenceEqual(other.Parity.AsSpan(i * Stride, SymbolBytes)))
                return false;
        }
        return true;
    }

    /// <summary>Builds a one-shot recovery plan from the present data mask and received parity row ids.</summary>
    public RecoveryPlan? TryCreateRecoveryPlan(bool[] presentData, int[] receivedParityRows)
    {
        ArgumentNullException.ThrowIfNull(presentData);
        ArgumentNullException.ThrowIfNull(receivedParityRows);
        if (presentData.Length != K) throw new ArgumentException("presentData must have K entries.", nameof(presentData));
        int[] missing = new int[K];
        int missingCount = 0;
        for (int i = 0; i < K; i++)
        {
            if (!presentData[i]) missing[missingCount++] = i;
        }
        if (missingCount == 0) return new RecoveryPlan([], [], [], new byte[0], new byte[0]);
        if (missingCount > R) return null;
        int[] selected = new int[missingCount];
        bool[] used = new bool[R];
        int selectedCount = 0;
        for (int i = 0; i < receivedParityRows.Length && selectedCount < missingCount; i++)
        {
            int row = receivedParityRows[i];
            if (row < 0 || row >= R || used[row]) continue;
            used[row] = true;
            selected[selectedCount++] = row;
        }
        if (selectedCount < missingCount) return null;
        Array.Resize(ref missing, missingCount);
        byte[] matrix = new byte[missingCount * missingCount];
        for (int q = 0; q < missingCount; q++)
        {
            for (int m = 0; m < missingCount; m++)
                matrix[(q * missingCount) + m] = Coefficients[(selected[q] * K) + missing[m]];
        }
        byte[] inverse = new byte[missingCount * missingCount];
        if (!InvertMatrix(matrix, missingCount, inverse)) return null;
        byte[] rhsCoefficients = new byte[missingCount * K];
        for (int q = 0; q < missingCount; q++)
        {
            for (int i = 0; i < K; i++)
                rhsCoefficients[(q * K) + i] = presentData[i] ? Coefficients[(selected[q] * K) + i] : (byte)0;
        }
        byte[] rhs = new byte[missingCount * Stride];
        return new RecoveryPlan(missing, selected, inverse, rhsCoefficients, rhs);
    }

    /// <summary>Recovers missing data symbols using a previously built plan. The plan may be reused across blocks.</summary>
    public bool Recover(RecoveryPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);
        int s = plan.Missing.Length;
        if (s == 0) return true;
        if (plan.ParityRows.Length != s || plan.Inverse.Length != s * s || plan.RhsCoefficients.Length != s * K || plan.Rhs.Length != s * Stride)
            throw new ArgumentException("Recovery plan shape does not match this block.", nameof(plan));
        for (int q = 0; q < s; q++)
            Buffer.BlockCopy(Parity, plan.ParityRows[q] * Stride, plan.Rhs, q * Stride, Stride);
        G0Gf256.AddMulBatch(Data, K, Stride, plan.Rhs, Stride, s, plan.RhsCoefficients);
        for (int m = 0; m < s; m++)
        {
            int dataOffset = plan.Missing[m] * Stride;
            Array.Clear(Data, dataOffset, Stride);
            // Reuse the AVX2/AdvSimd nibble-table batch kernel for the inverse combination instead of a byte-wise
            // scalar GF multiply. plan.Rhs rows are sources with stride Stride; plan.Inverse[m,*] selects weights.
            G0Gf256.AddMulRow(plan.Rhs, s, Stride, Data, dataOffset, Stride, plan.Inverse, m * s);
        }
        return true;
    }

    private static bool InvertMatrix(byte[] matrix, int size, byte[] inverse)
    {
        int width = size * 2;
        byte[] augmented = new byte[size * width];
        for (int row = 0; row < size; row++)
        {
            for (int column = 0; column < size; column++)
                augmented[(row * width) + column] = matrix[(row * size) + column];
            augmented[(row * width) + size + row] = 1;
        }
        for (int column = 0; column < size; column++)
        {
            int pivot = column;
            while (pivot < size && augmented[(pivot * width) + column] == 0) pivot++;
            if (pivot == size) return false;
            if (pivot != column)
            {
                for (int j = 0; j < width; j++)
                    (augmented[(pivot * width) + j], augmented[(column * width) + j]) = (augmented[(column * width) + j], augmented[(pivot * width) + j]);
            }
            byte diagonalInverse = G0Gf256.Inverse(augmented[(column * width) + column]);
            for (int j = 0; j < width; j++)
                augmented[(column * width) + j] = G0Gf256.Multiply(diagonalInverse, augmented[(column * width) + j]);
            for (int row = 0; row < size; row++)
            {
                if (row == column) continue;
                byte factor = augmented[(row * width) + column];
                if (factor == 0) continue;
                for (int j = 0; j < width; j++)
                    augmented[(row * width) + j] ^= G0Gf256.Multiply(factor, augmented[(column * width) + j]);
            }
        }
        for (int row = 0; row < size; row++)
        {
            for (int column = 0; column < size; column++)
                inverse[(row * size) + column] = augmented[(row * width) + size + column];
        }
        return true;
    }
}

internal sealed class RecoveryPlan
{
    public RecoveryPlan(int[] missing, int[] parityRows, byte[] inverse, byte[] rhsCoefficients, byte[] rhs)
    {
        Missing = missing;
        ParityRows = parityRows;
        Inverse = inverse;
        RhsCoefficients = rhsCoefficients;
        Rhs = rhs;
    }

    public int[] Missing { get; }
    public int[] ParityRows { get; }
    public byte[] Inverse { get; }
    public byte[] RhsCoefficients { get; }
    public byte[] Rhs { get; }
}
