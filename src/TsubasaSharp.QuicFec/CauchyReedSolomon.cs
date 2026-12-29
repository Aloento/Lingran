namespace TsubasaSharp.QuicFec;

/// <summary>
/// Systematic Cauchy Reed-Solomon codec over GF(2^8), self-owned QUIC-FEC/1 design.
/// A block has k data symbols and up to r repair symbols; each symbol is W bytes.
/// Row paritySeq is defined by A[paritySeq, i] = 1 / (paritySeq XOR (255 - k + i)),
/// so rows are stable as HARQ appends more repair symbols to the same block.
/// </summary>
public static class CauchyReedSolomon
{
    /// <summary>Maximum data symbols in one block.</summary>
    public const int MaxBlockK = 64;

    /// <summary>Maximum total repair symbols (including HARQ-requested symbols) per block.</summary>
    public const int MaxParityR = 96;

    /// <summary>Maximum combined data plus repair symbols permitted by the profile.</summary>
    public const int MaxTotalSymbols = 255;

    /// <summary>Maximum logical symbol size in bytes advertised by FecHello.</summary>
    public const int MaxSymbolBytes = 1400;

    /// <summary>Returns the Cauchy coefficient for the given block size, repair row and data index.</summary>
    public static byte GetCoefficient(int k, int paritySeq, int dataIndex)
    {
        if (k is < 1 or > MaxBlockK) throw new ArgumentOutOfRangeException(nameof(k));
        if (paritySeq is < 0 or >= MaxParityR) throw new ArgumentOutOfRangeException(nameof(paritySeq));
        if ((uint)dataIndex >= (uint)k) throw new ArgumentOutOfRangeException(nameof(dataIndex));
        int y = 255 - k + dataIndex;
        return GaloisField256.Inverse((byte)(paritySeq ^ y));
    }

    /// <summary>Validates k, r, symbolBytes and the k+r &lt;= 255 invariant.</summary>
    public static void ValidateShape(int k, int r, int symbolBytes)
    {
        if (k is < 1 or > MaxBlockK) throw new ArgumentOutOfRangeException(nameof(k), "k must be between 1 and 64.");
        if (r is < 0 or > MaxParityR) throw new ArgumentOutOfRangeException(nameof(r), "r must be between 0 and 96.");
        if (k + r > MaxTotalSymbols) throw new ArgumentOutOfRangeException(nameof(r), "k + r must not exceed 255.");
        if (symbolBytes is < 1 or > MaxSymbolBytes) throw new ArgumentOutOfRangeException(nameof(symbolBytes), "symbolBytes must be between 1 and 1400.");
    }

    /// <summary>
    /// Encodes r repair symbols from k logical data symbols. The caller supplies k*W bytes
    /// (missing trailing data zero-padded) and receives r*W bytes of repair symbols.
    /// No heap allocation is performed.
    /// </summary>
    public static void Encode(int k, int r, int symbolBytes, ReadOnlySpan<byte> dataSymbols, Span<byte> paritySymbols)
    {
        ValidateShape(k, r, symbolBytes);
        int dataLength = k * symbolBytes;
        if (dataSymbols.Length < dataLength)
            throw new ArgumentException("The data buffer is shorter than k * symbolBytes.", nameof(dataSymbols));
        int parityLength = r * symbolBytes;
        if (paritySymbols.Length < parityLength)
            throw new ArgumentException("The parity buffer is shorter than r * symbolBytes.", nameof(paritySymbols));
        if (r == 0) return;

        Span<byte> coefficients = stackalloc byte[MaxBlockK];
        for (int paritySeq = 0; paritySeq < r; paritySeq++)
        {
            for (int i = 0; i < k; i++)
                coefficients[i] = GetCoefficient(k, paritySeq, i);
            Span<byte> destination = paritySymbols.Slice(paritySeq * symbolBytes, symbolBytes);
            destination.Clear();
            for (int i = 0; i < k; i++)
                GaloisField256.MultiplyAdd(coefficients[i], dataSymbols.Slice(i * symbolBytes, symbolBytes), destination);
        }
    }

    /// <summary>
    /// Decodes missing data symbols in place. dataSymbols holds k*W bytes with present
    /// symbols filled and missing slots ignored; dataMask bit i set means data symbol i is present.
    /// paritySymbols holds parityCount symbols in the same order as parityRows, where each
    /// row is a distinct Cauchy repair row in [0, 96). workspace must hold at least
    /// missingCount*W bytes. Only missing slots are written, and only on success.
    /// </summary>
    public static bool TryDecode(
        int k,
        int symbolBytes,
        Span<byte> dataSymbols,
        ulong dataMask,
        ReadOnlySpan<byte> paritySymbols,
        ReadOnlySpan<int> parityRows,
        int parityCount,
        Span<byte> workspace,
        out int missingRecovered)
    {
        ValidateShape(k, 0, symbolBytes);
        if (dataSymbols.Length < k * symbolBytes)
            throw new ArgumentException("The data buffer is shorter than k * symbolBytes.", nameof(dataSymbols));
        if (k < 64 && (dataMask >> k) != 0)
            throw new ArgumentOutOfRangeException(nameof(dataMask), "dataMask contains bits outside the k data symbols.");
        if (parityCount < 0 || parityCount > MaxParityR || parityCount > parityRows.Length)
            throw new ArgumentOutOfRangeException(nameof(parityCount));
        if (paritySymbols.Length < parityCount * symbolBytes)
            throw new ArgumentException("The parity buffer is shorter than parityCount * symbolBytes.", nameof(paritySymbols));

        missingRecovered = 0;
        Span<int> missing = stackalloc int[MaxBlockK];
        Span<int> present = stackalloc int[MaxBlockK];
        int missingCount = 0;
        int presentCount = 0;
        for (int i = 0; i < k; i++)
        {
            if (((dataMask >> i) & 1UL) != 0) present[presentCount++] = i;
            else missing[missingCount++] = i;
        }
        if (missingCount == 0) return true;
        if (parityCount < missingCount || workspace.Length < missingCount * symbolBytes) return false;

        Span<int> rows = stackalloc int[MaxBlockK];
        for (int t = 0; t < missingCount; t++)
        {
            int row = parityRows[t];
            if (row is < 0 or >= MaxParityR) return false;
            for (int p = 0; p < t; p++)
                if (rows[p] == row) return false;
            rows[t] = row;
            paritySymbols.Slice(t * symbolBytes, symbolBytes).CopyTo(workspace.Slice(t * symbolBytes, symbolBytes));
        }

        for (int t = 0; t < missingCount; t++)
        {
            Span<byte> rhs = workspace.Slice(t * symbolBytes, symbolBytes);
            int row = rows[t];
            for (int pi = 0; pi < presentCount; pi++)
            {
                int dataIndex = present[pi];
                GaloisField256.MultiplyAdd(
                    GetCoefficient(k, row, dataIndex),
                    dataSymbols.Slice(dataIndex * symbolBytes, symbolBytes),
                    rhs);
            }
        }

        if (missingCount == 1)
        {
            Span<byte> recovered = workspace.Slice(0, symbolBytes);
            GaloisField256.MultiplyInPlace(GaloisField256.Inverse(GetCoefficient(k, rows[0], missing[0])), recovered);
            recovered.CopyTo(dataSymbols.Slice(missing[0] * symbolBytes, symbolBytes));
            missingRecovered = 1;
            return true;
        }

        const int stride = MaxBlockK;
        Span<byte> matrix = stackalloc byte[stride * stride];
        for (int t = 0; t < missingCount; t++)
        {
            int row = rows[t];
            for (int m = 0; m < missingCount; m++)
                matrix[t * stride + m] = GetCoefficient(k, row, missing[m]);
        }

        for (int col = 0; col < missingCount; col++)
        {
            int pivot = col;
            while (pivot < missingCount && matrix[pivot * stride + col] == 0) pivot++;
            if (pivot == missingCount) return false;
            if (pivot != col)
            {
                for (int m = 0; m < missingCount; m++)
                {
                    byte tmp = matrix[col * stride + m];
                    matrix[col * stride + m] = matrix[pivot * stride + m];
                    matrix[pivot * stride + m] = tmp;
                }
                SwapRows(workspace, col, pivot, symbolBytes);
            }

            byte pivotValue = matrix[col * stride + col];
            if (pivotValue != 1)
            {
                byte inverse = GaloisField256.Inverse(pivotValue);
                for (int m = 0; m < missingCount; m++)
                    matrix[col * stride + m] = GaloisField256.Multiply(matrix[col * stride + m], inverse);
                GaloisField256.MultiplyInPlace(inverse, workspace.Slice(col * symbolBytes, symbolBytes));
            }

            for (int rowIndex = 0; rowIndex < missingCount; rowIndex++)
            {
                if (rowIndex == col) continue;
                byte factor = matrix[rowIndex * stride + col];
                if (factor == 0) continue;
                for (int m = 0; m < missingCount; m++)
                    matrix[rowIndex * stride + m] ^= GaloisField256.Multiply(factor, matrix[col * stride + m]);
                GaloisField256.MultiplyAdd(
                    factor,
                    workspace.Slice(col * symbolBytes, symbolBytes),
                    workspace.Slice(rowIndex * symbolBytes, symbolBytes));
            }
        }

        for (int m = 0; m < missingCount; m++)
            workspace.Slice(m * symbolBytes, symbolBytes).CopyTo(dataSymbols.Slice(missing[m] * symbolBytes, symbolBytes));
        missingRecovered = missingCount;
        return true;
    }

    private static void SwapRows(Span<byte> buffer, int rowA, int rowB, int symbolBytes)
    {
        if (rowA == rowB) return;
        int offsetA = rowA * symbolBytes;
        int offsetB = rowB * symbolBytes;
        for (int i = 0; i < symbolBytes; i++)
        {
            byte tmp = buffer[offsetA + i];
            buffer[offsetA + i] = buffer[offsetB + i];
            buffer[offsetB + i] = tmp;
        }
    }
}
