namespace TsubasaSharp.TS1.Coding;

/// <summary>Linear repair-symbol encoder for TS1 codec 0x01 (spec §7.4).</summary>
public static class GfRepairEncoder
{
    /// <summary>Baseline Vandermonde coefficient for source index and repair-symbol index.</summary>
    public static byte VandermondeCoefficient(int sourceIndex, int repairIndex)
    {
        if (sourceIndex is < 0 or > 254)
        {
            throw new ArgumentOutOfRangeException(nameof(sourceIndex));
        }

        return Gf256.Pow((byte)(sourceIndex + 1), repairIndex);
    }

    /// <summary>Baseline coefficient row j: coeff[i] = (i+1)^j.</summary>
    public static byte[] VandermondeRow(int blockSymbols, int repairIndex)
    {
        if (blockSymbols is < 1 or > 255)
        {
            throw new ArgumentOutOfRangeException(nameof(blockSymbols));
        }

        if (repairIndex < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(repairIndex));
        }

        byte[] row = new byte[blockSymbols];
        for (int i = 0; i < blockSymbols; i++)
        {
            row[i] = VandermondeCoefficient(i, repairIndex);
        }

        return row;
    }

    /// <summary>Computes P[t] = XOR_i gf_mul(coeff[i], source[i][t]), zero-padding sources to padLen.</summary>
    public static byte[] Encode(IReadOnlyList<byte[]> sources, ReadOnlySpan<byte> coefficients, int padLen)
    {
        ArgumentNullException.ThrowIfNull(sources);
        if (sources.Count is < 1 or > 255 || coefficients.Length != sources.Count)
        {
            throw new ArgumentException("Coefficient count must equal the source count (1..255).");
        }

        if (padLen is < 1 or > Ts1Limits.MaxSymbolSize)
        {
            throw new ArgumentOutOfRangeException(nameof(padLen));
        }

        bool anyCoefficient = false;
        for (int i = 0; i < sources.Count; i++)
        {
            byte[] source = sources[i];
            if (source.Length < 1 || source.Length > padLen)
            {
                throw new ArgumentException("Every source length must be in 1..padLen.");
            }

            anyCoefficient |= coefficients[i] != 0;
        }

        if (!anyCoefficient)
        {
            throw new ArgumentException("Coefficient vector must not be all zero.");
        }

        byte[] symbol = new byte[padLen];
        for (int i = 0; i < sources.Count; i++)
        {
            byte c = coefficients[i];
            if (c == 0)
            {
                continue;
            }

            byte[] source = sources[i];
            for (int t = 0; t < source.Length; t++)
            {
                symbol[t] ^= Gf256.Mul(c, source[t]);
            }
        }

        return symbol;
    }
}
