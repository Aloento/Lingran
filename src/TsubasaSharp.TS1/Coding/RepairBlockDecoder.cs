namespace TsubasaSharp.TS1.Coding;

public enum RepairIngestStatus
{
    /// <summary>The equation raised the block's rank (or a previously missing source became available).</summary>
    Added,
    /// <summary>The equation carried no new information (duplicate or linear combination); ignore and count.</summary>
    Duplicate,
    /// <summary>The block is already fully solved; additional equations are discarded and counted.</summary>
    DroppedExcess,
    /// <summary>The equation declares a different block length than equations already held before FINISH; dropped and counted.</summary>
    DroppedMismatchedK,
}

public readonly record struct DecodedSourceUnit(int Index, byte[] Data);

/// <summary>
/// Bounded GF(2^8) Gaussian-elimination decoder for one reliable block (spec §7.3, §7.4, §7.6).
/// Rows are kept in echelon form; the block is solved as soon as its rank reaches its source count.
/// All errors are reported as <see cref="Ts1ProtocolException"/> with scope Flow and a code of
/// FRAME_ERROR, DATA_CONFLICT or FINAL_SIZE_ERROR so the flow can reset itself.
/// </summary>
public sealed class RepairBlockDecoder
{
    private sealed class Row
    {
        public Row(byte[] coeff, byte[] rhs)
        {
            Coeff = coeff;
            Rhs = rhs;
        }

        public byte[] Coeff { get; set; }

        public byte[] Rhs { get; }
    }

    private readonly int _capacity;
    private readonly ulong _start;
    private readonly int _maxSymbolSize;
    private readonly Dictionary<int, byte[]> _sources = new();
    private readonly int?[] _lens;
    private readonly Queue<DecodedSourceUnit> _decoded = new();
    private Row?[] _basis;
    private int _blockK;
    private bool _finalKnown;
    private int _rank;
    private int _padLen;
    private int _claimedK;
    private bool _solved;

    public RepairBlockDecoder(int capacity, ulong blockStartSeq, int maxSymbolSize)
    {
        if (capacity is < 1 or > Ts1Limits.MaxBlockSymbols)
        {
            throw new ArgumentOutOfRangeException(nameof(capacity));
        }

        if (maxSymbolSize is < Ts1Limits.MinSymbolSize or > Ts1Limits.MaxSymbolSize)
        {
            throw new ArgumentOutOfRangeException(nameof(maxSymbolSize));
        }

        _capacity = capacity;
        _start = blockStartSeq;
        _maxSymbolSize = maxSymbolSize;
        _blockK = capacity;
        _lens = new int?[capacity];
        _basis = new Row?[capacity];
    }

    public ulong BlockStartSeq => _start;

    public int BlockLength => _blockK;

    public int Rank => _rank;

    public bool IsSolved => _solved;

    public bool FinalKnown => _finalKnown;

    public int SourceCount => _sources.Count;

    /// <summary>Direct and decoded source payloads indexed by block-local index.</summary>
    public IReadOnlyDictionary<int, byte[]> Sources => _sources;

    /// <summary>Returns and clears units decoded from repair equations since the previous call.</summary>
    public DecodedSourceUnit[] DrainDecoded()
    {
        if (_decoded.Count == 0)
        {
            return [];
        }

        DecodedSourceUnit[] units = [.. _decoded];
        _decoded.Clear();
        return units;
    }

    private static Ts1ProtocolException Frame(string message) =>
        new(Ts1ErrorScope.Flow, Ts1ErrorCode.FrameError, null, message);

    private static Ts1ProtocolException Conflict(string message) =>
        new(Ts1ErrorScope.Flow, Ts1ErrorCode.DataConflict, null, message);

    private static Ts1ProtocolException FinalSize(string message) =>
        new(Ts1ErrorScope.Flow, Ts1ErrorCode.FinalSizeError, null, message);

    private void GrowPad(int newPad)
    {
        if (newPad <= _padLen)
        {
            return;
        }

        for (int i = 0; i < _basis.Length; i++)
        {
            Row? row = _basis[i];
            if (row is null)
            {
                continue;
            }

            byte[] grown = new byte[newPad];
            Array.Copy(row.Rhs, grown, row.Rhs.Length);
            _basis[i] = new Row(row.Coeff, grown);
        }

        _padLen = newPad;
    }

    /// <summary>Adds a directly received source unit (unit-vector equation).</summary>
    public RepairIngestStatus AddSource(int index, ReadOnlySpan<byte> data)
    {
        if (index < 0 || index >= _blockK)
        {
            throw FinalSize("Source unit is outside the block's final range.");
        }

        if (data.Length < 1 || data.Length > _maxSymbolSize)
        {
            throw Frame("Source unit length exceeds the declared symbol size.");
        }

        if (_lens[index] is int known && known != data.Length)
        {
            throw Conflict("Source unit length disagrees with a repair equation's length vector.");
        }

        if (_sources.TryGetValue(index, out byte[]? existing))
        {
            return existing.AsSpan().SequenceEqual(data) ? RepairIngestStatus.Duplicate : throw Conflict("Duplicate source unit differs.");
        }

        if (_solved)
        {
            throw Conflict("Source unit missing from a solved block.");
        }

        _lens[index] = data.Length;
        GrowPad(data.Length);
        byte[] coeff = new byte[_blockK];
        coeff[index] = 1;
        byte[] rhs = new byte[_padLen];
        data.CopyTo(rhs);
        _sources[index] = data.ToArray();
        return IngestEquation(coeff, rhs);
    }

    /// <summary>Adds one REPAIR_RELIABLE equation after the codec has checked its byte geometry.</summary>
    public RepairIngestStatus AddRepair(
        ReadOnlySpan<byte> coefficients,
        ReadOnlySpan<ushort> lens,
        int padLen,
        ReadOnlySpan<byte> payload)
    {
        int k = coefficients.Length;
        if (k < 1 || k > _capacity || lens.Length != k || payload.Length != padLen)
        {
            throw Frame("Repair equation geometry does not fit this block.");
        }

        if (padLen < 1 || padLen > _maxSymbolSize || padLen > Ts1Limits.MaxSymbolSize)
        {
            throw Frame("Repair symbol size is outside the declared symbol size.");
        }

        if ((_finalKnown && k != _blockK) || (_claimedK != 0 && k != _claimedK))
        {
            // Before FINISH this equation is for a different temporary block length; after FINISH the
            // expected length was already checked by the caller. Drop it without changing block state.
            return RepairIngestStatus.DroppedMismatchedK;
        }

        bool any = false;
        for (int i = 0; i < k; i++)
        {
            any |= coefficients[i] != 0;
            if (lens[i] < 1 || lens[i] > padLen)
            {
                throw Frame("Repair length vector entry is outside 1..padLen.");
            }

            if (_lens[i] is int known && known != lens[i])
            {
                throw Conflict("Repair length vector disagrees with known source lengths.");
            }
        }

        if (!any)
        {
            throw Frame("Repair coefficients are all zero.");
        }

        if (_solved)
        {
            // The block already has a full-rank solution: verify the extra equation against it.
            // An inconsistent equation reveals a corrupted source unit or repair and is a conflict.
            byte[] check = new byte[padLen];
            for (int i = 0; i < k; i++)
            {
                byte c = coefficients[i];
                if (c == 0)
                {
                    continue;
                }

                byte[] source = _sources[i];
                for (int t = 0; t < source.Length; t++)
                {
                    check[t] ^= Gf256.Mul(c, source[t]);
                }
            }

            if (!payload.SequenceEqual(check))
            {
                throw Conflict("A repair equation disagrees with the solved block.");
            }

            return RepairIngestStatus.DroppedExcess;
        }

        _claimedK = k;
        for (int i = 0; i < k; i++)
        {
            _lens[i] = lens[i];
        }

        GrowPad(padLen);
        byte[] coeff = new byte[_blockK];
        coefficients.CopyTo(coeff);
        byte[] rhs = new byte[_padLen];
        payload.CopyTo(rhs);
        return IngestEquation(coeff, rhs);
    }

    private RepairIngestStatus IngestEquation(byte[] coeff, byte[] rhs)
    {
        for (int p = 0; p < _blockK; p++)
        {
            byte factor = coeff[p];
            if (factor == 0)
            {
                continue;
            }

            Row? row = _basis[p];
            if (row is null)
            {
                byte inv = Gf256.Inv(factor);
                for (int j = p; j < _blockK; j++)
                {
                    coeff[j] = Gf256.Mul(coeff[j], inv);
                }

                for (int t = 0; t < _padLen; t++)
                {
                    rhs[t] = Gf256.Mul(rhs[t], inv);
                }

                _basis[p] = new Row(coeff, rhs);
                _rank++;
                if (_rank == _blockK)
                {
                    Solve();
                }

                return RepairIngestStatus.Added;
            }

            for (int j = p; j < _blockK; j++)
            {
                coeff[j] ^= Gf256.Mul(factor, row.Coeff[j]);
            }

            for (int t = 0; t < _padLen; t++)
            {
                rhs[t] ^= Gf256.Mul(factor, row.Rhs[t]);
            }
        }

        foreach (byte b in rhs)
        {
            if (b != 0)
            {
                throw Conflict("A dependent repair equation has an inconsistent payload.");
            }
        }

        return RepairIngestStatus.Duplicate;
    }

    private void Solve()
    {
        for (int p = _blockK - 1; p >= 0; p--)
        {
            Row rowP = _basis[p] ?? throw Frame("Block basis is not full rank at its pivot.");
            for (int q = 0; q < p; q++)
            {
                Row? rowQ = _basis[q];
                if (rowQ is null)
                {
                    throw Frame("Block basis is missing a pivot.");
                }

                byte factor = rowQ.Coeff[p];
                if (factor == 0)
                {
                    continue;
                }

                for (int j = p; j < _blockK; j++)
                {
                    rowQ.Coeff[j] ^= Gf256.Mul(factor, rowP.Coeff[j]);
                }

                for (int t = 0; t < _padLen; t++)
                {
                    rowQ.Rhs[t] ^= Gf256.Mul(factor, rowP.Rhs[t]);
                }
            }
        }

        for (int i = 0; i < _blockK; i++)
        {
            int len = _lens[i] ?? throw Frame("Source length is unknown while solving a block.");
            byte[] solution = _basis[i]!.Rhs[..len];
            if (_sources.TryGetValue(i, out byte[]? existing))
            {
                if (!existing.AsSpan().SequenceEqual(solution))
                {
                    throw Conflict("Repair-decoded source disagrees with the directly received source.");
                }
            }
            else
            {
                _sources[i] = solution;
                _decoded.Enqueue(new DecodedSourceUnit(i, solution));
            }
        }

        _solved = true;
        _basis = new Row?[_blockK];
    }

    /// <summary>Applies a known final_units declaration to validate the block length (tail vs full block).</summary>
    /// <returns>True when equations held for a different temporary k were discarded as bad-tail-k.</returns>
    public bool ConfirmFinal(ulong finalUnits)
    {
        if (_finalKnown)
        {
            return false;
        }

        if (finalUnits <= _start)
        {
            if (_sources.Count != 0 || _claimedK != 0)
            {
                throw FinalSize("Block contains data beyond final_units.");
            }

            _blockK = 0;
            _finalKnown = true;
            return _claimedK != 0;
        }

        ulong remaining = finalUnits - _start;
        int required = remaining < (ulong)_capacity ? (int)remaining : _capacity;
        foreach (int index in _sources.Keys)
        {
            if (index >= required)
            {
                throw FinalSize("Source unit lies beyond final_units.");
            }
        }

        bool droppedMismatch = _claimedK != 0 && _claimedK != required;
        _blockK = required;
        _finalKnown = true;
        if (droppedMismatch)
        {
            ResetBasis(required);
            return true;
        }

        if (_solved)
        {
            return false;
        }

        // Pre-FINISH tail equations were stored using the provisional full block width.
        // Once the final size fixes the tail width, shrink the rows and solve the now-complete block.
        if (_basis.Length != _blockK)
        {
            for (int i = 0; i < _basis.Length; i++)
            {
                if (_basis[i] is { } row)
                {
                    row.Coeff = row.Coeff[.._blockK];
                }
            }

            Array.Resize(ref _basis, _blockK);
        }

        if (_rank == _blockK && _blockK > 0)
        {
            Solve();
        }

        return false;
    }

    private void ResetBasis(int dimension)
    {
        _basis = new Row?[dimension];
        _rank = 0;
        _padLen = 0;
        _claimedK = 0;
        _solved = false;

        foreach (KeyValuePair<int, byte[]> pair in _sources)
        {
            if (pair.Key >= dimension)
            {
                continue;
            }

            byte[] coeff = new byte[dimension];
            coeff[pair.Key] = 1;
            GrowPad(pair.Value.Length);
            byte[] rhs = new byte[_padLen];
            pair.Value.CopyTo(rhs);
            IngestEquation(coeff, rhs);
        }
    }
}
