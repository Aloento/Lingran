using System.Buffers.Binary;
using TsubasaSharp.Crypto.Fec;

namespace TsubasaSharp.Transport;

/// <summary>One handshake 'piece' field (PROTOCOL.md 3.7): n u8 | which u8 | piece bytes.</summary>
internal sealed record HandshakePiece(byte Sources, byte Which, byte[] Data);

internal enum HandshakePieceResult
{
    Rejected,
    Added,
    Duplicate,
    Complete,
    LimitReached,
}

/// <summary>
/// In-pieces handshake value handling and bounded erasure decoding (PROTOCOL.md 3.7). A value is
/// zero-padded and split into n equal sources (n 8..10); piece n+i is a repair of those sources
/// using the short-form seed of generation 0 and the splitmix64 coefficient stream. No state is
/// kept for pieces outside the n sources and the bounded repair set.
/// </summary>
internal static class HandshakePieces
{
    public const int FieldType = 5;
    public const int MinSources = 8;
    public const int MaxSources = 10;
    public const int MaxRepairs = 24;
    private const ulong Golden = 0x9e3779b97f4a7c15UL;

    public static int SourceLength(int valueLength, int sources) => (valueLength + sources - 1) / sources;

    public static byte[][] Split(ReadOnlySpan<byte> value, byte sources)
    {
        if (sources < MinSources || sources > MaxSources) throw new ArgumentOutOfRangeException(nameof(sources));
        int length = SourceLength(value.Length, sources);
        var all = new byte[sources][];
        for (int i = 0; i < sources; i++)
        {
            all[i] = new byte[length];
            int start = i * length;
            if (start < value.Length) value[start..Math.Min(value.Length, start + length)].CopyTo(all[i]);
        }
        return all;
    }

    /// <summary>Encodes the field 5 TLV (type, length, n, which, piece) for a handshake extra field.</summary>
    public static byte[] EncodeField(byte sources, byte which, ReadOnlySpan<byte> data)
    {
        if (sources < MinSources || sources > MaxSources) throw new ArgumentOutOfRangeException(nameof(sources));
        if (data.Length + 2 > byte.MaxValue) throw new ArgumentOutOfRangeException(nameof(data));
        var field = new byte[4 + data.Length];
        field[0] = FieldType;
        field[1] = (byte)(data.Length + 2);
        field[2] = sources;
        field[3] = which;
        data.CopyTo(field.AsSpan(4));
        return field;
    }

    /// <summary>Checks a parsed piece against the expected value size, including the u16 length of a repair symbol.</summary>
    public static bool MatchesShape(HandshakePiece piece, int valueLength)
    {
        if (piece.Sources < MinSources || piece.Sources > MaxSources) return false;
        int sourceLength = SourceLength(valueLength, piece.Sources);
        if (piece.Which < piece.Sources) return piece.Data.Length == sourceLength;
        return piece.Data.Length == sourceLength + 2
            && piece.Data[0] == (byte)(sourceLength >> 8)
            && piece.Data[1] == (byte)sourceLength;
    }

    public static byte[] RepairCoefficients(int sources, int repairIndex)
    {
        if (sources < MinSources || sources > MaxSources) throw new ArgumentOutOfRangeException(nameof(sources));
        if (repairIndex < 0 || repairIndex > byte.MaxValue - MinSources) throw new ArgumentOutOfRangeException(nameof(repairIndex));
        uint seed = FecStripeEncoder.RepairSeed(0, repairIndex);
        var coefficients = new byte[sources];
        unchecked
        {
            ulong x = (ulong)seed * Golden;
            for (int i = 0; i < sources; i += 8)
            {
                x += Golden;
                ulong z = x;
                z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9UL;
                z = (z ^ (z >> 27)) * 0x94d049bb133111ebUL;
                z ^= z >> 31;
                for (int k = 0; k < 8 && i + k < sources; k++)
                {
                    byte c = (byte)(z >> (8 * k));
                    coefficients[i + k] = c == 0 ? (byte)1 : c;
                }
            }
        }
        return coefficients;
    }

    /// <summary>Builds a repair of the equal-length source pieces for a which value at or above n.</summary>
    public static byte[] Repair(byte sources, byte which, byte[][] sourcePieces)
    {
        if (which < sources) throw new ArgumentOutOfRangeException(nameof(which));
        int sourceLength = sourcePieces[0].Length;
        byte[] coefficients = RepairCoefficients(sources, which - sources);
        var repair = new byte[sourceLength + 2];
        BinaryPrimitives.WriteUInt16BigEndian(repair, (ushort)sourceLength);
        for (int i = 0; i < sources; i++)
        {
            byte c = coefficients[i];
            for (int j = 0; j < sourceLength; j++)
                repair[2 + j] ^= GaloisField256.Multiply(c, sourcePieces[i][j]);
        }
        return repair;
    }

    /// <summary>Validates an inbound piece's shape without allocating decoder state.</summary>
    public static bool IsValidPiece(HandshakePiece piece, int valueLength) => MatchesShape(piece, valueLength);
}

/// <summary>
/// Bounded in-pieces decoder. Source pieces and at most 24 distinct repair equations are kept;
/// every accepted piece triggers a small GF(256) Gauss-Jordan solve once n equations are held.
/// Duplicate which values never change stored data. On completion Value is the exact value.
/// </summary>
internal sealed class HandshakePieceAssembler
{
    private sealed class RepairRow
    {
        public required byte[] Coefficients { get; init; }
        public required byte[] Payload { get; init; }
    }

    private readonly int _valueLength;
    private readonly byte[]?[] _sources = new byte[HandshakePieces.MaxSources][];
    private readonly List<RepairRow> _repairs = new();
    private readonly HashSet<byte> _seen = new();
    private byte _sourcesCount;
    private int _knownSources;
    private byte[]? _value;

    public HandshakePieceAssembler(int valueLength)
    {
        if (valueLength <= 0) throw new ArgumentOutOfRangeException(nameof(valueLength));
        _valueLength = valueLength;
    }

    public bool IsComplete => _value is not null;
    public byte[]? Value => _value;
    public int ReceivedCount => _seen.Count;
    public int KnownSources => _knownSources;
    public int Sources => _sourcesCount;
    public int ReceivedRepairs => _repairs.Count;

    public HandshakePieceResult TryAdd(HandshakePiece piece)
    {
        if (!HandshakePieces.MatchesShape(piece, _valueLength)) return HandshakePieceResult.Rejected;
        if (_sourcesCount != 0 && piece.Sources != _sourcesCount) return HandshakePieceResult.Rejected;
        if (_seen.Contains(piece.Which)) return HandshakePieceResult.Duplicate;
        if (_value is not null) return HandshakePieceResult.Duplicate;
        int sourceLength = HandshakePieces.SourceLength(_valueLength, piece.Sources);
        if (piece.Which < piece.Sources)
        {
            _sourcesCount = piece.Sources;
            _sources[piece.Which] = piece.Data;
            _knownSources++;
            _seen.Add(piece.Which);
        }
        else
        {
            if (_repairs.Count >= HandshakePieces.MaxRepairs) return HandshakePieceResult.LimitReached;
            _sourcesCount = piece.Sources;
            _repairs.Add(new RepairRow
            {
                Coefficients = HandshakePieces.RepairCoefficients(piece.Sources, piece.Which - piece.Sources),
                Payload = piece.Data.AsSpan(2).ToArray(),
            });
            _seen.Add(piece.Which);
        }
        if (_knownSources == _sourcesCount && _sourcesCount != 0)
        {
            var value = new byte[_valueLength];
            for (int i = 0; i < _sourcesCount; i++)
            {
                int start = i * sourceLength;
                int take = Math.Min(sourceLength, _valueLength - start);
                if (take > 0) _sources[i]!.AsSpan(0, take).CopyTo(value.AsSpan(start));
            }
            _value = value;
            return HandshakePieceResult.Complete;
        }
        if (_sourcesCount == 0 || _knownSources + _repairs.Count < _sourcesCount) return HandshakePieceResult.Added;
        byte[]? solved = TrySolve(sourceLength);
        if (solved == null) return HandshakePieceResult.Added;
        _value = solved;
        return HandshakePieceResult.Complete;
    }

    private byte[]? TrySolve(int sourceLength)
    {
        int n = _sourcesCount;
        int rowsCount = _knownSources + _repairs.Count;
        int columns = n + sourceLength;
        var rows = new byte[rowsCount][];
        int at = 0;
        for (int i = 0; i < n; i++)
        {
            if (_sources[i] is not byte[] source) continue;
            var row = new byte[columns];
            row[i] = 1;
            source.CopyTo(row.AsSpan(n));
            rows[at++] = row;
        }
        foreach (RepairRow repair in _repairs)
        {
            var row = new byte[columns];
            repair.Coefficients.CopyTo(row, 0);
            repair.Payload.CopyTo(row.AsSpan(n));
            rows[at++] = row;
        }
        int rank = 0;
        for (int col = 0; col < n && rank < rowsCount; col++)
        {
            int pivot = -1;
            for (int r = rank; r < rowsCount; r++)
                if (rows[r][col] != 0) { pivot = r; break; }
            if (pivot < 0) continue;
            if (pivot != rank) (rows[pivot], rows[rank]) = (rows[rank], rows[pivot]);
            byte inverse = GaloisField256.Inverse(rows[rank][col]);
            if (inverse != 1)
            {
                for (int c = col; c < columns; c++)
                    rows[rank][c] = GaloisField256.Multiply(inverse, rows[rank][c]);
            }
            for (int r = 0; r < rowsCount; r++)
            {
                if (r == rank) continue;
                byte factor = rows[r][col];
                if (factor == 0) continue;
                for (int c = col; c < columns; c++)
                    rows[r][c] ^= GaloisField256.Multiply(factor, rows[rank][c]);
            }
            rank++;
        }
        if (rank != n) return null;
        var value = new byte[_valueLength];
        for (int i = 0; i < n; i++)
        {
            int start = i * sourceLength;
            int take = Math.Min(sourceLength, _valueLength - start);
            if (take > 0) rows[i].AsSpan(n, take).CopyTo(value.AsSpan(start));
        }
        return value;
    }
}
