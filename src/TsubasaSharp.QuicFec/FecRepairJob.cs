namespace TsubasaSharp.QuicFec;

/// <summary>
/// Immutable snapshot of one parity row. The sender creates jobs under its serialization gate;
/// adapters encode them outside that gate and then enqueue the resulting DATAGRAM bytes.
/// </summary>
public sealed class FecRepairJob
{
    private readonly byte[] _data;

    internal FecRepairJob(uint flowId, uint blockId, int k, int width, int paritySeq, byte[] data)
    {
        FlowId = flowId;
        BlockId = blockId;
        K = k;
        Width = width;
        ParitySeq = paritySeq;
        _data = data;
    }

    /// <summary>Flow identifier carried in the DATAGRAM header.</summary>
    public uint FlowId { get; }
    /// <summary>Block identifier carried in the DATAGRAM header.</summary>
    public uint BlockId { get; }
    /// <summary>Number of data symbols in the block.</summary>
    public int K { get; }
    /// <summary>Logical symbol width W.</summary>
    public int Width { get; }
    /// <summary>Zero-based repair row within the block.</summary>
    public int ParitySeq { get; }

    /// <summary>Returns the exact encoded DATAGRAM length for this repair row.</summary>
    public int EncodedLength => QuicFecProtocol.DatagramHeaderLength + Width;

    /// <summary>Encodes this row into <paramref name="destination"/> and returns the bytes written.</summary>
    public int Encode(Span<byte> destination)
    {
        if (destination.Length < EncodedLength) throw new ArgumentException("Destination is too small for the repair datagram.", nameof(destination));
        Span<byte> parity = destination.Slice(QuicFecProtocol.DatagramHeaderLength, Width);
        parity.Clear();
        for (int i = 0; i < K; i++)
        {
            byte coefficient = CauchyReedSolomon.GetCoefficient(K, ParitySeq, i);
            GaloisField256.MultiplyAdd(coefficient, _data.AsSpan(i * Width, Width), parity);
        }
        var header = new FecDatagramHeader(
            QuicFecProtocol.Version,
            FecDatagramType.Repair,
            FecDatagramMode.Tcp,
            (byte)K,
            FlowId,
            BlockId,
            (ushort)(K + ParitySeq),
            (ushort)Width,
            0,
            0);
        FecDatagramCodec.Encode(header, parity, destination);
        return header.TotalLength;
    }
}
