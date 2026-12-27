using System.Buffers.Binary;

namespace TsubasaSharp.Look;

/// <summary>A client's browser-shaped QUIC first flight (two padded Initials carrying one ClientHello).</summary>
public sealed class LookClientFirstFlight
{
    public required byte[] ClientHello { get; init; }
    public required byte[] DestinationConnectionId { get; init; }
    public required byte[] SourceConnectionId { get; init; }
    public required IReadOnlyList<byte[]> Datagrams { get; init; }

    public int TotalBytes
    {
        get
        {
            int total = 0;
            foreach (byte[] datagram in Datagrams)
                total += datagram.Length;
            return total;
        }
    }
}

internal static class QuicClientInitial
{
    public static byte[] SealClientInitial(
        QuicInitialKeys clientKeys,
        ReadOnlySpan<byte> dcid,
        ReadOnlySpan<byte> scid,
        ulong packetNumber,
        ReadOnlySpan<byte> frames,
        int targetSize,
        ReadOnlySpan<byte> token = default,
        int packetNumberLength = 1)
    {
        if (packetNumberLength is < 1 or > 4)
            throw new ArgumentOutOfRangeException(nameof(packetNumberLength), packetNumberLength, "QUIC packet numbers occupy one to four bytes.");
        if (packetNumberLength < 4 && packetNumber >= (1UL << (packetNumberLength * 8)))
            throw new ArgumentOutOfRangeException(nameof(packetNumber), packetNumber, "Packet number does not fit its encoded length.");
        int overhead = QuicPacketLayout.InitialHeaderLength(dcid.Length, scid.Length) + token.Length + QuicVarInt.EncodedSize((ulong)token.Length) - 1 + (packetNumberLength - 1);
        int room = targetSize - overhead - LookShapeLimits.TagLength;
        if (room < 4 || frames.Length > room)
            throw new ArgumentException($"Initial target size {targetSize} cannot hold {frames.Length} frame bytes.", nameof(targetSize));
        int lengthValue = packetNumberLength + room + LookShapeLimits.TagLength;
        if (lengthValue > QuicPacketLayout.MaxTwoByteLengthValue)
            throw new ArgumentOutOfRangeException(nameof(targetSize), targetSize, "Initial packet exceeds the two-byte Length field limit.");

        var payload = new ByteBuffer(room);
        payload.WriteBytes(frames);
        payload.WritePadding(room - payload.Length);

        var header = new ByteBuffer(overhead);
        header.WriteByte((byte)(0xc0 | (packetNumberLength - 1)));
        header.WriteUInt32(1);
        header.WriteByte((byte)dcid.Length);
        header.WriteBytes(dcid);
        header.WriteByte((byte)scid.Length);
        header.WriteBytes(scid);
        header.WriteVarInt((ulong)token.Length);
        header.WriteBytes(token);
        header.WriteVarInt((ulong)lengthValue, 2);
        for (int j = 0; j < packetNumberLength; j++)
            header.WriteByte((byte)(packetNumber >> (8 * (packetNumberLength - 1 - j))));
        byte[] packet = clientKeys.Seal(header.WrittenSpan, packetNumberLength, packetNumber, payload.WrittenSpan);
        if (packet.Length != targetSize)
            throw new InvalidOperationException("Client Initial packet length mismatch.");
        return packet;
    }

    public static byte[][] Assemble(ReadOnlySpan<byte> hello, ReadOnlySpan<byte> dcid, ReadOnlySpan<byte> scid, int datagramSize)
        => Assemble(hello, dcid, scid, datagramSize, 0, default);

    /// <summary>Builds a fresh Initial flight for the same ClientHello starting at <paramref name="firstPacketNumber"/>.</summary>
    public static byte[][] Assemble(ReadOnlySpan<byte> hello, ReadOnlySpan<byte> dcid, ReadOnlySpan<byte> scid, int datagramSize, int firstPacketNumber, ReadOnlySpan<byte> token = default, ILookRandom? random = null)
    {
        random ??= SystemLookRandom.Shared;
        if (datagramSize < LookShapeLimits.MinClientDatagramSize)
            throw new ArgumentOutOfRangeException(nameof(datagramSize), datagramSize, "A client Initial datagram must be at least 1200 bytes.");
        if (dcid.Length > 20 || scid.Length > 20)
            throw new ArgumentException("QUIC connection IDs are at most 20 bytes.");
        if (hello.Length == 0 || hello.Length > LookShapeLimits.MaxCryptoStreamBytes)
            throw new ArgumentException("ClientHello length is outside the supported range.", nameof(hello));
        if (firstPacketNumber < 0 || firstPacketNumber > 253)
            throw new ArgumentOutOfRangeException(nameof(firstPacketNumber), firstPacketNumber, "The browser-shaped first flight needs two consecutive one-byte packet numbers.");

        int overhead = QuicPacketLayout.InitialHeaderLength(dcid.Length, scid.Length) + token.Length + QuicVarInt.EncodedSize((ulong)token.Length) - 1;
        int room = datagramSize - overhead - LookShapeLimits.TagLength;
        if (room < 128)
            throw new ArgumentException("Datagram size leaves too little room for Initial frames.", nameof(datagramSize));
        if (1 + room + LookShapeLimits.TagLength > QuicPacketLayout.MaxTwoByteLengthValue)
            throw new ArgumentOutOfRangeException(nameof(datagramSize), datagramSize, "Client Initial packet exceeds the two-byte Length field limit.");

        // A browser hello occupies two Initials. The first carries a random initial
        // prefix and the final suffix; the second carries everything in between.
        int prefix = 55 + Pick(random, 86 - 55 + 1);
        int firstCryptoBytes = hello.Length / 2;
        int suffixBytes = firstCryptoBytes - prefix;
        if (suffixBytes < 1 || prefix + suffixBytes >= hello.Length)
            throw new ArgumentException("ClientHello is too short for the two-packet browser split.", nameof(hello));

        var firstRegions = new List<(int Offset, int Length)>
        {
            (0, prefix),
            (hello.Length - suffixBytes, suffixBytes),
        };
        var secondRegions = new List<(int Offset, int Length)>
        {
            (prefix, hello.Length - suffixBytes - prefix),
        };

        (QuicInitialKeys clientKeys, _) = QuicInitialKeys.Derive(dcid);
        byte[] firstFrames = BuildFrames(hello, firstRegions, room, random);
        byte[] first = SealClientInitial(clientKeys, dcid, scid, (ulong)firstPacketNumber, firstFrames, datagramSize, token);
        // The second Initial uses a two-byte packet number, costing one more header byte.
        byte[] secondFrames = BuildFrames(hello, secondRegions, room - 1, random);
        byte[] second = SealClientInitial(clientKeys, dcid, scid, (ulong)(firstPacketNumber + 1), secondFrames, datagramSize, token, packetNumberLength: 2);
        return [first, second];
    }

    private static byte[] BuildFrames(ReadOnlySpan<byte> hello, List<(int Offset, int Length)> regions, int room, ILookRandom random)
    {
        var chunks = new List<(int Offset, int Length)>();
        for (int i = 0; i < regions.Count; i++)
        {
            // The prefix is commonly made of several tiny cuts, while the larger
            // contiguous regions use a handful of cuts each.
            int maxParts = regions[i].Length < 128 ? 8 : 5;
            Split(hello, regions[i].Offset, regions[i].Length, random, maxParts, chunks);
        }

        int cryptoBytes = 0;
        foreach ((int offset, int length) in chunks)
            cryptoBytes += QuicFrames.CryptoFrameSize(offset, length);
        if (cryptoBytes > room - 2)
            throw new InvalidOperationException("ClientHello cryptographic chunks do not fit the browser Initial shape.");

        int slack = room - cryptoBytes;
        int pingCount = slack > 4 ? 1 + Pick(random, Math.Min(5, slack - 2)) : 0;
        int paddingBytes = slack - pingCount;
        var paddingRuns = new List<int>();
        if (paddingBytes > 0)
        {
            int runs = 1 + Pick(random, Math.Min(3, paddingBytes));
            int remaining = paddingBytes;
            for (int left = runs; left > 1; left--)
            {
                int take = 1 + Pick(random, remaining - (left - 1));
                paddingRuns.Add(take);
                remaining -= take;
            }
            paddingRuns.Add(remaining);
        }

        var frames = new List<(byte Kind, int Offset, int Length)>();
        foreach ((int offset, int length) in chunks)
            frames.Add((1, offset, length)); // CRYPTO
        for (int i = 0; i < pingCount; i++)
            frames.Add((2, 0, 0)); // PING
        foreach (int run in paddingRuns)
            frames.Add((3, 0, run)); // PADDING
        for (int i = frames.Count - 1; i > 0; i--)
        {
            int j = Pick(random, i + 1);
            (frames[i], frames[j]) = (frames[j], frames[i]);
        }

        var payload = new ByteBuffer(room);
        foreach ((byte kind, int offset, int length) in frames)
        {
            if (kind == 1)
                QuicFrames.WriteCrypto(payload, offset, hello.Slice(offset, length));
            else if (kind == 2)
                payload.WriteByte(QuicFrames.FramePing);
            else
                payload.WritePadding(length);
        }
        if (payload.Length != room)
            throw new InvalidOperationException("Browser Initial frames did not fill the expected payload room.");
        return payload.WrittenSpan.ToArray();
    }

    private static void Split(ReadOnlySpan<byte> hello, int start, int length, ILookRandom random, int maxParts, List<(int Offset, int Length)> output)
    {
        int parts = 1 + Pick(random, Math.Min(maxParts, length));
        int offset = start;
        int remaining = length;
        for (int left = parts; left > 1; left--)
        {
            int take = 1 + Pick(random, remaining - (left - 1));
            output.Add((offset, take));
            offset += take;
            remaining -= take;
        }
        if (remaining > 0)
            output.Add((offset, remaining));
    }

    private static int Pick(ILookRandom random, int count)
    {
        Span<byte> bytes = stackalloc byte[4];
        random.Fill(bytes);
        return (int)(BinaryPrimitives.ReadUInt32BigEndian(bytes) % (uint)count);
    }
}

/// <summary>Builds the client's first flight: two 1250-byte Initial packets, 8-byte random DCID, no SCID.</summary>
public static class QuicClientFirstFlight
{
    public const int DefaultDatagramSize = 1250;
    public const int ConnectionIdLength = 8;

    public static LookClientFirstFlight Build(string serverName, ILookRandom? random = null, int datagramSize = DefaultDatagramSize)
    {
        random ??= SystemLookRandom.Shared;
        byte[] dcid = new byte[ConnectionIdLength];
        random.Fill(dcid);
        byte[] scid = [];
        byte[] hello = QuicHybridClientHello.Build(serverName, random);
        byte[][] datagrams = QuicClientInitial.Assemble(hello, dcid, scid, datagramSize, 0, default, random);
        return new LookClientFirstFlight
        {
            ClientHello = hello,
            DestinationConnectionId = dcid,
            SourceConnectionId = scid,
            Datagrams = datagrams,
        };
    }
}
