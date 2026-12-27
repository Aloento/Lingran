using System.Buffers.Binary;
using TsubasaSharp.Crypto.Fec;
using Xunit;

namespace TsubasaSharp.Transport.Tests;

public sealed class HandshakePiecesTests
{
    private static byte[] Pattern(int length, int seed = 7)
    {
        byte[] value = new byte[length];
        uint x = (uint)seed;
        for (int i = 0; i < value.Length; i++)
        {
            x = unchecked(x * 1664525u + 1013904223u);
            value[i] = (byte)(x >> 24);
        }
        return value;
    }

    [Theory]
    [InlineData(8, 1184)]
    [InlineData(9, 1184)]
    [InlineData(10, 1184)]
    [InlineData(8, 1088)]
    [InlineData(9, 1088)]
    [InlineData(10, 1088)]
    public void Split_ZeroPads_AndReassemblesFromSourcesInAnyOrder(int sourcesByte, int valueLength)
    {
        byte sources = (byte)sourcesByte;
        byte[] value = Pattern(valueLength);
        byte[][] pieces = HandshakePieces.Split(value, sources);
        Assert.Equal(sources, pieces.Length);
        int expectedLength = (valueLength + sources - 1) / sources;
        Assert.All(pieces, p => Assert.Equal(expectedLength, p.Length));
        int padded = expectedLength * sources - valueLength;
        Assert.InRange(padded, 0, sources - 1);
        if (padded > 0) Assert.All(pieces[^1][^padded..], b => Assert.Equal(0, b));
        var assembler = new HandshakePieceAssembler(valueLength);
        for (int i = sources - 1; i > 0; i--)
            Assert.Equal(HandshakePieceResult.Added, assembler.TryAdd(new HandshakePiece(sources, (byte)i, pieces[i])));
        Assert.False(assembler.IsComplete);
        Assert.Equal(HandshakePieceResult.Complete, assembler.TryAdd(new HandshakePiece(sources, 0, pieces[0])));
        Assert.Equal(value, assembler.Value);
        Assert.Equal(sources, assembler.ReceivedCount);
    }

    [Theory]
    [InlineData(8)]
    [InlineData(9)]
    [InlineData(10)]
    public void RepairPieces_RebuildDroppedSources_BySpecificationFormula(int sourcesByte)
    {
        byte sources = (byte)sourcesByte;
        byte[] value = Pattern(1184, sourcesByte);
        byte[][] pieces = HandshakePieces.Split(value, sources);
        byte[] repair0 = HandshakePieces.Repair(sources, sources, pieces);
        byte[] repair1 = HandshakePieces.Repair(sources, (byte)(sources + 1), pieces);
        Assert.Equal(pieces[0].Length + 2, repair0.Length);
        Assert.Equal((ushort)pieces[0].Length, BinaryPrimitives.ReadUInt16BigEndian(repair0));
        Assert.Equal((ushort)pieces[0].Length, BinaryPrimitives.ReadUInt16BigEndian(repair1));
        byte[] coeff0 = ReferenceCoefficients(sources, 0);
        byte[] coeff1 = ReferenceCoefficients(sources, 1);
        for (int k = 0; k < pieces[0].Length; k++)
        {
            byte a = 0, b = 0;
            for (int s = 0; s < sources; s++)
            {
                a ^= Gf(pieces[s][k], coeff0[s]);
                b ^= Gf(pieces[s][k], coeff1[s]);
            }
            Assert.Equal(a, repair0[2 + k]);
            Assert.Equal(b, repair1[2 + k]);
        }
        Assert.Equal(coeff0, HandshakePieces.RepairCoefficients(sources, 0));
        Assert.Equal(coeff1, HandshakePieces.RepairCoefficients(sources, 1));

        var assembler = new HandshakePieceAssembler(1184);
        for (int i = 0; i < sources - 2; i++)
            Assert.Equal(HandshakePieceResult.Added, assembler.TryAdd(new HandshakePiece(sources, (byte)i, pieces[i])));
        Assert.Equal(HandshakePieceResult.Added, assembler.TryAdd(new HandshakePiece(sources, sources, repair0)));
        Assert.Equal(HandshakePieceResult.Complete, assembler.TryAdd(new HandshakePiece(sources, (byte)(sources + 1), repair1)));
        Assert.Equal(value, assembler.Value);
    }

    [Fact]
    public void RepairsAlone_RebuildTheWholeValue()
    {
        byte[] value = Pattern(1088, 3);
        byte[][] pieces = HandshakePieces.Split(value, 10);
        var assembler = new HandshakePieceAssembler(1088);
        for (int r = 0; r < 9; r++)
            Assert.Equal(HandshakePieceResult.Added, assembler.TryAdd(new HandshakePiece(10, (byte)(10 + r), HandshakePieces.Repair(10, (byte)(10 + r), pieces))));
        Assert.False(assembler.IsComplete);
        Assert.Equal(HandshakePieceResult.Complete, assembler.TryAdd(new HandshakePiece(10, 19, HandshakePieces.Repair(10, 19, pieces))));
        Assert.Equal(value, assembler.Value);
    }

    [Fact]
    public void DuplicateWhich_IsNeverReplaced_EvenWithConflictingBytes()
    {
        byte[] value = Pattern(1184, 11);
        byte[][] pieces = HandshakePieces.Split(value, 8);
        var assembler = new HandshakePieceAssembler(1184);
        Assert.Equal(HandshakePieceResult.Added, assembler.TryAdd(new HandshakePiece(8, 3, pieces[3])));
        byte[] conflicting = (byte[])pieces[3].Clone();
        conflicting[0] ^= 0xFF;
        Assert.Equal(HandshakePieceResult.Duplicate, assembler.TryAdd(new HandshakePiece(8, 3, conflicting)));
        Assert.Equal(1, assembler.KnownSources);
        Assert.Equal(1, assembler.ReceivedCount);
        for (int i = 0; i < 8; i++)
        {
            if (i == 3) continue;
            HandshakePieceResult result = assembler.TryAdd(new HandshakePiece(8, (byte)i, pieces[i]));
            Assert.Equal(i == 7 ? HandshakePieceResult.Complete : HandshakePieceResult.Added, result);
        }
        Assert.Equal(value, assembler.Value);
        Assert.Equal(HandshakePieceResult.Duplicate, assembler.TryAdd(new HandshakePiece(8, 8, HandshakePieces.Repair(8, 8, pieces))));
    }

    [Fact]
    public void Malformed_shapes_and_source_count_mismatches_are_rejected()
    {
        byte[] value = Pattern(1184, 5);
        byte[][] eight = HandshakePieces.Split(value, 8);
        byte[] src8 = eight[0];
        var assembler = new HandshakePieceAssembler(1184);
        Assert.Equal(HandshakePieceResult.Rejected, assembler.TryAdd(new HandshakePiece(8, 0, src8[..^1])));
        Assert.Equal(HandshakePieceResult.Rejected, assembler.TryAdd(new HandshakePiece(7, 0, src8)));
        Assert.Equal(HandshakePieceResult.Rejected, assembler.TryAdd(new HandshakePiece(9, 0, src8)));
        Assert.Equal(0, assembler.ReceivedCount);
        Assert.Equal(HandshakePieceResult.Added, assembler.TryAdd(new HandshakePiece(8, 0, src8)));
        byte[] repair = HandshakePieces.Repair(8, 8, eight);
        Assert.Equal(HandshakePieceResult.Rejected, assembler.TryAdd(new HandshakePiece(9, 8, repair)));
        byte[] badPrefix = (byte[])repair.Clone();
        badPrefix[0] ^= 0x01;
        Assert.Equal(HandshakePieceResult.Rejected, assembler.TryAdd(new HandshakePiece(8, 8, badPrefix)));
        Assert.Equal(HandshakePieceResult.Rejected, assembler.TryAdd(new HandshakePiece(8, 0, repair)));
        Assert.Equal(1, assembler.KnownSources);
    }

    [Fact]
    public void HandshakeCodec_RoundTripsThePieceField_AndRejectsMalformedPieces()
    {
        byte[] clientEphemeral = Pattern(32, 21);
        byte[][] pieces = HandshakePieces.Split(Pattern(1184, 23), 9);
        byte[] offered = Pattern(0);
        long timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var options = new TransportOptions { Psk = TestSupport.Psk };
        byte[] init = HandshakeCodec.BuildInit(TestSupport.Psk, clientEphemeral, timestamp, LatestCapabilities.Version, LatestCapabilities.Version,
            LatestCapabilities.OfferedBy(options), HandshakePieces.EncodeField(9, 4, pieces[4]));
        Assert.InRange(init.Length, 128, 280);
        Assert.Equal(HandshakeError.None, HandshakeCodec.TryParseInit(init, TestSupport.Psk, out HandshakeInitMessage? parsed));
        Assert.NotNull(parsed);
        Assert.NotNull(parsed!.Piece);
        Assert.Equal(9, parsed.Piece!.Sources);
        Assert.Equal(4, parsed.Piece.Which);
        Assert.Equal(pieces[4], parsed.Piece.Data);
        Assert.Equal(clientEphemeral, parsed.Ephemeral);

        byte[] serverEphemeral = Pattern(32, 24);
        byte[][] ciphertextSources = HandshakePieces.Split(Pattern(1088, 25), 8);
        byte[] ciphertextRepair = HandshakePieces.Repair(8, 12, ciphertextSources);
        byte[] response = HandshakeCodec.BuildResponse(TestSupport.Psk, clientEphemeral, serverEphemeral, timestamp, 41, LatestCapabilities.Version,
            LatestCapabilities.OfferedBy(options), HandshakePieces.EncodeField(8, 12, ciphertextRepair));
        Assert.InRange(response.Length, 128, 280);
        Assert.Equal(HandshakeError.None, HandshakeCodec.TryParseResponse(response, TestSupport.Psk, clientEphemeral, out HandshakeResponseMessage? resp));
        Assert.Equal(8, resp!.Piece!.Sources);
        Assert.Equal(12, resp.Piece.Which);
        Assert.Equal(ciphertextRepair, resp.Piece.Data);
        Assert.Equal(41u, resp.SessionId);
        Assert.Equal(serverEphemeral, resp.Ephemeral);

        byte[] badN = HandshakeCodec.BuildInit(TestSupport.Psk, clientEphemeral, timestamp, LatestCapabilities.Version, LatestCapabilities.Version,
            LatestCapabilities.OfferedBy(options), new byte[] { 5, 5, 7, 0, 1, 2, 3 });
        Assert.Equal(HandshakeError.Malformed, HandshakeCodec.TryParseInit(badN, TestSupport.Psk, out _));
        byte[] field = new byte[] { 5, 4, 8, 0, 9, 9 };
        byte[] duplicate = HandshakeCodec.BuildInit(TestSupport.Psk, clientEphemeral, timestamp, LatestCapabilities.Version, LatestCapabilities.Version,
            LatestCapabilities.OfferedBy(options), field.Concat(field).ToArray());
        Assert.Equal(HandshakeError.Malformed, HandshakeCodec.TryParseInit(duplicate, TestSupport.Psk, out _));
        _ = offered;
    }

    private static byte[] ReferenceCoefficients(int sources, int repairIndex)
    {
        // PROTOCOL.md 5.11 short-form seed for generation 0.
        ulong z = (ulong)(uint)repairIndex;
        z ^= z >> 33; z *= 0xff51afd7ed558ccdUL; z ^= z >> 33; z *= 0xc4ceb9fe1a85ec53UL; z ^= z >> 33;
        uint seed = (uint)z;
        ulong x = unchecked((ulong)seed * 0x9e3779b97f4a7c15UL);
        byte[] coeff = new byte[sources];
        for (int offset = 0; offset < sources; offset += 8)
        {
            x = unchecked(x + 0x9e3779b97f4a7c15UL);
            ulong w = x;
            w = unchecked((w ^ (w >> 30)) * 0xbf58476d1ce4e5b9UL);
            w = unchecked((w ^ (w >> 27)) * 0x94d049bb133111ebUL);
            w ^= w >> 31;
            for (int b = 0; b < 8 && offset + b < sources; b++)
            {
                byte c = (byte)(w >> (8 * b));
                coeff[offset + b] = c == 0 ? (byte)1 : c;
            }
        }
        return coeff;
    }

    private static byte Gf(byte a, byte b)
    {
        int p = 0;
        int x = a, y = b;
        for (int i = 0; i < 8; i++)
        {
            if ((y & 1) != 0) p ^= x;
            y >>= 1;
            x <<= 1;
            if ((x & 0x100) != 0) x ^= 0x11D;
        }
        return (byte)p;
    }
}
