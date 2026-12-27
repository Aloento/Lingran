using System.Buffers.Binary;
using System.Text;
using Xunit;

namespace TsubasaSharp.Look.Tests;

public sealed class ClientFlightTests
{
    [Fact]
    public void Build_Default_IsTwoPaddedInitialsWithHybridHello()
    {
        LookClientFirstFlight flight = QuicClientFirstFlight.Build("Example.test.", new SequenceRandom());
        Assert.Equal(2, flight.Datagrams.Count);
        Assert.All(flight.Datagrams, d => Assert.Equal(1250, d.Length));
        Assert.Equal(2500, flight.TotalBytes);
        Assert.Equal(8, flight.DestinationConnectionId.Length);
        Assert.Equal(new byte[] { 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x60, 0x61 }, flight.DestinationConnectionId);
        Assert.Empty(flight.SourceConnectionId);
        Assert.Equal(0x01, flight.ClientHello[0]);
        // RFC 9001 section 8.4: QUIC ClientHello MUST NOT use TLS middlebox compatibility mode.
        Assert.Equal(0, flight.ClientHello[4 + 2 + 32]); // empty legacy_session_id (length byte)
        int helloBody = (flight.ClientHello[1] << 16) | (flight.ClientHello[2] << 8) | flight.ClientHello[3];
        Assert.Equal(flight.ClientHello.Length - 4, helloBody);
        Assert.True(flight.ClientHello.Length > 1250);
        Assert.True(flight.ClientHello.Length < 2500);

        Dictionary<ushort, byte[]> extensions = ClientHelloParser.Extensions(flight.ClientHello);
        byte[] sni = extensions[0x0000];
        Assert.Equal(0, sni[2]);
        int nameLength = BinaryPrimitives.ReadUInt16BigEndian(sni.AsSpan(3, 2));
        Assert.Equal(3 + nameLength, BinaryPrimitives.ReadUInt16BigEndian(sni.AsSpan(0, 2)));
        Assert.Equal(5 + nameLength, sni.Length);
        Assert.Equal("example.test", Encoding.ASCII.GetString(sni, 5, nameLength));
        Assert.Equal(new byte[] { 0x02, 0x03, 0x04 }, extensions[0x002b]);
        Assert.Equal(new ushort[] { 0x11ec, 0x001d, 0x0017, 0x0018 }, ClientHelloParser.Groups(extensions[0x000a]));
        Assert.Equal(new byte[] { 0x01, 0x01 }, extensions[0x002d]);
        Assert.Equal(new byte[] { 0x00, 0x03, 0x02, (byte)'h', (byte)'3' }, extensions[0x0010]);
        Assert.True(extensions[0x000d].Length > 4);

        (ushort Group, int Length, int Offset)[] shares = ClientHelloParser.KeyShares(extensions[0x0033]);
        Assert.Equal(2, shares.Length);
        Assert.Equal(0x11ec, shares[0].Group);
        Assert.Equal(QuicHybridClientHello.HybridClientShareLength, shares[0].Length);
        Assert.Equal(1216, shares[0].Length);
        Assert.Equal(0x001d, shares[1].Group);
        Assert.Equal(32, shares[1].Length);
        Assert.Contains(flight.ClientHello.Skip(shares[0].Offset).Take(shares[0].Length), b => b != 0);
        Assert.Contains(flight.ClientHello.Skip(shares[1].Offset).Take(shares[1].Length), b => b != 0);

        byte[] transportParameters = extensions[0x0039];
        var parameters = new Dictionary<ulong, ulong[]>();
        int tpOffset = 0;
        while (tpOffset < transportParameters.Length)
        {
            ulong id = ReadQuicVarInt(transportParameters, ref tpOffset);
            ulong length = ReadQuicVarInt(transportParameters, ref tpOffset);
            int end = checked(tpOffset + (int)length);
            var values = new List<ulong>();
            while (tpOffset < end)
                values.Add(ReadQuicVarInt(transportParameters, ref tpOffset));
            Assert.Equal(end, tpOffset);
            parameters[id] = values.ToArray();
        }
        Assert.Equal(0x0fUL, parameters.Keys.Last());
        Assert.Equal(new ulong[] { 30000UL }, parameters[0x01]);
        Assert.Equal(new ulong[] { 1472UL }, parameters[0x03]);
        Assert.Equal(new ulong[] { 15728640UL }, parameters[0x04]);
        Assert.Empty(parameters[0x0c]);
        Assert.Empty(parameters[0x0f]);

        (QuicInitialKeys clientKeys, _) = QuicInitialKeys.Derive(flight.DestinationConnectionId);
        var cryptoStream = new QuicCryptoStream();
        long largest = -1;
        var coverage = new List<CryptoRange[]>();
        for (int i = 0; i < flight.Datagrams.Count; i++)
        {
            byte[] datagram = flight.Datagrams[i];
            Assert.Equal(0xc0, datagram[0] & 0xc0);
            Assert.Equal(0, datagram[0] & 0x30);
            Assert.Equal(1u, BinaryPrimitives.ReadUInt32BigEndian(datagram.AsSpan(1, 4)));
            Assert.True(QuicLookWire.TryParseLongHeader(datagram, 0, out QuicLongHeaderInfo? parsed));
            byte[] mask = QuicHeaderProtection.Mask(clientKeys.HeaderProtectionKey, datagram.AsSpan(parsed!.PacketNumberOffset + 4, 16));
            byte first = (byte)(datagram[0] ^ (mask[0] & 0x0f));
            Assert.Equal(i == 0 ? 0 : 1, first & 0x03); // one-byte PN, then two-byte PN

            OpenedInitial opened = TestWire.OpenInitial(clientKeys, datagram, ref largest);
            Assert.Equal((ulong)i, opened.PacketNumber);
            Assert.Equal(flight.DestinationConnectionId, opened.DestinationConnectionId);
            Assert.Empty(opened.SourceConnectionId);
            Assert.Equal(1250, opened.PacketLength);

            var ranges = new List<CryptoRange>();
            var data = new List<(int Offset, byte[] Data)>();
            Assert.True(QuicFrameParser.TryParse(opened.Payload, ranges, data, out bool acknowledges));
            Assert.False(acknowledges);
            Assert.NotEmpty(ranges);
            List<byte> frameTypes = FrameTypes(opened.Payload);
            Assert.Contains((byte)QuicFrames.FramePing, frameTypes);
            Assert.Contains((byte)QuicFrames.FramePadding, frameTypes);
            Assert.True(frameTypes.Count(t => t == QuicFrames.FrameCrypto) >= (i == 0 ? 2 : 1));
            coverage.Add(ranges.OrderBy(r => r.Offset).ToArray());
            foreach ((int offset, byte[] chunk) in data)
                cryptoStream.Add(offset, chunk);
        }
        Assert.Equal(flight.ClientHello, cryptoStream.Contiguous());

        CryptoRange[] firstCoverage = coverage[0];
        Assert.Equal(0, firstCoverage[0].Offset);
        int prefixLength = firstCoverage[0].Length;
        int firstSuffixChunk = 1;
        while (firstSuffixChunk < firstCoverage.Length && firstCoverage[firstSuffixChunk].Offset == prefixLength)
        {
            prefixLength += firstCoverage[firstSuffixChunk].Length;
            firstSuffixChunk++;
        }
        Assert.InRange(prefixLength, 55, 86);
        Assert.True(firstSuffixChunk < firstCoverage.Length, "the first Initial must jump from the prefix to the suffix");
        int suffixStart = flight.ClientHello.Length;
        for (int i = firstCoverage.Length - 1; i >= firstSuffixChunk; i--)
        {
            Assert.Equal(suffixStart - firstCoverage[i].Length, firstCoverage[i].Offset);
            suffixStart = firstCoverage[i].Offset;
        }
        Assert.True(suffixStart > prefixLength);
        int middle = prefixLength;
        foreach (CryptoRange range in coverage[1])
        {
            Assert.Equal(middle, range.Offset);
            middle += range.Length;
        }
        Assert.Equal(suffixStart, middle);
        int firstCryptoBytes = firstCoverage.Sum(r => r.Length);
        int secondCryptoBytes = coverage[1].Sum(r => r.Length);
        Assert.Equal(flight.ClientHello.Length / 2, firstCryptoBytes);
        Assert.InRange(Math.Abs(firstCryptoBytes - secondCryptoBytes), 0, 1);
    }

    [Fact]
    public void Build_SameSeedReusesDcid_ButHybridKeyShareIsFresh()
    {
        LookClientFirstFlight first = QuicClientFirstFlight.Build("localhost", new SequenceRandom(7));
        LookClientFirstFlight again = QuicClientFirstFlight.Build("localhost", new SequenceRandom(7));
        // The DCID comes from ILookRandom; the X25519MLKEM768 key share uses fresh
        // cryptographic randomness, so the ClientHello bytes are intentionally not deterministic.
        Assert.Equal(first.DestinationConnectionId, again.DestinationConnectionId);
        Assert.Equal(first.Datagrams.Count, again.Datagrams.Count);
        for (int i = 0; i < first.Datagrams.Count; i++)
            Assert.Equal(first.Datagrams[i].Length, again.Datagrams[i].Length);
        Assert.NotEqual(first.ClientHello, again.ClientHello);
        Assert.NotEqual(first.Datagrams[0], again.Datagrams[0]);

        LookClientFirstFlight other = QuicClientFirstFlight.Build("localhost", new SequenceRandom(8));
        Assert.NotEqual(first.DestinationConnectionId, other.DestinationConnectionId);
        Assert.NotEqual(first.ClientHello, other.ClientHello);
    }

    [Fact]
    public void Hello_IsFreshPerCall_WithRealHybridKeyShare()
    {
        byte[] a = QuicHybridClientHello.Build("localhost");
        byte[] b = QuicHybridClientHello.Build("localhost");
        Assert.NotEqual(a, b);
        Dictionary<ushort, byte[]> extensions = ClientHelloParser.Extensions(a);
        (ushort Group, int Length, int Offset)[] shares = ClientHelloParser.KeyShares(extensions[0x0033]);
        Assert.Equal(0x11ec, shares[0].Group);
        Assert.Equal(1216, shares[0].Length);
        Assert.NotEqual(a.AsSpan(shares[0].Offset, shares[0].Length).ToArray(), b.AsSpan(shares[0].Offset, shares[0].Length).ToArray());
        byte[] groups = extensions[0x000a];
        Assert.Equal(new byte[] { 0x00, 0x08, 0x11, 0xec, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18 }, groups);
    }

    [Fact]
    public void Build_LargerDatagrams_KeepTwoPacketFlight()
    {
        LookClientFirstFlight flight = QuicClientFirstFlight.Build("localhost", new SequenceRandom(), datagramSize: 1400);
        Assert.Equal(2, flight.Datagrams.Count);
        Assert.All(flight.Datagrams, d => Assert.Equal(1400, d.Length));
        Assert.Equal(2800, flight.TotalBytes);

        LookClientFirstFlight min = QuicClientFirstFlight.Build("localhost", new SequenceRandom(), datagramSize: 1200);
        Assert.Equal(2, min.Datagrams.Count);
        Assert.All(min.Datagrams, d => Assert.Equal(1200, d.Length));
    }

    [Fact]
    public void Build_RejectsDatagramSmallerThan1200AndBadServerNames()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => QuicClientFirstFlight.Build("localhost", new SequenceRandom(), 1199));
        Assert.Throws<ArgumentException>(() => QuicClientFirstFlight.Build("bad host", new SequenceRandom()));
        ArgumentException literal = Assert.Throws<ArgumentException>(() => QuicClientFirstFlight.Build("127.0.0.1", new SequenceRandom()));
        Assert.Contains("SNI", literal.Message);
        Assert.Throws<ArgumentException>(() => QuicHybridClientHello.Build(""));
        Assert.Throws<ArgumentException>(() => QuicHybridClientHello.Build("under_score.test"));
    }

    [Fact]
    public void ClientHello_ContainsTls13AndQuicExtensions()
    {
        byte[] hello = QuicHybridClientHello.Build("localhost");
        Assert.Equal(new byte[] { 0x03, 0x03 }, hello.AsSpan(4, 2).ToArray());
        int p = 4 + 2 + 32;
        Assert.Equal(0, hello[p]); // RFC 9001 section 8.4: empty legacy_session_id in QUIC
        p += 1;
        Assert.Equal(6, BinaryPrimitives.ReadUInt16BigEndian(hello.AsSpan(p, 2)));
        p += 2;
        Assert.Equal(new byte[] { 0x13, 0x01, 0x13, 0x02, 0x13, 0x03 }, hello.AsSpan(p, 6).ToArray());
        p += 6;
        Assert.Equal(1, hello[p]);
        Assert.Equal(0, hello[p + 1]);
        Assert.Equal(QuicHybridClientHello.SuiteAes128GcmSha256, 0x1301);
        Assert.Equal(QuicHybridClientHello.SuiteAes256GcmSha384, 0x1302);
        Assert.Equal(QuicHybridClientHello.SuiteChaCha20Poly1305Sha256, 0x1303);
        Assert.Equal(QuicHybridClientHello.GroupX25519MlKem768, 0x11ec);
    }

    private static List<byte> FrameTypes(byte[] payload)
    {
        var result = new List<byte>();
        int p = 0;
        while (p < payload.Length)
        {
            Assert.True(QuicVarInt.TryRead(payload.AsSpan(p), out ulong type, out int n));
            p += n;
            result.Add((byte)type);
            if (type == QuicFrames.FramePadding)
            {
                while (p < payload.Length && payload[p] == 0) p++;
            }
            else if (type == QuicFrames.FramePing)
            {
            }
            else if (type == QuicFrames.FrameCrypto)
            {
                Assert.True(QuicVarInt.TryRead(payload.AsSpan(p), out _, out n));
                p += n;
                Assert.True(QuicVarInt.TryRead(payload.AsSpan(p), out ulong length, out n));
                p += n + (int)length;
                Assert.True(p <= payload.Length);
            }
            else
            {
                throw new Xunit.Sdk.XunitException($"Unexpected Initial frame type {type}.");
            }
        }
        return result;
    }

    private static ulong ReadQuicVarInt(byte[] data, ref int offset)
    {
        byte first = data[offset];
        int length = 1 << (first >> 6);
        Assert.True(offset + length <= data.Length);
        ulong value = (ulong)(first & 0x3f);
        for (int i = 1; i < length; i++)
            value = (value << 8) | data[offset + i];
        offset += length;
        return value;
    }
}
