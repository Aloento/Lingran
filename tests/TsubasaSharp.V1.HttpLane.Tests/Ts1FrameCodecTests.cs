using System.Buffers;

namespace TsubasaSharp.V1.HttpLane.Tests;

public sealed class Ts1FrameCodecTests
{
    private static readonly byte[] EightBytePacket = [0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04];
    private static readonly byte[] TwelveBytePacket = "TSUBASA-1234"u8.ToArray();

    [Fact]
    public void GoldenVector_EncodesBigEndianLengthKindAndPayload()
    {
        var codec = new Ts1FrameCodec(64);

        byte[] frame = codec.EncodePacket(EightBytePacket);

        Assert.Equal("0000000901DEADBEEF01020304", Convert.ToHexString(frame));
        Assert.Equal(5 + EightBytePacket.Length, frame.Length);

        byte[] second = codec.EncodePacket(TwelveBytePacket);
        Assert.Equal("0000000D01545355424153412D31323334", Convert.ToHexString(second));
    }

    [Fact]
    public void GoldenVector_EncodeIntoBufferWriterMatchesArrayOverload()
    {
        var codec = new Ts1FrameCodec(64);
        var writer = new ArrayBufferWriter<byte>();

        codec.EncodePacket(EightBytePacket, writer);
        codec.EncodePacket(TwelveBytePacket, writer);

        Assert.Equal(
            "0000000901DEADBEEF010203040000000D01545355424153412D31323334",
            Convert.ToHexString(writer.WrittenSpan));
    }

    [Fact]
    public void Decoder_OneByteChunks_DeliversEveryPacket()
    {
        var codec = new Ts1FrameCodec(64);
        byte[] wire = [.. codec.EncodePacket(EightBytePacket), .. codec.EncodePacket(TwelveBytePacket)];
        var decoder = codec.CreateDecoder();
        var packets = new List<byte[]>();

        foreach (byte value in wire)
        {
            decoder.Feed([value], payload => packets.Add(payload.ToArray()));
        }

        decoder.Complete();
        Assert.True(decoder.IsCompleted);
        Assert.Equal([EightBytePacket, TwelveBytePacket], packets);
    }

    [Fact]
    public void Decoder_EveryTwoWaySplit_DeliversSamePayload()
    {
        var codec = new Ts1FrameCodec(64);
        byte[] wire = [.. codec.EncodePacket(EightBytePacket), .. codec.EncodePacket(TwelveBytePacket)];

        for (int split = 0; split <= wire.Length; split++)
        {
            var decoder = codec.CreateDecoder();
            var packets = new List<byte[]>();
            decoder.Feed(wire.AsSpan(0, split), payload => packets.Add(payload.ToArray()));
            decoder.Feed(wire.AsSpan(split), payload => packets.Add(payload.ToArray()));
            decoder.Complete();

            Assert.Equal([EightBytePacket, TwelveBytePacket], packets);
        }
    }

    [Fact]
    public void Decoder_ArbitraryChunkBoundariesAndEmptyFeeds_DeliverAllPackets()
    {
        var codec = new Ts1FrameCodec(64);
        byte[] wire = [.. codec.EncodePacket(EightBytePacket), .. codec.EncodePacket(TwelveBytePacket), .. codec.EncodePacket(EightBytePacket)];
        int[] chunkSizes = [0, 1, 2, 4, 0, 3, 5, 1, 7, 0, 11, 2, 6];
        var decoder = codec.CreateDecoder();
        var packets = new List<byte[]>();
        int offset = 0;

        for (int chunkIndex = 0; offset < wire.Length; chunkIndex++)
        {
            int size = Math.Min(chunkSizes[chunkIndex % chunkSizes.Length], wire.Length - offset);
            decoder.Feed(wire.AsSpan(offset, size), payload => packets.Add(payload.ToArray()));
            offset += size;
        }

        decoder.Complete();
        Assert.Equal([EightBytePacket, TwelveBytePacket, EightBytePacket], packets);
    }

    [Fact]
    public void Decoder_EmptyPayloadEnvelope_IsDeliveredAsAnEmptySpan()
    {
        // frame_len=1 is a valid envelope (only a kind byte). TS1 itself ignores packets shorter than 8 bytes.
        var codec = new Ts1FrameCodec(64);
        var decoder = codec.CreateDecoder();
        var packets = new List<byte[]>();

        decoder.Feed([0x00, 0x00, 0x00, 0x01, 0x01], payload => packets.Add(payload.ToArray()));
        decoder.Complete();

        Assert.Single(packets);
        Assert.Empty(packets[0]);
    }

    [Fact]
    public void Decoder_ZeroFrameLength_RejectsBeforeAllocationOrCallback()
    {
        var decoder = new Ts1FrameCodec(64).CreateDecoder();
        bool called = false;

        var error = Assert.Throws<Ts1ProtocolException>(
            () => decoder.Feed([0x00, 0x00, 0x00, 0x00], _ => called = true));

        Assert.Equal(Ts1FrameError.ZeroFrameLength, error.Error);
        Assert.Equal(0u, error.FrameLength);
        Assert.False(called);
        Assert.True(decoder.IsFailed);
        Assert.Throws<InvalidOperationException>(() => decoder.Feed([0x01], _ => { }));
    }

    [Fact]
    public void Decoder_OverLimitAndFourGiBLength_RejectedFromHeaderWithoutCallback()
    {
        var decoder = new Ts1FrameCodec(64).CreateDecoder();
        bool called = false;

        // Mps=64 permits frame_len <= 65 (0x41); 66 (0x42) must fail before any payload allocation.
        var error = Assert.Throws<Ts1ProtocolException>(
            () => decoder.Feed([0x00, 0x00, 0x00, 0x42], _ => called = true));

        Assert.Equal(Ts1FrameError.FrameTooLarge, error.Error);
        Assert.Equal(66u, error.FrameLength);
        Assert.False(called);

        var hugeDecoder = new Ts1FrameCodec(64).CreateDecoder();
        var huge = Assert.Throws<Ts1ProtocolException>(
            () => hugeDecoder.Feed([0xFF, 0xFF, 0xFF, 0xFF], _ => called = true));
        Assert.Equal(Ts1FrameError.FrameTooLarge, huge.Error);
        Assert.Equal(uint.MaxValue, huge.FrameLength);
        Assert.False(called);
    }

    [Fact]
    public void Decoder_UnknownKind_RejectedWithoutDeliveringPayload()
    {
        var decoder = new Ts1FrameCodec(64).CreateDecoder();
        bool called = false;

        var error = Assert.Throws<Ts1ProtocolException>(() =>
            decoder.Feed([0x00, 0x00, 0x00, 0x09, 0x02, .. EightBytePacket], _ => called = true));

        Assert.Equal(Ts1FrameError.UnknownFrameKind, error.Error);
        Assert.Equal(9u, error.FrameLength);
        Assert.Equal((byte)0x02, error.FrameKind);
        Assert.False(called);
    }

    [Fact]
    public void Decoder_CodedBlock_IsExplicitlyRejectedAsUnsupported()
    {
        var decoder = new Ts1FrameCodec(64).CreateDecoder();
        bool called = false;

        var error = Assert.Throws<Ts1ProtocolException>(() =>
            decoder.Feed([0x00, 0x00, 0x00, 0x09, 0x11, .. EightBytePacket], _ => called = true));

        Assert.Equal(Ts1FrameError.UnsupportedFrameKind, error.Error);
        Assert.Equal((byte)0x11, error.FrameKind);
        Assert.False(called);
    }

    [Fact]
    public void Decoder_ValidPrefixThenMalformedFrame_DeliversOnlyValidPrefixAndFailsClosed()
    {
        var codec = new Ts1FrameCodec(64);
        byte[] good = codec.EncodePacket(EightBytePacket);
        byte[] wire = [.. good, 0x00, 0x00, 0x00, 0x09, 0x7F, .. EightBytePacket];
        var decoder = codec.CreateDecoder();
        var packets = new List<byte[]>();

        var error = Assert.Throws<Ts1ProtocolException>(() =>
            decoder.Feed(wire, payload => packets.Add(payload.ToArray())));

        Assert.Equal(Ts1FrameError.UnknownFrameKind, error.Error);
        Assert.Equal([EightBytePacket], packets);
        Assert.Throws<InvalidOperationException>(() => decoder.Feed(good, _ => { }));
        Assert.Throws<InvalidOperationException>(() => decoder.Complete());
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    public void Decoder_TruncatedHeaderAtEof_IsProtocolError(int prefixLength)
    {
        var decoder = new Ts1FrameCodec(64).CreateDecoder();
        byte[] frame = new Ts1FrameCodec(64).EncodePacket(EightBytePacket);

        decoder.Feed(frame.AsSpan(0, prefixLength), _ => { });

        var error = Assert.Throws<Ts1ProtocolException>(() => decoder.Complete());
        Assert.Equal(Ts1FrameError.TruncatedFrame, error.Error);
        Assert.True(decoder.IsFailed);
    }

    [Fact]
    public void Decoder_TruncatedPayloadAtEof_IsProtocolError()
    {
        var codec = new Ts1FrameCodec(64);
        byte[] frame = codec.EncodePacket(EightBytePacket);
        var decoder = codec.CreateDecoder();
        bool called = false;

        decoder.Feed(frame.AsSpan(0, frame.Length - 1), _ => called = true);

        var error = Assert.Throws<Ts1ProtocolException>(() => decoder.Complete());
        Assert.Equal(Ts1FrameError.TruncatedFrame, error.Error);
        Assert.Equal(9u, error.FrameLength);
        Assert.False(called);
    }

    [Fact]
    public void Decoder_EmptyPayloadTruncatedAtEof_IsProtocolError()
    {
        var decoder = new Ts1FrameCodec(64).CreateDecoder();
        decoder.Feed([0x00, 0x00, 0x00, 0x01], _ => { });

        var error = Assert.Throws<Ts1ProtocolException>(() => decoder.Complete());

        Assert.Equal(Ts1FrameError.TruncatedFrame, error.Error);
        Assert.Equal(1u, error.FrameLength);
    }

    [Fact]
    public void Decoder_CleanComplete_IsIdempotentAndRejectsFurtherBytes()
    {
        var decoder = new Ts1FrameCodec(64).CreateDecoder();
        decoder.Complete();
        decoder.Complete();

        Assert.True(decoder.IsCompleted);
        Assert.False(decoder.HasIncompleteFrame);
        Assert.Throws<InvalidOperationException>(() => decoder.Feed([0x01], _ => { }));
    }

    [Fact]
    public void Encoder_RejectsPacketsOutsideSenderContract()
    {
        var codec = new Ts1FrameCodec(64);

        Assert.Throws<ArgumentOutOfRangeException>(() => codec.EncodePacket(new byte[7]));
        Assert.Throws<ArgumentOutOfRangeException>(() => codec.EncodePacket(new byte[65]));
        Assert.Throws<ArgumentNullException>(() => codec.EncodePacket(EightBytePacket, null!));
    }

    [Theory]
    [InlineData(63)]
    [InlineData(0)]
    [InlineData(65536)]
    [InlineData(-1)]
    public void Codec_RejectsMpsOutsideSessionContract(int mps)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new Ts1FrameCodec(mps));
    }

    [Fact]
    public void Decoder_AcceptsMaximumSizedFrameAndRejectsOneByteMore()
    {
        var codec = new Ts1FrameCodec(64);
        byte[] maximumPacket = Enumerable.Range(0, 64).Select(i => (byte)i).ToArray();
        byte[] frame = codec.EncodePacket(maximumPacket);
        Assert.Equal("0000004101", Convert.ToHexString(frame.AsSpan(0, 5)));

        var decoder = codec.CreateDecoder();
        var packets = new List<byte[]>();
        decoder.Feed(frame.AsSpan(0, 3), payload => packets.Add(payload.ToArray()));
        decoder.Feed(frame.AsSpan(3), payload => packets.Add(payload.ToArray()));
        decoder.Complete();
        Assert.Equal([maximumPacket], packets);

        var tooLarge = codec.CreateDecoder();
        var error = Assert.Throws<Ts1ProtocolException>(() =>
            tooLarge.Feed([0x00, 0x00, 0x00, 0x42, 0x01], _ => { }));
        Assert.Equal(Ts1FrameError.FrameTooLarge, error.Error);
    }

    [Fact]
    public void Decoder_SteadyStateFragmentedFrames_DoNotAllocatePerFrame()
    {
        var codec = new Ts1FrameCodec(64);
        byte[] frame = codec.EncodePacket(Enumerable.Range(0, 64).Select(i => (byte)i).ToArray());
        var decoder = codec.CreateDecoder();
        int delivered = 0;
        Ts1PacketHandler handler = payload =>
        {
            if (payload.Length != 64)
            {
                throw new InvalidOperationException("Unexpected payload length.");
            }

            delivered++;
        };

        // Warm the pooled payload buffer and JIT before measuring steady-state allocations.
        decoder.Feed(frame.AsSpan(0, 4), handler);
        decoder.Feed(frame.AsSpan(4, 19), handler);
        decoder.Feed(frame.AsSpan(23), handler);

        const int iterations = 200;
        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < iterations; i++)
        {
            decoder.Feed(frame.AsSpan(0, 4), handler);
            decoder.Feed(frame.AsSpan(4, 19), handler);
            decoder.Feed(frame.AsSpan(23), handler);
        }

        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.Equal(iterations + 1, delivered);
        Assert.True(allocated < 16 * 1024, $"Expected steady-state fragmented decoding to allocate less than 16 KiB, observed {allocated} bytes.");
    }
}
