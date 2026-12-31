using System.Buffers.Binary;

namespace TsubasaSharp.QuicFec.Tests;

public sealed class WireCodecTests
{
    private static byte[] Frame(byte type, byte flags = 0, params byte[] body)
    {
        byte[] frame = new byte[2 + 2 + body.Length];
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(0, 2), (ushort)(2 + body.Length));
        frame[2] = type;
        frame[3] = flags;
        body.CopyTo(frame, 4);
        return frame;
    }

    [Fact]
    public void Profile_constants_and_default_disabled_options_match_the_design()
    {
        Assert.Equal("ts1-quic-fec/1", QuicFecProtocol.AlpnText);
        Assert.Equal("ts1-quic-fec/1", QuicFecProtocol.Alpn.ToString());
        Assert.Equal(20, QuicFecProtocol.DatagramHeaderLength);
        Assert.Equal(6, QuicFecProtocol.HelloLength);
        Assert.Equal(64, QuicFecProtocol.DefaultMaxBlockK);
        Assert.Equal(96, QuicFecProtocol.DefaultMaxParityR);
        Assert.Equal(1400, QuicFecProtocol.DefaultMaxSymbolBytes);
        Assert.Equal(4096, QuicFecProtocol.MaxControlFramePayload);
        var options = new QuicFecOptions();
        Assert.False(options.Enabled);
        Assert.False(options.AllowPlainFallback);
        Assert.True(options.TcpFec);
        Assert.False(options.UdpFec);
        Assert.Equal(64, options.MaxBlockK);
        Assert.Equal(96, options.MaxParityR);
        Assert.Equal(1400, options.MaxSymbolBytes);
        Assert.Equal(10, options.BlockFlushMs);
        Assert.Equal(0.002, options.TargetResidual);
        Assert.Equal(1.25, options.MaxOverheadRatio);
        Assert.Equal(20, options.ReportIntervalMs);
        Assert.True(options.HarqEnabled);
        Assert.True(options.DirectRetransmitEnabled);
        Assert.Equal(32 * 1024 * 1024, options.FlowWindowBytes);
        Assert.Equal(64 * 1024 * 1024, options.ConnectionWindowBytes);
        Assert.Equal(512, options.MaxBlocksAhead);
        options.Validate();
        FecCapabilities capabilities = options.ToCapabilities();
        Assert.Equal(QuicFecProtocol.Version, capabilities.Version);
        Assert.True(capabilities.SupportsTcp);
        Assert.False(capabilities.SupportsUdp);
        Assert.Throws<ArgumentOutOfRangeException>(() => new QuicFecOptions { BlockFlushMs = 0 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new QuicFecOptions { TargetResidual = 0.1 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new QuicFecOptions { MaxOverheadRatio = 2 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new QuicFecOptions { FlowWindowBytes = 2048 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new QuicFecOptions { ConnectionWindowBytes = 1024 * 1024 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new QuicFecOptions { MaxBlocksAhead = 0 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new QuicFecOptions { TcpFec = false, UdpFec = false }.Validate());
    }

    [Fact]
    public void Datagram_header_is_fixed_twenty_bytes_big_endian_and_round_trips()
    {
        var header = new FecDatagramHeader(1, FecDatagramType.Data, FecDatagramMode.Tcp, 0, 0x01020304u, 0x05060708u, 9, 1232, 17, 0);
        byte[] payload = new byte[17];
        Array.Fill(payload, (byte)0xAA);
        byte[] datagram = new byte[header.TotalLength];
        FecDatagramCodec.Encode(header, payload, datagram);
        Assert.Equal(37, datagram.Length);
        Assert.Equal(
            [0x01, 0x01, 0x01, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x00, 0x09, 0x04, 0xD0, 0x00, 0x11, 0x00, 0x00],
            datagram[..20]);
        Assert.Equal(payload, datagram[20..]);
        Assert.True(FecDatagramCodec.TryDecode(datagram, out FecDatagramHeader decoded, out FecProtocolError error));
        Assert.Equal(FecProtocolError.None, error);
        Assert.Equal(header, decoded);
    }

    [Fact]
    public void Repair_and_udp_datagram_headers_round_trip_and_validate_payload_lengths()
    {
        const int symbolBytes = 1200;
        var repair = new FecDatagramHeader(1, FecDatagramType.Repair, FecDatagramMode.Tcp, 64, 7, 3, 64 + 9, symbolBytes, 0, 0);
        byte[] repairPayload = Enumerable.Repeat((byte)0x5A, symbolBytes).ToArray();
        byte[] repairDatagram = new byte[repair.TotalLength];
        FecDatagramCodec.Encode(repair, repairPayload, repairDatagram);
        Assert.Equal(20 + symbolBytes, repairDatagram.Length);
        Assert.True(FecDatagramCodec.TryDecode(repairDatagram, out FecDatagramHeader decodedRepair, out _));
        Assert.Equal(repair, decodedRepair);
        Assert.Equal(9, repair.ParitySeq);

        byte[] udpPayload = [0x00, 0x03, 0xDE, 0xAD, 0xBE];
        var udp = new FecDatagramHeader(1, FecDatagramType.Data, FecDatagramMode.Udp, 0, 9, 11, 2, 32, 5, 0);
        byte[] udpDatagram = new byte[udp.TotalLength];
        FecDatagramCodec.Encode(udp, udpPayload, udpDatagram);
        Assert.True(FecDatagramCodec.TryDecode(udpDatagram, out FecDatagramHeader decodedUdp, out _));
        Assert.Equal(udp, decodedUdp);
        byte[] badInner = (byte[])udpDatagram.Clone();
        badInner[21] = 4;
        Assert.False(FecDatagramCodec.TryDecode(badInner, out _, out FecProtocolError innerError));
        Assert.Equal(FecProtocolError.InvalidDataLength, innerError);
    }

    [Fact]
    public void Datagram_decoder_rejects_malformed_and_inconsistent_headers()
    {
        var header = new FecDatagramHeader(1, FecDatagramType.Data, FecDatagramMode.Tcp, 4, 1, 2, 1, 64, 5, 0);
        byte[] payload = new byte[5];
        byte[] valid = new byte[header.TotalLength];
        FecDatagramCodec.Encode(header, payload, valid);

        Assert.False(FecDatagramCodec.TryDecode(valid[..19], out _, out FecProtocolError shortError));
        Assert.Equal(FecProtocolError.Truncated, shortError);
        Assert.False(FecDatagramCodec.TryDecode([.. valid, 0x00], out _, out FecProtocolError lengthError));
        Assert.Equal(FecProtocolError.InvalidLength, lengthError);
        AssertInvalid(valid, 0, 2, FecProtocolError.InvalidVersion);
        AssertInvalid(valid, 1, 3, FecProtocolError.InvalidType);
        AssertInvalid(valid, 2, 3, FecProtocolError.InvalidMode);
        AssertInvalid(valid, 3, 65, FecProtocolError.InvalidBlockSize);
        AssertInvalid(valid, 12, 4, FecProtocolError.InvalidSymbolIndex);
        AssertInvalid(valid, 15, 0, FecProtocolError.InvalidSymbolSize);
        AssertInvalid(valid, 18, 1, FecProtocolError.ReservedNonZero);
        AssertInvalid(valid, 17, 0, FecProtocolError.InvalidDataLength);

        var repair = new FecDatagramHeader(1, FecDatagramType.Repair, FecDatagramMode.Tcp, 4, 1, 2, 4, 8, 8, 0);
        Assert.False(repair.TryValidate(out FecProtocolError repairDataError));
        Assert.Equal(FecProtocolError.InvalidDataLength, repairDataError);
        repair = new FecDatagramHeader(1, FecDatagramType.Repair, FecDatagramMode.Tcp, 4, 1, 2, 3, 8, 0, 0);
        Assert.False(repair.TryValidate(out FecProtocolError repairIndexError));
        Assert.Equal(FecProtocolError.InvalidSymbolIndex, repairIndexError);
        repair = new FecDatagramHeader(1, FecDatagramType.Repair, FecDatagramMode.Tcp, 4, 1, 2, 4 + 96, 8, 0, 0);
        Assert.False(repair.TryValidate(out FecProtocolError parityError));
        Assert.Equal(FecProtocolError.InvalidSymbolIndex, parityError);
    }

    private static void AssertInvalid(byte[] valid, int offset, byte value, FecProtocolError expected)
    {
        byte[] corrupted = (byte[])valid.Clone();
        corrupted[offset] = value;
        Assert.False(FecDatagramCodec.TryDecode(corrupted, out _, out FecProtocolError error));
        Assert.Equal(expected, error);
    }

    [Fact]
    public void Control_frames_round_trip_and_block_layout_is_exact()
    {
        byte[] block = FecControlFrameCodec.Encode(new FecBlockFrame(0x01020304u, 64, 10));
        Assert.Equal([0x00, 0x0A, 0x05, 0x00, 0x01, 0x02, 0x03, 0x04, 0x40, 0x0A, 0x00, 0x00], block);
        Assert.True(FecControlFrameCodec.TryRead(block, out FecControlFrame? blockFrame, out int consumed, out FecProtocolError error));
        Assert.Equal(FecProtocolError.None, error);
        Assert.Equal(block.Length, consumed);
        Assert.Equal(new FecBlockFrame(0x01020304u, 64, 10), blockFrame);

        FecReportEntry[] entries = Enumerable.Range(0, 64).Select(i => new FecReportEntry((uint)(100 + i), (1UL << (i % 64)) | 1UL, (ushort)(i % 97))).ToArray();
        FecControlFrame[] frames =
        [
            new FecFinFrame(42, 63, 1399),
            new FecAbortFrame(0x2002),
            new FecReportFrame(0x0102030405060708UL, 7, 120, entries),
            new FecUdpReportFrame(5, 2, 100, 33, 240),
            new FecBlockFrame(9, 1, 0),
            new FecSyncFrame(0x01020304u),
            new FecReportV2Frame(0x0102030405060708UL, 7, 120, 0x11223344u,
                [new FecReportV2Entry(42, 0x0102030405060708UL, 96, 64, 96)],
                [new FecRawBlockReport(43, 0x0807060504030201UL, 95)]),
        ];
        foreach (FecControlFrame frame in frames)
        {
            byte[] encoded = FecControlFrameCodec.Encode(frame);
            Assert.Equal(FecControlFrameCodec.GetWireLength(frame), encoded.Length);
            Assert.True(FecControlFrameCodec.TryRead(encoded, out FecControlFrame? decoded, out int used, out FecProtocolError readError));
            Assert.Equal(FecProtocolError.None, readError);
            Assert.Equal(encoded.Length, used);
            Assert.Equal(frame, decoded);
        }
    }

    [Fact]
    public void Control_reader_streams_partial_and_concatenated_frames()
    {
        byte[] first = FecControlFrameCodec.Encode(new FecBlockFrame(1, 4, 2));
        byte[] second = FecControlFrameCodec.Encode(new FecFinFrame(1, 3, 100));
        Assert.False(FecControlFrameCodec.TryRead(first.AsSpan(0, 1), out _, out int consumed, out FecProtocolError shortError));
        Assert.Equal(FecProtocolError.NeedMoreData, shortError);
        Assert.Equal(0, consumed);
        Assert.False(FecControlFrameCodec.TryRead(first.AsSpan(0, first.Length - 1), out _, out _, out FecProtocolError truncatedError));
        Assert.Equal(FecProtocolError.NeedMoreData, truncatedError);
        byte[] both = [.. first, .. second];
        Assert.True(FecControlFrameCodec.TryRead(both, out FecControlFrame? frame1, out int used1, out _));
        Assert.Equal(first.Length, used1);
        Assert.Equal(new FecBlockFrame(1, 4, 2), frame1);
        Assert.True(FecControlFrameCodec.TryRead(both.AsSpan(used1), out FecControlFrame? frame2, out int used2, out _));
        Assert.Equal(second.Length, used2);
        Assert.Equal(new FecFinFrame(1, 3, 100), frame2);
        Assert.False(FecControlFrameCodec.TryRead([0x00], out _, out _, out FecProtocolError oneByteError));
        Assert.Equal(FecProtocolError.NeedMoreData, oneByteError);
    }

    [Fact]
    public void Control_decoder_rejects_unknown_flags_lengths_and_reserved_fields()
    {
        AssertControlReadFails([0x00, 0x01, 0x01, 0x00], FecProtocolError.InvalidFrameLength);
        AssertControlReadFails([0x10, 0x01, 0x05, 0x00], FecProtocolError.InvalidFrameLength);
        AssertControlReadFails([0x08, 0x01, 0x05, 0x00], FecProtocolError.NeedMoreData);
        AssertControlReadFails(Frame(0x08), FecProtocolError.UnknownFrameType);
        AssertControlReadFails(Frame(0x05, 0x01, new byte[8]), FecProtocolError.InvalidFlags);
        AssertControlReadFails(Frame(0x01, 0, new byte[9]), FecProtocolError.InvalidBodyLength);
        AssertControlReadFails(Frame(0x01, 0, [0, 0, 0, 1, 0, 0, 0, 1, 0, 1]), FecProtocolError.ReservedNonZero);
        AssertControlReadFails(Frame(0x01, 0, [0, 0, 0, 1, 0, 64, 0, 1, 0, 0]), FecProtocolError.InvalidSymbolIndex);
        AssertControlReadFails(Frame(0x01, 0, [0, 0, 0, 1, 0, 0, 0, 0, 0, 0]), FecProtocolError.InvalidDataLength);
        AssertControlReadFails(Frame(0x02, 0, new byte[3]), FecProtocolError.InvalidBodyLength);
        AssertControlReadFails(Frame(0x04, 0, new byte[19]), FecProtocolError.InvalidBodyLength);
        byte[] udpReserved = new byte[20];
        udpReserved[19] = 1;
        AssertControlReadFails(Frame(0x04, 0, udpReserved), FecProtocolError.ReservedNonZero);
        byte[] report = new byte[16 + 16];
        report[13] = 2;
        AssertControlReadFails(Frame(0x03, 0, report), FecProtocolError.InvalidBodyLength);
        byte[] tooMany = new byte[16];
        tooMany[13] = 65;
        AssertControlReadFails(Frame(0x03, 0, tooMany), FecProtocolError.InvalidField);
        byte[] entryReserved = new byte[16 + 16];
        entryReserved[13] = 1;
        entryReserved[16 + 15] = 1;
        AssertControlReadFails(Frame(0x03, 0, entryReserved), FecProtocolError.ReservedNonZero);
        byte[] badParityCount = new byte[16 + 16];
        badParityCount[13] = 1;
        badParityCount[16 + 12] = 0;
        badParityCount[16 + 13] = 97;
        AssertControlReadFails(Frame(0x03, 0, badParityCount), FecProtocolError.InvalidField);
        AssertControlReadFails(Frame(0x05, 0, [0, 0, 0, 1, 0, 1, 0, 0]), FecProtocolError.InvalidBlockSize);
        AssertControlReadFails(Frame(0x05, 0, [0, 0, 0, 1, 4, 97, 0, 0]), FecProtocolError.InvalidField);
    }

    private static void AssertControlReadFails(byte[] bytes, FecProtocolError expected)
    {
        Assert.False(FecControlFrameCodec.TryRead(bytes, out _, out int consumed, out FecProtocolError error));
        Assert.Equal(expected, error);
        Assert.Equal(0, consumed);
    }

    [Fact]
    public void Capability_hello_codec_validates_fields_and_negotiates_minima()
    {
        var hello = new FecCapabilities(1, FecCapabilityFlags.TcpFec | FecCapabilityFlags.UdpFec | FecCapabilityFlags.FeedbackV2, 64, 96, 1400);
        byte[] encoded = new byte[6];
        Assert.True(hello.TryEncode(encoded, out FecProtocolError encodeError));
        Assert.Equal(FecProtocolError.None, encodeError);
        Assert.Equal([0x01, 0x07, 0x40, 0x60, 0x05, 0x78], encoded);
        Assert.True(FecCapabilities.TryDecode(encoded, out FecCapabilities decoded, out FecProtocolError decodeError));
        Assert.Equal(FecProtocolError.None, decodeError);
        Assert.Equal(hello, decoded);

        Assert.False(FecCapabilities.TryDecode(encoded[..5], out _, out FecProtocolError shortError));
        Assert.Equal(FecProtocolError.Truncated, shortError);
        Assert.False(FecCapabilities.TryDecode([.. encoded, 0], out _, out FecProtocolError longError));
        Assert.Equal(FecProtocolError.InvalidLength, longError);
        AssertCapabilityInvalid([2, 7, 64, 96, 5, 120], FecProtocolError.InvalidVersion);
        AssertCapabilityInvalid([1, 0x87, 64, 96, 5, 120], FecProtocolError.InvalidFlags);
        AssertCapabilityInvalid([1, 3, 7, 96, 5, 120], FecProtocolError.InvalidBlockSize);
        AssertCapabilityInvalid([1, 3, 65, 96, 5, 120], FecProtocolError.InvalidBlockSize);
        AssertCapabilityInvalid([1, 3, 64, 97, 5, 120], FecProtocolError.InvalidField);
        AssertCapabilityInvalid([1, 3, 64, 96, 0, 63], FecProtocolError.InvalidSymbolSize);
        AssertCapabilityInvalid([1, 3, 64, 96, 5, 121], FecProtocolError.InvalidSymbolSize);

        var client = new FecCapabilities(1, FecCapabilityFlags.TcpFec | FecCapabilityFlags.UdpFec | FecCapabilityFlags.FeedbackV2, 64, 96, 1400);
        var server = new FecCapabilities(1, FecCapabilityFlags.TcpFec | FecCapabilityFlags.FeedbackV2, 32, 48, 1200);
        Assert.True(FecCapabilities.TryNegotiate(client, server, out FecCapabilities negotiated, out _));
        Assert.Equal(new FecCapabilities(1, FecCapabilityFlags.TcpFec | FecCapabilityFlags.FeedbackV2, 32, 48, 1200), negotiated);
        Assert.True(negotiated.SupportsTcp);
        Assert.False(negotiated.SupportsUdp);
        Assert.True(negotiated.SupportsFeedbackV2);
        // A peer from the pre-v2 wire contract lacks FeedbackV2; reject at admission rather
        // than sending SYNC/REPORT_V2 mid-flow against a decoder that cannot parse them.
        Assert.False(FecCapabilities.TryNegotiate(
            new FecCapabilities(1, FecCapabilityFlags.TcpFec, 64, 96, 1400),
            server,
            out _, out FecProtocolError legacyClient));
        Assert.Equal(FecProtocolError.MissingFeedbackV2, legacyClient);
        Assert.False(FecCapabilities.TryNegotiate(
            client,
            new FecCapabilities(1, FecCapabilityFlags.TcpFec, 64, 96, 1400),
            out _, out FecProtocolError legacyServer));
        Assert.Equal(FecProtocolError.MissingFeedbackV2, legacyServer);
        Assert.False(FecCapabilities.TryNegotiate(
            new FecCapabilities(1, FecCapabilityFlags.TcpFec | FecCapabilityFlags.FeedbackV2, 64, 96, 1400),
            new FecCapabilities(1, FecCapabilityFlags.UdpFec | FecCapabilityFlags.FeedbackV2, 64, 96, 1400),
            out _, out FecProtocolError noCommon));
        Assert.Equal(FecProtocolError.NoCommonCapability, noCommon);
    }

    [Fact]
    public void Udp_only_capabilities_negotiate_without_feedback_v2_but_tcp_still_requires_it()
    {
        var udpClient = new FecCapabilities(1, FecCapabilityFlags.UdpFec, 64, 96, 1400);
        var udpServer = new FecCapabilities(1, FecCapabilityFlags.UdpFec, 32, 48, 1200);
        Assert.True(FecCapabilities.TryNegotiate(udpClient, udpServer, out FecCapabilities negotiated, out FecProtocolError error));
        Assert.Equal(FecProtocolError.None, error);
        Assert.Equal(new FecCapabilities(1, FecCapabilityFlags.UdpFec, 32, 48, 1200), negotiated);
        Assert.True(negotiated.SupportsUdp);
        Assert.False(negotiated.SupportsTcp);
        Assert.False(negotiated.SupportsFeedbackV2);

        // FeedbackV2 on one side does not enter the negotiated UDP-only flags.
        Assert.True(FecCapabilities.TryNegotiate(
            udpClient,
            new FecCapabilities(1, FecCapabilityFlags.UdpFec | FecCapabilityFlags.FeedbackV2, 32, 48, 1200),
            out FecCapabilities udpExtra,
            out _));
        Assert.Equal(negotiated, udpExtra);

        // If the flag intersection includes TCP FEC, missing FeedbackV2 on either side still
        // fails closed even though UDP is also common.
        Assert.False(FecCapabilities.TryNegotiate(
            new FecCapabilities(1, FecCapabilityFlags.TcpFec | FecCapabilityFlags.UdpFec, 64, 96, 1400),
            new FecCapabilities(1, FecCapabilityFlags.TcpFec | FecCapabilityFlags.UdpFec, 64, 96, 1400),
            out _, out FecProtocolError mixedMissing));
        Assert.Equal(FecProtocolError.MissingFeedbackV2, mixedMissing);
    }

    private static void AssertCapabilityInvalid(byte[] bytes, FecProtocolError expected)
    {
        Assert.False(FecCapabilities.TryDecode(bytes, out _, out FecProtocolError error));
        Assert.Equal(expected, error);
    }
}
