using System.Buffers.Binary;
using System.Net;

namespace TsubasaSharp.V1.Dns.Tests;

public sealed class DnsWireCodecTests
{
    private static DnsName N(string value) => DnsName.Parse(value);

    [Fact]
    public void RoundTrip_FullMessage_PreservesFieldsAndOpaqueRdata()
    {
        var message = new DnsMessage
        {
            Id = 0xBEEF,
            IsResponse = true,
            Opcode = 0,
            AuthoritativeAnswer = true,
            RecursionDesired = true,
            RecursionAvailable = true,
            ZeroFlag = true,
            AuthenticData = true,
            CheckingDisabled = true,
            Rcode = DnsRcode.NoError,
        };
        message.Questions.Add(new DnsQuestion(N("WWW.Example.COM"), DnsRecordType.A));
        message.Questions.Add(new DnsQuestion(N("example.com"), DnsRecordType.HTTPS));
        message.Answers.Add(DnsRecord.CreateA(N("WWW.Example.COM"), IPAddress.Parse("192.0.2.10"), 300));
        message.Answers.Add(DnsRecord.CreateAaaa(N("www.example.com"), IPAddress.Parse("2001:db8::10"), 301));
        message.Answers.Add(DnsRecord.CreateCname(N("alias.example.com"), N("Target.Example.COM"), 120));

        byte[] httpsRdata = [0x00, 0x01, 0x00, 0x01, 0x02, 0x00, 0x01, 0x04, 0x03, 0x02, 0x01, 0x00, 0x00, 0x02, 0x00, 0x04, 0x0A, 0x0B, 0x0C, 0x0D];
        message.Answers.Add(new DnsRecord(N("example.com"), DnsRecordType.HTTPS, DnsClass.IN, 3600, httpsRdata));
        byte[] svcbRdata = [0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x00, 0x02, 0x01, 0xBB];
        message.Answers.Add(new DnsRecord(N("_svc.example.com"), DnsRecordType.SVCB, DnsClass.IN, 60, svcbRdata));
        byte[] txt = [0x05, (byte)'h', (byte)'e', (byte)'l', (byte)'l', (byte)'o', 0x00];
        message.Answers.Add(new DnsRecord(N("txt.example.com"), DnsRecordType.TXT, DnsClass.IN, 60, txt));
        byte[] unknown = [0xDE, 0xAD, 0xBE, 0xEF, 0x00];
        message.Answers.Add(new DnsRecord(N("weird.example.com"), (DnsRecordType)65280, DnsClass.CH, 61, unknown));

        message.Authority.Add(new DnsRecord(N("example.com"), DnsRecordType.NS, DnsClass.IN, 172800, TestWire.Name("ns1.example.com")));
        message.Authority.Add(new DnsRecord(N("example.com"), DnsRecordType.MX, DnsClass.IN, 7200, TestWire.Concat([0x00, 0x0A], TestWire.Name("mail.example.com"))));
        message.Authority.Add(new DnsRecord(N("example.com"), DnsRecordType.SOA, DnsClass.IN, 900, TestWire.SoaRData("ns1.example.com", "hostmaster.example.com", 2026122701, 7200, 3600, 1209600, 600)));
        message.Authority.Add(new DnsRecord(N("_https._tcp.example.com"), DnsRecordType.SRV, DnsClass.IN, 1800, TestWire.Concat([0x00, 0x01, 0x00, 0x02, 0x01, 0xBB], TestWire.Name("svc.example.com"))));
        message.Additional.Add(DnsRecord.CreateA(N("ns1.example.com"), IPAddress.Parse("192.0.2.53"), 172800));
        message.Edns = new DnsEdns(
            udpPayloadSize: 1400,
            dnssecOk: true,
            flags: 0x0010,
            version: 0,
            options: [new DnsEdnsOption(65001, [1, 2, 3]), new DnsEdnsOption(10, [])]);

        byte[] wire = DnsWireCodec.Encode(message);
        DnsMessage decoded = DnsWireCodec.Decode(wire);

        Assert.Equal(0xBEEF, decoded.Id);
        Assert.True(decoded.IsResponse);
        Assert.Equal(0, decoded.Opcode);
        Assert.True(decoded.AuthoritativeAnswer);
        Assert.False(decoded.Truncated);
        Assert.True(decoded.RecursionDesired);
        Assert.True(decoded.RecursionAvailable);
        Assert.True(decoded.ZeroFlag);
        Assert.True(decoded.AuthenticData);
        Assert.True(decoded.CheckingDisabled);
        Assert.Equal(DnsRcode.NoError, decoded.Rcode);
        Assert.Equal(2, decoded.Questions.Count);
        Assert.Equal("WWW.Example.COM", decoded.Questions[0].Name.ToString());
        Assert.Equal(DnsRecordType.HTTPS, decoded.Questions[1].Type);
        Assert.Equal(7, decoded.Answers.Count);
        Assert.Equal(4, decoded.Authority.Count);
        Assert.Single(decoded.Additional);

        Assert.Equal(IPAddress.Parse("192.0.2.10"), Assert.IsType<IPAddress>(GetAddress(decoded.Answers[0])));
        Assert.Equal(IPAddress.Parse("2001:db8::10"), Assert.IsType<IPAddress>(GetAddress(decoded.Answers[1])));
        Assert.Equal(120u, decoded.Answers[2].Ttl);
        Assert.True(decoded.Answers[2].TryGetSingleName(out DnsName? cnameTarget));
        Assert.Equal("Target.Example.COM", cnameTarget!.ToString());
        Assert.Equal(httpsRdata, decoded.Answers[3].RData.ToArray());
        Assert.Equal(3600u, decoded.Answers[3].Ttl);
        Assert.Equal(svcbRdata, decoded.Answers[4].RData.ToArray());
        Assert.Equal(txt, decoded.Answers[5].RData.ToArray());
        Assert.Equal((DnsRecordType)65280, decoded.Answers[6].Type);
        Assert.Equal(DnsClass.CH, decoded.Answers[6].Class);
        Assert.Equal(unknown, decoded.Answers[6].RData.ToArray());
        Assert.Equal(0xDE, decoded.Answers[6].RData.Span[0]);

        Assert.Equal(TestWire.Name("ns1.example.com"), decoded.Authority[0].RData.ToArray());
        Assert.Equal(TestWire.Concat([0x00, 0x0A], TestWire.Name("mail.example.com")), decoded.Authority[1].RData.ToArray());
        Assert.True(decoded.Authority[2].TryGetSoa(out DnsSoaData soa));
        Assert.Equal("ns1.example.com", soa.PrimaryNameServer.ToString());
        Assert.Equal("hostmaster.example.com", soa.ResponsibleMailbox.ToString());
        Assert.Equal(2026122701u, soa.Serial);
        Assert.Equal(7200u, soa.Refresh);
        Assert.Equal(3600u, soa.Retry);
        Assert.Equal(1209600u, soa.Expire);
        Assert.Equal(600u, soa.Minimum);
        Assert.Equal(TestWire.Name("svc.example.com"), decoded.Authority[3].RData.ToArray()[6..]);

        Assert.NotNull(decoded.Edns);
        Assert.Equal(1400, decoded.Edns!.UdpPayloadSize);
        Assert.True(decoded.Edns.DnssecOk);
        Assert.Equal(0x0010, decoded.Edns.Flags);
        Assert.Equal(0, decoded.Edns.Version);
        Assert.Equal(2, decoded.Edns.Options.Count);
        Assert.Equal(65001, decoded.Edns.Options[0].Code);
        Assert.Equal(new byte[] { 1, 2, 3 }, decoded.Edns.Options[0].Data.ToArray());
        Assert.Equal(10, decoded.Edns.Options[1].Code);
        Assert.Empty(decoded.Edns.Options[1].Data.ToArray());

        byte[] reencoded = DnsWireCodec.Encode(decoded);
        Assert.Equal(wire, reencoded);
        DnsMessage second = DnsWireCodec.Decode(reencoded);
        Assert.Equal(wire, DnsWireCodec.Encode(second));
    }

    [Fact]
    public void Decode_CompressedNames_ExpandsAllKnownEmbeddedNameTypes()
    {
        var b = new WireBuilder();
        b.Header(0x1234, 0x8180, 1, 6, 0, 0);
        b.Name("www.example.com");
        b.U16((ushort)DnsRecordType.A).U16(1);
        const int exampleOffset = 16;

        int mailOwnerOffset = b.Position;
        b.Label("mail").Pointer(exampleOffset).U16((ushort)DnsRecordType.A).U16(1).U32(60).U16(4).Bytes(192, 0, 2, 5);

        // CNAME owner compressed, target pointing at a label followed by another pointer (pointer chain).
        b.Pointer(12).U16((ushort)DnsRecordType.CNAME).U16(1).U32(60).U16(2).Pointer(mailOwnerOffset);

        // MX exchange compressed.
        b.Pointer(exampleOffset).U16((ushort)DnsRecordType.MX).U16(1).U32(300).U16(4).U16(10).Pointer(12);

        // SOA mname/rname compressed plus 20 bytes of timers.
        b.Pointer(exampleOffset).U16((ushort)DnsRecordType.SOA).U16(1).U32(300).U16(24)
            .Pointer(12).Pointer(mailOwnerOffset)
            .Bytes(TestWire.Concat(TestWire.BigEndian32(7), TestWire.BigEndian32(3600), TestWire.BigEndian32(600), TestWire.BigEndian32(86400), TestWire.BigEndian32(300)));

        // SRV target compressed.
        b.Pointer(12).U16((ushort)DnsRecordType.SRV).U16(1).U32(300).U16(8)
            .U16(1).U16(2).U16(443).Pointer(exampleOffset);

        // NS target compressed.
        b.Pointer(exampleOffset).U16((ushort)DnsRecordType.NS).U16(1).U32(300).U16(2).Pointer(mailOwnerOffset);

        DnsMessage message = DnsWireCodec.Decode(b.ToArray());
        Assert.Equal(6, message.Answers.Count);
        Assert.Equal("mail.example.com", message.Answers[0].Name.ToString());
        Assert.Equal(IPAddress.Parse("192.0.2.5"), GetAddress(message.Answers[0]));
        Assert.Equal("www.example.com", message.Answers[1].Name.ToString());
        Assert.True(message.Answers[1].TryGetSingleName(out DnsName? cnameTarget));
        Assert.Equal("mail.example.com", cnameTarget!.ToString());
        Assert.Equal(TestWire.Concat([0x00, 0x0A], TestWire.Name("www.example.com")), message.Answers[2].RData.ToArray());
        Assert.True(message.Answers[3].TryGetSoa(out DnsSoaData soa));
        Assert.Equal("www.example.com", soa.PrimaryNameServer.ToString());
        Assert.Equal("mail.example.com", soa.ResponsibleMailbox.ToString());
        Assert.Equal(7u, soa.Serial);
        Assert.Equal(300u, soa.Minimum);
        Assert.Equal(TestWire.Concat(TestWire.Name("www.example.com"), TestWire.Name("mail.example.com")), message.Answers[3].RData.Span[..^20].ToArray());
        Assert.Equal(TestWire.Concat([0x00, 0x01, 0x00, 0x02, 0x01, 0xBB], TestWire.Name("example.com")), message.Answers[4].RData.ToArray());
        Assert.Equal(TestWire.Name("mail.example.com"), message.Answers[5].RData.ToArray());

        // Re-encoding emits expanded RDATA and the original names; decoding again yields identical data.
        byte[] reencoded = DnsWireCodec.Encode(message);
        DnsMessage second = DnsWireCodec.Decode(reencoded);
        Assert.Equal(reencoded, DnsWireCodec.Encode(second));
        Assert.Equal(message.Answers[3].RData.ToArray(), second.Answers[3].RData.ToArray());
        Assert.Equal(message.Answers[1].RData.ToArray(), second.Answers[1].RData.ToArray());
    }

    [Fact]
    public void Decode_RejectsSelfForwardAndHeaderPointers()
    {
        WireBuilder Self()
        {
            return new WireBuilder().Header(1, 0, 1, 0, 0, 0).Pointer(12).U16(1).U16(1);
        }

        WireBuilder Forward()
        {
            return new WireBuilder().Header(1, 0, 1, 0, 0, 0).Pointer(40).U16(1).U16(1);
        }

        WireBuilder HeaderPointer()
        {
            return new WireBuilder().Header(1, 0, 1, 0, 0, 0).Pointer(0).U16(1).U16(1);
        }

        WireBuilder ReservedLabel()
        {
            return new WireBuilder().Header(1, 0, 1, 0, 0, 0).Bytes(0x40, 0x00).U16(1).U16(1);
        }

        Assert.Throws<DnsFormatException>(() => DnsWireCodec.Decode(Self().ToArray()));
        Assert.Throws<DnsFormatException>(() => DnsWireCodec.Decode(Forward().ToArray()));
        Assert.Throws<DnsFormatException>(() => DnsWireCodec.Decode(HeaderPointer().ToArray()));
        Assert.Throws<DnsFormatException>(() => DnsWireCodec.Decode(ReservedLabel().ToArray()));
    }

    [Fact]
    public void Decode_RejectsEveryTruncatedPrefixAndTrailingGarbage()
    {
        var message = new DnsMessage { Id = 7, RecursionDesired = true };
        message.Questions.Add(new DnsQuestion(N("www.example.com"), DnsRecordType.A));
        message.Answers.Add(DnsRecord.CreateA(N("www.example.com"), IPAddress.Parse("192.0.2.7"), 60));
        message.Edns = new DnsEdns(1232, true, 0, 0, [new DnsEdnsOption(65000, [9, 8, 7])]);
        byte[] wire = DnsWireCodec.Encode(message);
        for (int length = 0; length < wire.Length; length++)
        {
            byte[] prefix = wire[..length];
            Assert.Throws<DnsFormatException>(() => DnsWireCodec.Decode(prefix));
        }

        Assert.Throws<DnsFormatException>(() => DnsWireCodec.Decode([.. wire, 0x00]));
    }

    [Fact]
    public void ExtendedRcode_RoundTripsThroughEdns_AndRequiresEdns()
    {
        var msg = new DnsMessage { Id = 1, IsResponse = true, Rcode = DnsRcode.BadVersion, Edns = new DnsEdns() };
        DnsMessage decoded = DnsWireCodec.Decode(DnsWireCodec.Encode(msg));
        Assert.Equal(DnsRcode.BadVersion, decoded.Rcode);
        Assert.NotNull(decoded.Edns);

        const DnsRcode custom = (DnsRcode)0x2A5;
        msg.Rcode = custom;
        decoded = DnsWireCodec.Decode(DnsWireCodec.Encode(msg));
        Assert.Equal(custom, decoded.Rcode);
        Assert.Equal(0x2A, decoded.Edns!.ExtendedRcode);

        msg.Edns = null;
        Assert.Throws<InvalidOperationException>(() => DnsWireCodec.Encode(msg));

        msg.Rcode = DnsRcode.Refused;
        decoded = DnsWireCodec.Decode(DnsWireCodec.Encode(msg));
        Assert.Equal(DnsRcode.Refused, decoded.Rcode);
        Assert.Null(decoded.Edns);
    }

    [Fact]
    public void Edns_MalformedForms_AreRejected()
    {
        // Two OPT records.
        var duplicate = new WireBuilder().Header(1, 0, 0, 0, 0, 2);
        for (int i = 0; i < 2; i++)
        {
            duplicate.Bytes(0).U16(41).U16(1232).U32(0).U16(0);
        }

        Assert.Throws<DnsFormatException>(() => DnsWireCodec.Decode(duplicate.ToArray()));

        // OPT in the answer section.
        var inAnswer = new WireBuilder().Header(1, 0, 0, 1, 0, 0).Bytes(0).U16(41).U16(1232).U32(0).U16(0);
        Assert.Throws<DnsFormatException>(() => DnsWireCodec.Decode(inAnswer.ToArray()));

        // Non-root OPT owner.
        var nonRoot = new WireBuilder().Header(1, 0, 0, 0, 0, 1).Name("opt.example").U16(41).U16(1232).U32(0).U16(0);
        Assert.Throws<DnsFormatException>(() => DnsWireCodec.Decode(nonRoot.ToArray()));

        // Truncated EDNS option data: code 1, length 5, only 2 bytes present.
        var badOption = new WireBuilder().Header(1, 0, 0, 0, 0, 1).Bytes(0).U16(41).U16(1232).U32(0).U16(6).U16(1).U16(5).Bytes(1, 2);
        Assert.Throws<DnsFormatException>(() => DnsWireCodec.Decode(badOption.ToArray()));
    }

    [Fact]
    public void Decode_RejectsMalformedKnownRdataLengths()
    {
        var badA = new WireBuilder().Header(1, 0x8180, 0, 1, 0, 0)
            .Bytes(0).U16(1).U16(1).U32(60).U16(3).Bytes(1, 2, 3);
        Assert.Throws<DnsFormatException>(() => DnsWireCodec.Decode(badA.ToArray()));

        var badAaaa = new WireBuilder().Header(1, 0x8180, 0, 1, 0, 0)
            .Bytes(0).U16(28).U16(1).U32(60).U16(4).Bytes(1, 2, 3, 4);
        Assert.Throws<DnsFormatException>(() => DnsWireCodec.Decode(badAaaa.ToArray()));

        // CNAME RDATA with a forward pointer must fail.
        var badCname = new WireBuilder().Header(1, 0x8180, 0, 1, 0, 0)
            .Bytes(0).U16(5).U16(1).U32(60).U16(2).Pointer(50);
        Assert.Throws<DnsFormatException>(() => DnsWireCodec.Decode(badCname.ToArray()));

        // CNAME RDATA with extra trailing bytes must fail.
        var trailingCname = new WireBuilder().Header(1, 0x8180, 0, 1, 0, 0)
            .Bytes(0).U16(5).U16(1).U32(60).U16(4).Bytes(0, 0, 0, 0);
        Assert.Throws<DnsFormatException>(() => DnsWireCodec.Decode(trailingCname.ToArray()));
    }

    [Fact]
    public void HeaderFlags_MapToExactBits()
    {
        var msg = new DnsMessage
        {
            Id = 0xABCD,
            IsResponse = true,
            Opcode = 2,
            AuthoritativeAnswer = true,
            Truncated = true,
            RecursionDesired = true,
            RecursionAvailable = true,
            ZeroFlag = true,
            AuthenticData = true,
            CheckingDisabled = true,
            Rcode = DnsRcode.Refused,
        };
        byte[] wire = DnsWireCodec.Encode(msg);
        Assert.Equal((ushort)0x97F5, BinaryPrimitives.ReadUInt16BigEndian(wire.AsSpan(2)));
        Assert.Equal((ushort)0xABCD, BinaryPrimitives.ReadUInt16BigEndian(wire));
        DnsMessage decoded = DnsWireCodec.Decode(wire);
        Assert.Equal(0xABCD, decoded.Id);
        Assert.Equal(2, decoded.Opcode);
        Assert.True(decoded.IsResponse);
        Assert.True(decoded.Truncated);
        Assert.True(decoded.ZeroFlag);
        Assert.True(decoded.AuthenticData);
        Assert.True(decoded.CheckingDisabled);
        Assert.Equal(DnsRcode.Refused, decoded.Rcode);
    }

    [Fact]
    public void RecordHelpers_ValidateFamiliesAndExposeStructuredAccessors()
    {
        DnsName owner = N("example.com");
        Assert.Throws<ArgumentException>(() => DnsRecord.CreateA(owner, IPAddress.Parse("2001:db8::1"), 60));
        Assert.Throws<ArgumentException>(() => DnsRecord.CreateAaaa(owner, IPAddress.Parse("192.0.2.1"), 60));
        Assert.Throws<ArgumentException>(() => new DnsRecord(owner, DnsRecordType.A, DnsClass.IN, 60, [1, 2, 3]));
        Assert.Throws<ArgumentException>(() => new DnsRecord(DnsName.Root, DnsRecordType.OPT, DnsClass.IN, 60, []));

        DnsRecord a = DnsRecord.CreateA(owner, IPAddress.Parse("192.0.2.44"), 100);
        DnsRecord updated = a.WithTtl(200);
        Assert.Equal(100u, a.Ttl);
        Assert.Equal(200u, updated.Ttl);
        Assert.Equal(a.RData.ToArray(), updated.RData.ToArray());
        Assert.False(a.TryGetSingleName(out _));
        Assert.False(a.TryGetSoa(out _));

        DnsRecord cname = new(owner, DnsRecordType.CNAME, DnsClass.IN, 5, [0xC0, 0x0C]);
        Assert.False(cname.TryGetSingleName(out _));
        Assert.Throws<ArgumentNullException>(() => new DnsQuestion(null!, DnsRecordType.A));
    }

    private static IPAddress? GetAddress(DnsRecord record)
    {
        return record.TryGetAddress(out IPAddress? address) ? address : null;
    }
}
