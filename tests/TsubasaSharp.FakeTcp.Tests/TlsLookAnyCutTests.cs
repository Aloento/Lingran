using System.Security.Cryptography;
using TsubasaSharp.Crypto;
using TsubasaSharp.Protocol;
using Xunit;

namespace TsubasaSharp.FakeTcp.Tests;

public sealed class TlsLookAnyCutTests
{
    private static byte[] Whole(TlsLookClientHandshake client) =>
        client.Hello.SelectMany(static segment => segment).ToArray();

    private static (byte[] Psk, string Name) Contact() =>
        (RandomNumberGenerator.GetBytes(32), "anycut-" + Guid.NewGuid().ToString("N") + ".test");

    [Theory]
    [InlineData(64)]
    [InlineData(180)]
    [InlineData(512)]
    [InlineData(1399)]
    [InlineData(1460)]
    public void AnyCutClient_ReassemblesArbitrarilyCutReply_AndFinishedStillOpens(int mss)
    {
        (byte[] psk, string name) = Contact();
        ManualTimeProvider time = new();
        ulong offered = TlsLookClientOptions.DefaultCapabilities | ProtocolV2.CapAnyCut;
        // CapTwoKeys is learned before contact, so this ClientHello itself uses the supplied TCP cut.
        LookServerTraits.Remember(psk, name, offered);
        TlsLookClientHandshake client = new(psk, name, new TlsLookClientOptions
        {
            TimeProvider = time,
            Capabilities = offered,
            MaximumSegmentSize = mss,
        });
        TlsLookServer server = new(new TlsLookServerOptions
        {
            PreSharedKeys = [psk],
            TimeProvider = time,
            Capabilities = offered,
        });
        TlsLookSegmentAcceptor acceptor = new(server, time);
        System.Net.IPEndPoint from = new(System.Net.IPAddress.Parse("2001:db8::71"), 45678);

        TlsLookSegmentOffer answer = default;
        foreach (byte[] helloSegment in client.Hello)
        {
            Assert.InRange(helloSegment.Length, 1, mss);
            answer = acceptor.Offer(from, helloSegment, mss);
        }
        Assert.Equal(TlsLookSegmentVerdict.Answered, answer.Verdict);
        Assert.NotEmpty(client.Hello);
        Assert.True(client.Hello.Count > 1);
        Assert.True(answer.Out.Count > 1);
        Assert.All(answer.Out, segment => Assert.InRange(segment.Length, 1, mss));
        // With a tight MSS the old fixed-1400 parser could not even read the ServerHello.
        if (mss < 1000) Assert.False(TlsLookWire.TryCutRecord(answer.Out[0], out _, out _, out _));

        int received = 0;
        TlsLookClientResult result = default;
        foreach (byte[] replySegment in answer.Out)
        {
            result = client.Receive(replySegment);
            received++;
            Assert.NotEqual(TlsLookClientVerdict.Failed, result.Verdict);
            if (result.Verdict == TlsLookClientVerdict.Completed) break;
        }
        Assert.Equal(TlsLookClientVerdict.Completed, result.Verdict);
        // At an MSS above the first record group's boundary the authenticated reply is already
        // complete; smaller cuts prove completion needs the reassembled continuation.
        if (mss < 1460) Assert.True(received > 1);
        Assert.True(received <= answer.Out.Count);
        Assert.NotNull(client.NegotiatedSession);
        Assert.NotEqual(0UL, client.NegotiatedSession!.NegotiatedCapabilities & ProtocolV2.CapAnyCut);
        Assert.NotEqual(0UL, client.NegotiatedSession!.NegotiatedCapabilities & ProtocolV2.CapTwoKeys);
        // Post-handshake Finished is still one CCS and Finished-sized application record.
        Assert.True(TlsLookWire.TryCutRecord(client.Finished(), out byte type, out _, out ReadOnlySpan<byte> rest));
        Assert.Equal(TlsLookWire.ContentTypeChangeCipherSpec, type);
        Assert.True(TlsLookWire.TryCutRecord(rest, out type, out _, out ReadOnlySpan<byte> trailing));
        Assert.Equal(TlsLookWire.ContentTypeApplicationData, type);
        Assert.Empty(trailing.ToArray());
        answer.Session!.Dispose();
        client.Session!.Dispose();
    }

    [Fact]
    public void SmallMssWithoutAnyCut_KeepsFirst1400BytesTogether_ForLegacyClient()
    {
        (byte[] psk, string name) = Contact();
        ManualTimeProvider time = new();
        TlsLookClientHandshake client = new(psk, name, new TlsLookClientOptions
        {
            TimeProvider = time,
            Capabilities = TlsLookClientOptions.DefaultCapabilities & ~ProtocolV2.CapAnyCut,
            MaximumSegmentSize = 180,
        });
        Assert.False(client.UsesTwoKeys);
        Assert.All(client.Hello, static segment => Assert.InRange(segment.Length, 1, 1400));
        TlsLookServer server = new(new TlsLookServerOptions { PreSharedKeys = [psk], TimeProvider = time });
        TlsLookServerResult accepted = server.AcceptClientHello(Whole(client), maximumSegmentSize: 180);
        Assert.Equal(TlsLookServerVerdict.Answered, accepted.Verdict);
        TlsLookServerAnswer answer = accepted.Answer!;
        Assert.True(answer.Segments.Count > 1);
        Assert.InRange(answer.Segments[0].Length, 1, 1400);
        Assert.Equal(TlsLookClientVerdict.Completed, client.Receive(answer.Segments[0]).Verdict);
        Assert.True(answer.Segments.Skip(1).All(static segment => segment.Length <= 180));
        answer.Session!.Dispose();
        client.Session!.Dispose();
    }

    [Fact]
    public void ManyHelloSegmentsMissingOnlyTheHead_ReassembleInOrder()
    {
        (byte[] psk, string name) = Contact();
        ManualTimeProvider time = new();
        ulong offered = TlsLookClientOptions.DefaultCapabilities | ProtocolV2.CapAnyCut;
        LookServerTraits.Remember(psk, name, offered);
        TlsLookClientHandshake client = new(psk, name, new TlsLookClientOptions
        { TimeProvider = time, Capabilities = offered, MaximumSegmentSize = 100 });
        Assert.True(client.Hello.Count > 2);
        TlsLookServer server = new(new TlsLookServerOptions { PreSharedKeys = [psk], TimeProvider = time, Capabilities = offered });
        TlsLookSegmentAcceptor acceptor = new(server, time);
        System.Net.IPEndPoint from = new(System.Net.IPAddress.Parse("2001:db8::72"), 45679);
        for (int i = 1; i < client.Hello.Count; i++)
            Assert.Equal(TlsLookSegmentVerdict.Wait, acceptor.Offer(from, client.Hello[i], 100).Verdict);
        TlsLookSegmentOffer answer = acceptor.Offer(from, client.Hello[0], 100);
        Assert.Equal(TlsLookSegmentVerdict.Answered, answer.Verdict);
        TlsLookClientResult result = default;
        foreach (byte[] segment in answer.Out)
        {
            result = client.Receive(segment);
            if (result.Verdict == TlsLookClientVerdict.Completed) break;
        }
        Assert.Equal(TlsLookClientVerdict.Completed, result.Verdict);
        answer.Session!.Dispose();
        client.Session!.Dispose();
    }
}
