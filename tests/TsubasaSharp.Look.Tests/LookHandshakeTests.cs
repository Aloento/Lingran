using System.Buffers.Binary;
using System.Net;
using System.Text;
using TsubasaSharp.Crypto;
using TsubasaSharp.Protocol;
using Xunit;

namespace TsubasaSharp.Look.Tests;

public sealed class LookHandshakeTests
{
    private static readonly DateTimeOffset BaseTime = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
    private static readonly IPEndPoint Remote = new(IPAddress.Parse("203.0.113.7"), 443);
    private const ulong Caps = ProtocolV2.BaselineCapabilities;

    private static byte[] Psk(byte start = 1) => Enumerable.Range(0, 32).Select(i => (byte)(start + i * 7)).ToArray();

    private static (QuicLookClientHandshake Client, QuicLookServerFront Front, FixedTimeProvider Clock, QuicLookServerAnswer Answer) CompleteHandshake(byte[]? psk = null)
    {
        psk ??= Psk();
        var clock = new FixedTimeProvider(BaseTime);
        var front = new QuicLookServerFront(psk, Caps, new SequenceRandom(0x33, 1), clock);
        var client = new QuicLookClientHandshake(psk, "example.test", Caps, 1250, new SequenceRandom(0x11, 0), clock);
        byte[][] flight = client.Resend();
        QuicLookServerAnswer first = front.Offer(Remote, flight[0]);
        Assert.Equal(QuicLookServerVerdict.Incomplete, first.Verdict);
        QuicLookServerAnswer second = front.Offer(Remote, flight[1]);
        Assert.Equal(QuicLookServerVerdict.Replied, second.Verdict);
        Assert.NotNull(second.Session);
        foreach (byte[] datagram in second.Datagrams)
        {
            QuicLookHandshakeStatus status = client.Receive(datagram);
            if (status == QuicLookHandshakeStatus.Failed) throw new Xunit.Sdk.XunitException("Client failed: " + client.Error + " " + client.ErrorMessage);
        }
        Assert.Equal(QuicLookHandshakeStatus.Completed, client.Receive([]));
        return (client, front, clock, second);
    }

    [Fact]
    public void ClientLookFlight_ProducesTwoPaddedInitialDatagrams_WithConsistentKeyShares()
    {
        byte[] psk = Psk();
        var clock = new FixedTimeProvider(BaseTime);
        var client = new QuicLookClientHandshake(psk, "example.test", Caps, 1250, new SequenceRandom(0x11, 0), clock);
        byte[][] flight = client.Resend();
        Assert.Equal(2, flight.Length);
        Assert.All(flight, d => Assert.Equal(1250, d.Length));
        Assert.Equal(2, client.NextPacketNumber);

        Assert.True(LookClientHelloParser.TryParse(client.ClientHello, out LookParsedClientHello? hello, out string? error), error);
        Assert.NotNull(hello);
        Assert.Equal(1216, hello.HybridShare.Length);
        Assert.Equal(32, hello.X25519Share.Length);
        Assert.Equal(hello.HybridShare.AsSpan(1184).ToArray(), hello.X25519Share);
        Assert.Equal(client.EphemeralClientPublicKey.ToArray(), hello.X25519Share);
        Assert.Contains((ushort)0xfe0d, hello.ExtensionTypes);
        Assert.Contains((ushort)0x0000, hello.ExtensionTypes);
        Assert.Equal(0x1301, hello.SelectedSuite);
        // ECH payload is one of the four allowed sizes and starts with the nonce.
        Assert.Contains(client.EchPayloadLength, new[] { 144, 176, 208, 240 });
        Assert.Equal(client.EchPayloadLength, client.EchPayload.Length);
        Assert.Equal(client.EchPayload, hello.EchPayload);

        Assert.True(QuicLookWire.TryParseLongHeader(flight[0], 0, out QuicLongHeaderInfo? info));
        Assert.NotNull(info);
        Assert.True(info.IsInitial);
        Assert.Equal(1u, info.Version);
        Assert.Equal(client.DestinationConnectionId.ToArray(), info.DestinationConnectionId);
        Assert.Empty(info.SourceConnectionId);
        Assert.Equal(8, info.DestinationConnectionId.Length);
        // Both packets carry Initial CRYPTO data of the same ClientHello.
        byte[] stream = new byte[client.ClientHello.Length];
        int received = 0;
        for (int i = 0; i < flight.Length; i++)
        {
            QuicLongHeaderInfo packetInfo = QuicLookWire.TryParseLongHeader(flight[i], 0, out QuicLongHeaderInfo? h) ? h! : throw new Xunit.Sdk.XunitException("missing header");
            var clientKeys = QuicInitialKeys.Derive(client.DestinationConnectionId).Client;
            long largest = -1;
            Assert.True(clientKeys.TryOpen(flight[i], packetInfo.PacketNumberOffset, ref largest, out byte[] payload, out ulong pn));
            Assert.Equal((ulong)i, pn);
            var ranges = new List<CryptoRange>();
            var data = new List<(int Offset, byte[] Data)>();
            Assert.True(QuicFrameParser.TryParse(payload, ranges, data, out _));
            Assert.NotEmpty(data);
            foreach ((int offset, byte[] chunk) in data)
            {
                chunk.CopyTo(stream, offset);
                received += chunk.Length;
            }
        }
        Assert.True(received >= client.ClientHello.Length);
        Assert.Equal(client.ClientHello, stream);
    }

    [Fact]
    public void ClientAndServer_CompleteLookHandshake_AndExchangeShapedData()
    {
        byte[] psk = Psk();
        (QuicLookClientHandshake client, QuicLookServerFront front, _, QuicLookServerAnswer answer) = CompleteHandshake(psk);
        using (client)
        using (front)
        using (Session serverSession = answer.Session!)
        using (Session clientSession = client.Session!)
        {
            Assert.Equal(2, answer.Datagrams.Count);
            Assert.Equal(1250, answer.Datagrams[0].Length);
            Assert.Equal(1250, answer.Datagrams[1].Length);
            Assert.True(answer.Datagrams.Sum(d => d.Length) <= 3 * 2500);
            Assert.NotNull(client.Session);
            Assert.Equal(answer.SessionId, client.SessionId);
            Assert.Equal(client.SessionId, clientSession.SessionId);
            Assert.Equal(clientSession.SessionId, serverSession.SessionId);
            Assert.Equal((ushort)0x1301, client.CipherSuite);
            Assert.Equal(serverSession.LocalCapabilities | ProtocolV2.CapPq, client.LocalCapabilities);
            Assert.Equal(client.LocalCapabilities, clientSession.LocalCapabilities);
            Assert.Equal(client.PeerCapabilities, serverSession.PeerCapabilities);
            Assert.Equal(8, client.ServerSourceConnectionId.Length);
            Assert.Equal(QuicLookDataShaper.DeriveConnectionId(psk, client.SessionId, 0), client.ServerSourceConnectionId.ToArray());
            Assert.Equal(1, clientSession.SendPhase);
            Assert.Equal(1, serverSession.SendPhase);
            Assert.True(clientSession.Has(ProtocolV2.CapPq));
            Assert.Equal(Caps, clientSession.NegotiatedCapabilities & ~0UL);

            byte[] clientPayload = Encoding.UTF8.GetBytes("GET / HTTP/3 payload");
            byte[] clientInner = clientSession.Send(clientPayload);
            var clientShaper = new QuicLookDataShaper(psk, client: true, new SequenceRandom(0x21));
            var serverShaper = new QuicLookDataShaper(psk, client: false, new SequenceRandom(0x22));
            byte[] clientWire = clientShaper.Wrap(clientInner);
            Assert.Equal(clientInner.Length + QuicLookDataShaper.ClientOverhead, clientWire.Length);
            Assert.Equal(0x40, clientWire[0] & 0xc0);
            Assert.True(serverShaper.TryPeekSessionId(clientWire, out uint peeked));
            Assert.Equal(client.SessionId, peeked);
            Assert.True(serverShaper.TryUnwrap(clientWire, out byte[] unwrapped));
            Assert.Equal(clientInner, unwrapped);
            SessionOpenResult opened = serverSession.Open(unwrapped);
            Assert.Equal(SessionOpenStatus.Ok, opened.Status);
            Assert.Equal(clientPayload, opened.Plaintext);

            byte[] serverPayload = Encoding.UTF8.GetBytes("HTTP/3 200 OK response body");
            byte[] serverInner = serverSession.Send(serverPayload);
            byte[] serverWire = serverShaper.Wrap(serverInner);
            Assert.Equal(serverInner.Length + QuicLookDataShaper.ServerOverhead, serverWire.Length);
            Assert.True(clientShaper.TryPeekSessionId(serverWire, out uint serverPeeked));
            Assert.Equal(serverSession.SessionId, serverPeeked);
            Assert.True(clientShaper.TryUnwrap(serverWire, out byte[] serverUnwrapped));
            Assert.Equal(serverInner, serverUnwrapped);
            SessionOpenResult serverOpened = clientSession.Open(serverUnwrapped);
            Assert.Equal(SessionOpenStatus.Ok, serverOpened.Status);
            Assert.Equal(serverPayload, serverOpened.Plaintext);
        }
    }

    [Fact]
    public void CompletedClientHandshake_BuildsCoverFlight_AndRefusesWhenIncomplete()
    {
        var unfinished = new QuicLookClientHandshake(Psk(), "example.test", Caps, 1250, new SequenceRandom(0x11, 0), new FixedTimeProvider(BaseTime));
        Assert.Throws<InvalidOperationException>(() => unfinished.BuildSecondFlight());
        unfinished.Dispose();

        (QuicLookClientHandshake client, QuicLookServerFront front, _, QuicLookServerAnswer answer) = CompleteHandshake();
        using (client)
        using (front)
        using (Session serverSession = answer.Session!)
        {
            IReadOnlyList<byte[]> cover = client.BuildSecondFlight();
            Assert.Equal(3, cover.Count);
            Assert.Equal(1250, cover[0].Length);
            Assert.Equal(39, cover[1].Length);
            int finishedSize = QuicCoverFlight.FinishedLikeSize(client.CipherSuite, client.ServerSourceConnectionId.Length, 0);
            Assert.Equal(finishedSize, cover[2].Length);
            Assert.True(serverSession.Has(ProtocolV2.CapPq));
        }
    }

    [Fact]
    public void Client_IgnoresTamperedReply_AndStillCompletesWithOriginal()
    {
        byte[] psk = Psk();
        var clock = new FixedTimeProvider(BaseTime);
        using var front = new QuicLookServerFront(psk, Caps, new SequenceRandom(0x33, 1), clock);
        using var client = new QuicLookClientHandshake(psk, "example.test", Caps, 1250, new SequenceRandom(0x11, 0), clock);
        byte[][] flight = client.Resend();
        Assert.Equal(QuicLookServerVerdict.Incomplete, front.Offer(Remote, flight[0]).Verdict);
        QuicLookServerAnswer answer = front.Offer(Remote, flight[1]);
        Assert.Equal(QuicLookServerVerdict.Replied, answer.Verdict);
        byte[] tampered = (byte[])answer.Datagrams[1].Clone();
        tampered[100] ^= 0x01;
        Assert.Equal(QuicLookHandshakeStatus.Incomplete, client.Receive(answer.Datagrams[0]));
        Assert.Equal(QuicLookHandshakeStatus.Incomplete, client.Receive(tampered));
        Assert.False(client.IsCompleted);
        Assert.Equal(QuicLookHandshakeStatus.Completed, client.Receive(answer.Datagrams[1]));
        Assert.True(client.IsCompleted);
        Assert.Equal(answer.SessionId, client.SessionId);
        answer.Session?.Dispose();
    }

    [Fact]
    public void Client_FailsWithStaleTimestamp_WhenReplyIsTooOld()
    {
        byte[] psk = Psk();
        var clock = new FixedTimeProvider(BaseTime);
        using var front = new QuicLookServerFront(psk, Caps, new SequenceRandom(0x33, 1), clock);
        using var client = new QuicLookClientHandshake(psk, "example.test", Caps, 1250, new SequenceRandom(0x11, 0), clock);
        byte[][] flight = client.Resend();
        front.Offer(Remote, flight[0]);
        QuicLookServerAnswer answer = front.Offer(Remote, flight[1]);
        Assert.Equal(QuicLookServerVerdict.Replied, answer.Verdict);
        clock.Now = clock.Now.AddSeconds(ProtocolConstants.MaxTimestampSkewSeconds + 1);
        Assert.Equal(QuicLookHandshakeStatus.Incomplete, client.Receive(answer.Datagrams[0]));
        Assert.Equal(QuicLookHandshakeStatus.Failed, client.Receive(answer.Datagrams[1]));
        Assert.Equal(QuicLookHandshakeError.StaleTimestamp, client.Error);
        Assert.Null(client.Session);
        answer.Session?.Dispose();
    }

    [Fact]
    public void ServerFront_PassesNonInitialAndShortHeaderDatagramsToSite()
    {
        using var front = new QuicLookServerFront(Psk(), Caps, new SequenceRandom(0x33, 1), new FixedTimeProvider(BaseTime));
        byte[] shortHeader = Enumerable.Repeat((byte)0x40, 1200).ToArray();
        QuicLookServerAnswer a = front.Offer(Remote, shortHeader);
        Assert.Equal(QuicLookServerVerdict.NotOurs, a.Verdict);
        Assert.Empty(a.Datagrams);
        Assert.Single(a.SiteDatagrams);
        Assert.Equal(shortHeader, a.SiteDatagrams[0]);
        Assert.Null(a.Session);
        Assert.Equal(0, front.ActiveFlights);

        byte[] random = Enumerable.Range(0, 64).Select(i => (byte)(i * 13 + 5)).ToArray();
        QuicLookServerAnswer b = front.Offer(Remote, random);
        Assert.Equal(QuicLookServerVerdict.NotOurs, b.Verdict);
        Assert.Equal(random, b.SiteDatagrams[0]);

        byte[] empty = [];
        Assert.Equal(QuicLookServerVerdict.NotOurs, front.Offer(Remote, empty).Verdict);

        // A ClientHello with a wrong ECH payload size or bad trailing X25519 share is forwarded to the site.
        var client = new QuicLookClientHandshake(Psk(), "example.test", Caps, 1250, new SequenceRandom(0x11, 0), new FixedTimeProvider(BaseTime));
        byte[] hello = client.ClientHello;
        hello[^1] ^= 0x01; // breaks the ECH extension or X25519 share consistency
        byte[][] forged = QuicClientInitial.Assemble(hello, new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 }, [], 1250, 0);
        front.Offer(Remote, forged[0]);
        QuicLookServerAnswer c = front.Offer(Remote, forged[1]);
        Assert.Equal(QuicLookServerVerdict.NotOurs, c.Verdict);
        Assert.Contains(forged[0], c.SiteDatagrams);
        Assert.Contains(forged[1], c.SiteDatagrams);
        client.Dispose();
    }

    [Fact]
    public void ServerFront_SuppressesImmediateRepeat_ThenResendsCachedFlight()
    {
        byte[] psk = Psk();
        var clock = new FixedTimeProvider(BaseTime);
        using var front = new QuicLookServerFront(psk, Caps, new SequenceRandom(0x33, 1), clock);
        using var client = new QuicLookClientHandshake(psk, "example.test", Caps, 1250, new SequenceRandom(0x11, 0), clock);
        byte[][] flight = client.Resend();
        front.Offer(Remote, flight[0]);
        QuicLookServerAnswer first = front.Offer(Remote, flight[1]);
        Assert.Equal(QuicLookServerVerdict.Replied, first.Verdict);
        Assert.NotNull(first.Session);
        Assert.Equal(1, front.ActiveFlights);

        // A duplicate within 100 ms is suppressed.
        QuicLookServerAnswer immediate = front.Offer(Remote, flight[1]);
        Assert.Equal(QuicLookServerVerdict.Incomplete, immediate.Verdict);
        Assert.Empty(immediate.Datagrams);
        Assert.Null(immediate.Session);

        // After 100 ms the cached flight is resent without creating a new session.
        clock.Now = clock.Now.AddMilliseconds(QuicLookServerFront.ResendGapMilliseconds);
        QuicLookServerAnswer repeat = front.Offer(Remote, flight[1]);
        Assert.Equal(QuicLookServerVerdict.Repeat, repeat.Verdict);
        Assert.Null(repeat.Session);
        Assert.Equal(first.SessionId, repeat.SessionId);
        Assert.Equal(first.Datagrams.Count, repeat.Datagrams.Count);
        for (int i = 0; i < repeat.Datagrams.Count; i++) Assert.Equal(first.Datagrams[i], repeat.Datagrams[i]);
        Assert.Equal(1, front.ActiveFlights);

        // The repeated ClientHello still completes the original client handshake.
        foreach (byte[] datagram in repeat.Datagrams) client.Receive(datagram);
        Assert.True(client.IsCompleted);
        Assert.Equal(first.SessionId, client.SessionId);
        first.Session?.Dispose();
    }

    [Fact]
    public void ServerFront_RefusesNoCommonVersion_WithoutCreatingSession()
    {
        byte[] psk = Psk();
        var clock = new FixedTimeProvider(BaseTime);
        using var front = new QuicLookServerFront(psk, Caps, new SequenceRandom(0x33, 1), clock);
        QuicLookHybridInit init = QuicLookHybridInit.Create(psk, "example.test", Caps, 144, new SequenceRandom(0x41, 0), clock.Now.ToUnixTimeSeconds(), [1, 1]);
        byte[] dcid = [9, 8, 7, 6, 5, 4, 3, 2];
        byte[][] flight = QuicClientInitial.Assemble(init.ClientHello, dcid, [], 1250, 0);
        Assert.Equal(QuicLookServerVerdict.Incomplete, front.Offer(Remote, flight[0]).Verdict);
        QuicLookServerAnswer answer = front.Offer(Remote, flight[1]);
        Assert.Equal(QuicLookServerVerdict.Refused, answer.Verdict);
        Assert.Null(answer.Session);
        Assert.Equal(QuicLookHandshakeError.NoCommonVersion, answer.Error);
        Assert.Equal(2, answer.Datagrams.Count);
        Assert.All(answer.Datagrams, d => Assert.Equal(1250, d.Length));
        Assert.Equal(1, front.ActiveFlights);

        // The refused flight is cached and repeated like a normal reply, still without a session.
        clock.Now = clock.Now.AddMilliseconds(QuicLookServerFront.ResendGapMilliseconds);
        QuicLookServerAnswer repeat = front.Offer(Remote, flight[1]);
        Assert.Equal(QuicLookServerVerdict.Repeat, repeat.Verdict);
        Assert.Null(repeat.Session);
    }

    [Fact]
    public void ServerFront_RefusesReplayOfAcceptedEphemeralKey_UnderNewFlight()
    {
        byte[] psk = Psk();
        var clock = new FixedTimeProvider(BaseTime);
        // Capture a valid ClientHello Initial flight from a real client.
        using var client = new QuicLookClientHandshake(psk, "example.test", Caps, 1250, new SequenceRandom(0x11, 0), clock);
        byte[][] flight = client.Resend();
        using var front = new QuicLookServerFront(psk, Caps, new SequenceRandom(0x33, 1), clock);
        front.Offer(Remote, flight[0]);
        QuicLookServerAnswer first = front.Offer(Remote, flight[1]);
        Assert.Equal(QuicLookServerVerdict.Replied, first.Verdict);

        // Replay the same ClientHello under a different connection id to the same
        // responder: the hybrid replay memory rejects it as not-ours, without a reply.
        byte[][] replayed = QuicClientInitial.Assemble(client.ClientHello, [7, 7, 7, 7, 7, 7, 7, 7], [], 1250, 0);
        var otherSender = new IPEndPoint(IPAddress.Parse("203.0.113.9"), 443);
        QuicLookServerAnswer replayPart = front.Offer(otherSender, replayed[0]);
        Assert.Equal(QuicLookServerVerdict.Incomplete, replayPart.Verdict);
        QuicLookServerAnswer replay = front.Offer(otherSender, replayed[1]);
        Assert.Equal(QuicLookServerVerdict.NotOurs, replay.Verdict);
        Assert.Null(replay.Session);
        Assert.Contains(replayed[0], replay.SiteDatagrams);
        Assert.Contains(replayed[1], replay.SiteDatagrams);
        Assert.Equal(2, front.ActiveFlights);
        first.Session?.Dispose();
    }

    [Fact]
    public void DataShaper_UsesSessionIdAndPathDerivedConnectionId_AndRejectsTamperedCid()
    {
        byte[] psk = Psk();
        var client = new QuicLookDataShaper(psk, client: true, new SequenceRandom(0x51));
        var server = new QuicLookDataShaper(psk, client: false, new SequenceRandom(0x52));
        byte[] inner = new byte[60];
        BinaryPrimitives.WriteUInt32BigEndian(inner, 0x11223344);
        inner[4] = 0x80 | 7; // phase bit set, path 7
        for (int i = 5; i < inner.Length; i++) inner[i] = (byte)(i * 3);
        byte[] wrapped = client.Wrap(inner);
        Assert.Equal(inner.Length + 9, wrapped.Length);
        Assert.Equal(0x40 | (wrapped[0] & 0x3f), wrapped[0]);
        Assert.Equal(QuicLookDataShaper.DeriveConnectionId(psk, 0x11223344, 7), wrapped[1..9]);
        Assert.True(server.TryPeekSessionId(wrapped, out uint sid, out byte path));
        Assert.Equal(0x11223344u, sid);
        Assert.Equal((byte)7, path);
        Assert.True(server.TryUnwrap(wrapped, out byte[] unwrapped));
        Assert.Equal(inner, unwrapped);

        // A corrupted connection id is rejected by the server-side check.
        byte[] wrongCid = (byte[])wrapped.Clone();
        wrongCid[1] ^= 0x01;
        Assert.False(server.TryUnwrap(wrongCid, out _));
        Assert.False(server.TryPeekSessionId(wrongCid, out _));

        // A long-header packet is not a data packet.
        byte[] longHeader = (byte[])wrapped.Clone();
        longHeader[0] = 0xc0;
        Assert.False(server.TryUnwrap(longHeader, out _));

        // Short packets are rejected rather than throwing.
        Assert.False(server.TryUnwrap(wrapped.AsSpan(0, 20), out _));

        // Server packets carry no connection id; client unwrap restores the inner header.
        byte[] serverInner = (byte[])inner.Clone();
        serverInner[4] = 3;
        byte[] serverWrapped = server.Wrap(serverInner);
        Assert.Equal(serverInner.Length + 1, serverWrapped.Length);
        Assert.True(client.TryUnwrap(serverWrapped, out byte[] serverUnwrapped));
        Assert.Equal(serverInner, serverUnwrapped);
        Assert.False(server.TryUnwrap(serverWrapped, out _));
    }

    [Fact]
    public void DataShaper_DerivesConnectionIdWithUpstreamAesBlockLayout()
    {
        // Independent re-derivation: HKDF-Expand(SHA-256, psk, info, 16) and a single
        // AES-128 ECB block over (sid BE, path, 11 zero bytes), first 8 bytes.
        byte[] psk = Psk(0x20);
        byte[] cidKey = System.Security.Cryptography.HKDF.Expand(System.Security.Cryptography.HashAlgorithmName.SHA256, psk, 16, Encoding.ASCII.GetBytes("tsubasa quic data cid v1"));
        byte[] block = new byte[16];
        BinaryPrimitives.WriteUInt32BigEndian(block, 0xa1b2c3d4);
        block[4] = 0x7f;
        using var aes = System.Security.Cryptography.Aes.Create();
        aes.Key = cidKey;
        byte[] expected = new byte[16];
        aes.EncryptEcb(block, expected, System.Security.Cryptography.PaddingMode.None);
        Assert.Equal(expected[..8], QuicLookDataShaper.DeriveConnectionId(psk, 0xa1b2c3d4, 0xff));
        Assert.Equal(Convert.ToHexString(expected[..8]), Convert.ToHexString(QuicLookDataShaper.DeriveConnectionId(psk, 0xa1b2c3d4, 0x7f)));
    }

    [Fact]
    public void LookClientHello_BuilderAndParser_AcceptIndependentShareAndRejectTruncatedEch()
    {
        var init = QuicLookHybridInit.Create(Psk(), "example.test", Caps, 144, new SequenceRandom(0x61, 0), BaseTime.ToUnixTimeSeconds());
        Assert.True(LookClientHelloParser.TryParse(init.ClientHello, out LookParsedClientHello? hello, out string? error), error);
        Assert.NotNull(hello);
        Assert.Equal(init.EchPayload, hello.EchPayload);
        Assert.Equal(init.KemEncapsulationKey, hello.MlKemEncapsulationKey);
        Assert.Equal(init.ClientEphemeralPublicKey, hello.EphemeralClientPublicKey);
        // CapTwoKeys accepts a browser-style standalone X25519 share unrelated to the hybrid key.
        byte[] wrongX = (byte[])init.ClientEphemeralPublicKey.Clone();
        wrongX[0] ^= 0x01;
        byte[] independentHello = QuicHybridClientHello.BuildLook("example.test", init.ClientRandom, init.HybridShare, wrongX, init.EchOuterBody);
        Assert.True(LookClientHelloParser.TryParse(independentHello, out LookParsedClientHello? independent, out string? independentError), independentError);
        Assert.NotNull(independent);
        Assert.False(independent.UsesOldKeyShareStyle);
        Assert.Equal(wrongX, independent.X25519Share);
        Assert.Equal(init.ClientEphemeralPublicKey, independent.EphemeralClientPublicKey);

        // A syntactically valid hello with a truncated ECH extension is rejected by the parser.
        byte[] truncated = init.ClientHello.AsSpan(0, init.ClientHello.Length - 1).ToArray();
        Assert.False(LookClientHelloParser.TryParse(truncated, out _, out _));
    }
    [Fact]
    public void ReturningVisitor_OffersSiteSizedTicket_AndGetsShortHandshakeFlight()
    {
        byte[] psk = Psk();
        byte[] ticket = QuicLookTickets.CreateTicket("www.google.com", new SequenceRandom(0x71, 4));
        Assert.Equal(416 + "www.google.com".Length, ticket.Length);
        Assert.Equal((192, 0), QuicLookTickets.GivenBefore("example.test"));
        Assert.Equal((416 + "www.google.com".Length, 70), QuicLookTickets.GivenBefore("www.google.com"));
        Assert.Equal((416 + "www.youtube.com".Length, 70), QuicLookTickets.GivenBefore("www.youtube.com"));
        Assert.Equal((192, 0), QuicLookTickets.GivenBefore("notgoogle.com"));
        var clock = new FixedTimeProvider(BaseTime);
        using var front = new QuicLookServerFront(psk, Caps, new SequenceRandom(0x33, 1), clock);
        using var client = new QuicLookClientHandshake(psk, "www.google.com", Caps, 1250, new SequenceRandom(0x11, 0), clock, ticket);
        Assert.True(client.Returns);
        Assert.Equal(ticket, client.Ticket.ToArray());
        Assert.False(client.EarlyData);
        Assert.True(LookClientHelloParser.TryParse(client.ClientHello, out LookParsedClientHello? hello, out string? error), error);
        Assert.NotNull(hello);
        Assert.Contains((ushort)0x0029, hello.ExtensionTypes);
        Assert.Equal(0x0029, hello.ExtensionTypes[^1]);
        Assert.DoesNotContain((ushort)0x002a, hello.ExtensionTypes);
        byte[][] flight = client.Resend();
        Assert.Equal(QuicLookServerVerdict.Incomplete, front.Offer(Remote, flight[0]).Verdict);
        QuicLookServerAnswer answer = front.Offer(Remote, flight[1]);
        Assert.Equal(QuicLookServerVerdict.Replied, answer.Verdict);
        Assert.NotNull(answer.Session);
        Assert.Null(answer.Path);
        Assert.Equal(2, answer.Datagrams.Count);
        Assert.Equal(1250, answer.Datagrams[0].Length);
        Assert.InRange(answer.Datagrams[1].Length, 235 + 60, 235 + 379);
        Assert.True(QuicLookWire.TryParseLongHeader(answer.Datagrams[1], 0, out QuicLongHeaderInfo? handshakeInfo));
        Assert.NotNull(handshakeInfo);
        Assert.True(handshakeInfo.IsHandshake);
        Assert.Equal(0xc0, answer.Datagrams[1][handshakeInfo.Offset] & 0xc0);
        // The server's Initial ServerHello carries the six-byte ticket PSK extension.
        Assert.True(QuicLookWire.TryParseLongHeader(answer.Datagrams[0], 0, out QuicLongHeaderInfo? initialInfo));
        Assert.NotNull(initialInfo);
        var serverKeys = QuicInitialKeys.Derive(client.DestinationConnectionId).Server;
        long largest = -1;
        Assert.True(serverKeys.TryOpen(answer.Datagrams[0], initialInfo.PacketNumberOffset, ref largest, out byte[] payload, out _));
        var ranges = new List<CryptoRange>();
        var data = new List<(int Offset, byte[] Data)>();
        Assert.True(QuicFrameParser.TryParse(payload, ranges, data, out _));
        Assert.Equal(1184, data.Sum(item => item.Data.Length));
        foreach (byte[] datagram in answer.Datagrams)
        {
            QuicLookHandshakeStatus status = client.Receive(datagram);
            if (status == QuicLookHandshakeStatus.Failed) throw new Xunit.Sdk.XunitException(client.Error + " " + client.ErrorMessage);
            if (status == QuicLookHandshakeStatus.Completed) break;
        }
        Assert.Equal(QuicLookHandshakeStatus.Completed, client.Receive([]));
        Assert.Equal(answer.SessionId, client.SessionId);
        // A repeated hello from the issued server SCID gets no upstream response.
        IReadOnlyList<byte[]> cover = client.BuildSecondFlight();
        QuicLookServerAnswer repeated = front.Offer(Remote, cover[0]);
        Assert.Equal(QuicLookServerVerdict.Incomplete, repeated.Verdict);
        Assert.Empty(repeated.Datagrams);
        answer.Session!.Dispose();
        client.Session!.Dispose();
    }

    [Fact]
    public void ReturnedPath_ReportsHereRefusal_AndClearsSession()
    {
        byte[] psk = Psk();
        var clock = new FixedTimeProvider(BaseTime);
        uint requested = 0x01020304;
        using var front = new QuicLookServerFront(psk, Caps, new SequenceRandom(0x33, 1), clock, here: _ => false);
        using var client = new QuicLookClientHandshake(psk, "path.test", Caps, 1250, new SequenceRandom(0x11, 0), clock, path: new QuicLookPathJoin(requested, 9, Back: true));
        Assert.True(client.UsesFlowConnectionId);
        Assert.Equal(new QuicLookPathJoin(requested, 9, true), client.Path);
        byte[][] flight = client.Resend();
        Assert.Equal(QuicLookServerVerdict.Incomplete, front.Offer(Remote, flight[0]).Verdict);
        QuicLookServerAnswer answer = front.Offer(Remote, flight[1]);
        Assert.Equal(QuicLookServerVerdict.Replied, answer.Verdict);
        Assert.Null(answer.Session);
        Assert.Null(answer.NegotiatedSession);
        Assert.Equal(0u, answer.SessionId);
        Assert.Equal(new QuicLookPathJoin(requested, 9, true), answer.Path);
        Assert.Equal(2, answer.Datagrams.Count);
        Assert.All(answer.Datagrams, datagram => Assert.Equal(1250, datagram.Length));
        foreach (byte[] datagram in answer.Datagrams)
        {
            QuicLookHandshakeStatus status = client.Receive(datagram);
            if (status == QuicLookHandshakeStatus.Completed) break;
        }
        Assert.Equal(QuicLookHandshakeStatus.Completed, client.Receive([]));
        Assert.True(client.Gone);
        Assert.NotNull(client.Session);
        Assert.Null(client.NegotiatedSession);
        Assert.Equal(new QuicLookPathJoin(requested, 9, true), client.Path);
        Assert.Equal(QuicLookDataShaper.DeriveFlowConnectionId(psk, client.EphemeralClientPublicKey, requested, 9), client.ServerSourceConnectionId.ToArray());
        // An early packet after an answered hello is swallowed, not passed to the site.
        byte[] inner = new byte[48];
        BinaryPrimitives.WriteUInt32BigEndian(inner, requested);
        inner[4] = 9;
        byte[] early = client.Early(client.Shaper(), inner);
        Assert.True(QuicLookDataShaper.IsEarly(early));
        QuicLookServerAnswer suppressed = front.Offer(Remote, early);
        Assert.Equal(QuicLookServerVerdict.Incomplete, suppressed.Verdict);
        Assert.Empty(suppressed.Datagrams);
        Assert.Empty(suppressed.SiteDatagrams);
        byte[] unknownEarly = early.ToArray();
        unknownEarly[6] ^= 1;
        QuicLookServerAnswer site = front.Offer(new IPEndPoint(IPAddress.Parse("198.51.100.4"), 443), unknownEarly);
        Assert.Equal(QuicLookServerVerdict.NotOurs, site.Verdict);
        Assert.Single(site.SiteDatagrams);
        Assert.Equal(unknownEarly, site.SiteDatagrams[0]);
        client.Session!.Dispose();
    }
    [Fact]
    public void ReturningVisitor_WithCustomSiteShape_UsesSameDatagramReply()
    {
        byte[] psk = Psk();
        var clock = new FixedTimeProvider(BaseTime);
        var shape = new LookFirstFlightShape([
            new LookDatagramShape(1250, [
                LookPacketShape.Of(QuicPacketClass.Initial, 1250, acknowledges: true, new CryptoRange(0, 1178)),
            ]),
            new LookDatagramShape(1250, [
                LookPacketShape.Of(QuicPacketClass.Handshake, 1250),
            ]),
        ]);
        using var front = new QuicLookServerFront(psk, Caps, new SequenceRandom(0x37, 2), clock, flightShape: shape);
        using var client = new QuicLookClientHandshake(psk, "shape.test", Caps, 1250, new SequenceRandom(0x19, 1), clock, ticket: new byte[192]);
        byte[][] flight = client.Resend();
        Assert.Equal(QuicLookServerVerdict.Incomplete, front.Offer(Remote, flight[0]).Verdict);
        QuicLookServerAnswer answer = front.Offer(Remote, flight[1]);
        Assert.Equal(QuicLookServerVerdict.Replied, answer.Verdict);
        Assert.NotNull(answer.Session);
        Assert.Equal(2, answer.Datagrams.Count);
        Assert.Equal(1256, answer.Datagrams[0].Length);
        Assert.InRange(answer.Datagrams[1].Length, 295, 614);
        foreach (byte[] datagram in answer.Datagrams)
        {
            QuicLookHandshakeStatus status = client.Receive(datagram);
            if (status == QuicLookHandshakeStatus.Completed) break;
        }
        Assert.Equal(QuicLookHandshakeStatus.Completed, client.Receive([]));
        Assert.Equal(answer.SessionId, client.SessionId);
        Assert.Equal(1184, client.ServerHello.Length);
        answer.Session!.Dispose();
        client.Session!.Dispose();
    }

    [Fact]
    public void ReturningVisitor_FreedRoomShape_CompletesWithSameLengthFlight()
    {
        byte[] psk = Psk();
        var clock = new FixedTimeProvider(BaseTime);
        var shape = new LookFirstFlightShape([
            new LookDatagramShape(1250, [
                LookPacketShape.Of(QuicPacketClass.Initial, 1250, acknowledges: true, new CryptoRange(0, 600)),
            ]),
            new LookDatagramShape(1250, [
                LookPacketShape.Of(QuicPacketClass.Initial, 800, crypto: new CryptoRange(600, 578)),
                LookPacketShape.Of(QuicPacketClass.Handshake, 450),
            ]),
            new LookDatagramShape(1250, [
                LookPacketShape.Of(QuicPacketClass.Handshake, 1250),
            ]),
        ]);
        using var front = new QuicLookServerFront(psk, Caps, new SequenceRandom(0x39, 2), clock, flightShape: shape);
        using var client = new QuicLookClientHandshake(psk, "room.test", Caps, 1250, new SequenceRandom(0x1b, 1), clock, ticket: new byte[192]);
        byte[][] flight = client.Resend();
        Assert.Equal(QuicLookServerVerdict.Incomplete, front.Offer(Remote, flight[0]).Verdict);
        QuicLookServerAnswer answer = front.Offer(Remote, flight[1]);
        Assert.Equal(QuicLookServerVerdict.Replied, answer.Verdict);
        Assert.NotNull(answer.Session);
        Assert.Equal(2, answer.Datagrams.Count);
        Assert.All(answer.Datagrams, datagram => Assert.Equal(1250, datagram.Length));
        foreach (byte[] datagram in answer.Datagrams)
        {
            QuicLookHandshakeStatus status = client.Receive(datagram);
            if (status == QuicLookHandshakeStatus.Completed) break;
        }
        Assert.Equal(QuicLookHandshakeStatus.Completed, client.Receive([]));
        Assert.Equal(1184, client.ServerHello.Length);
        answer.Session!.Dispose();
        client.Session!.Dispose();
    }

    [Fact]
    public void CompletedHandshake_ExposesHybridKeyMaterial_ForALatestSession()
    {
        byte[] psk = Psk();
        var completed = CompleteHandshake(psk);
        using var client = completed.Client;
        QuicLookServerAnswer answer = completed.Answer;
        try
        {
            QuicLookNegotiatedSession? clientSession = client.NegotiatedSession;
            QuicLookNegotiatedSession? serverSession = answer.NegotiatedSession;
            Assert.NotNull(clientSession);
            Assert.NotNull(serverSession);
            Assert.True(clientSession.IsClient);
            Assert.True(clientSession.IsInitiator);
            Assert.False(serverSession.IsClient);
            Assert.Equal(client.SessionId, clientSession.SessionId);
            Assert.Equal(answer.SessionId, serverSession.SessionId);
            Assert.Equal(ProtocolV2.Version, clientSession.Version);
            Assert.Equal(clientSession.LocalCapabilities & clientSession.PeerCapabilities, clientSession.NegotiatedCapabilities);
            Assert.Equal(ProtocolV2.CapPq, clientSession.NegotiatedCapabilities & ProtocolV2.CapPq);
            Assert.Equal(clientSession.NegotiatedCapabilities, serverSession.NegotiatedCapabilities);
            Assert.Equal(32, clientSession.ClientEphemeralPublicKey.Length);
            Assert.Equal(32, clientSession.ServerEphemeralPublicKey.Length);
            Assert.Equal(32, clientSession.X25519SharedSecret.Length);
            Assert.Equal(32, clientSession.ChainKey.Length);
            Assert.Equal(32, clientSession.MlKemSharedSecret.Length);
            Assert.Equal(1184, clientSession.MlKemEncapsulationKey.Length);
            Assert.Equal(1088, clientSession.MlKemCiphertext.Length);
            Assert.Equal(clientSession.ClientEphemeralPublicKey, serverSession.ClientEphemeralPublicKey);
            Assert.Equal(clientSession.ServerEphemeralPublicKey, serverSession.ServerEphemeralPublicKey);
            Assert.Equal(clientSession.X25519SharedSecret, serverSession.X25519SharedSecret);
            Assert.Equal(clientSession.ChainKey, serverSession.ChainKey);
            Assert.Equal(clientSession.MlKemSharedSecret, serverSession.MlKemSharedSecret);
            Assert.Equal(clientSession.MlKemEncapsulationKey, serverSession.MlKemEncapsulationKey);
            Assert.Equal(clientSession.MlKemCiphertext, serverSession.MlKemCiphertext);
            Assert.Equal(clientSession.ClientToServerInitialKey, serverSession.ClientToServerInitialKey);
            Assert.Equal(clientSession.ClientToServerKey, serverSession.ClientToServerKey);
            Assert.Equal(clientSession.ServerToClientKey, serverSession.ServerToClientKey);
            InitialKeyMaterial initial = SessionKeySchedule.DeriveInitial(psk, clientSession.X25519SharedSecret,
                clientSession.ClientEphemeralPublicKey, clientSession.ServerEphemeralPublicKey,
                clientSession.Version, clientSession.NegotiatedCapabilities);
            Assert.Equal(initial.ClientToServer, clientSession.ClientToServerInitialKey);
            Assert.Equal(initial.ServerToClient, clientSession.ServerToClientInitialKey);
            Assert.Equal(initial.Chain, clientSession.ChainKey);
            UpgradedKeyMaterial upgraded = SessionKeySchedule.DeriveHybridUpgraded(clientSession.ChainKey,
                clientSession.MlKemSharedSecret, clientSession.MlKemEncapsulationKey, clientSession.MlKemCiphertext);
            Assert.Equal(upgraded.ClientToServer, clientSession.ClientToServerKey);
            Assert.Equal(upgraded.ServerToClient, clientSession.ServerToClientKey);
            Assert.NotEqual(clientSession.ClientToServerInitialKey, clientSession.ClientToServerKey);
        }
        finally
        {
            answer.Session?.Dispose();
        }
    }
}
