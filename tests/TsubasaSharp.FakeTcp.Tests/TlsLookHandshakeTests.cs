using System.Net;
using System.Security.Cryptography;
using TsubasaSharp.Crypto;
using TsubasaSharp.FakeTcp;
using TsubasaSharp.Protocol;
using Xunit;

namespace TsubasaSharp.FakeTcp.Tests;

public sealed class TlsLookHandshakeTests
{
    private static byte[] FixedPsk(byte offset = 0)
    {
        byte[] psk = new byte[32];
        for (int i = 0; i < psk.Length; i++) psk[i] = (byte)(i + offset);
        return psk;
    }

    private static byte[] WholeHello(TlsLookClientHandshake client) =>
        client.Hello.SelectMany(static segment => segment).ToArray();

    private static TlsLookServer NewServer(byte[] psk, TimeProvider time, params byte[][] keys)
    {
        if (keys.Length == 0) keys = [psk];
        return new TlsLookServer(new TlsLookServerOptions { PreSharedKeys = keys, TimeProvider = time });
    }

    [Fact]
    public void HybridTlsLook_RoundTrips_AndBothSidesDerivePhaseOneSession()
    {
        byte[] psk = FixedPsk();
        ManualTimeProvider time = new();
        TlsLookClientHandshake client = new(psk, "example.test", new TlsLookClientOptions { TimeProvider = time, Returns = true });
        TlsLookServer server = NewServer(psk, time);

        IReadOnlyList<byte[]> hello = client.Hello;
        Assert.True(hello.Count >= 2);
        Assert.All(hello, segment => Assert.InRange(segment.Length, 1, 1400));
        byte[] helloRecord = WholeHello(client);
        Assert.Equal(TlsLookWire.ContentTypeHandshake, helloRecord[0]);
        Assert.Equal(3, helloRecord[1]);

        TlsLookServerResult accepted = server.AcceptClientHello(helloRecord);
        Assert.Equal(TlsLookServerVerdict.Answered, accepted.Verdict);
        Assert.Equal(TlsLookHandshakeError.None, accepted.Error);
        Assert.Equal(0, accepted.KeyIndex);
        TlsLookServerAnswer answer = Assert.IsType<TlsLookServerAnswer>(accepted.Answer);
        Assert.Equal("example.test", answer.ServerName);
        Assert.Null(answer.Path);
        Assert.Equal(TlsLookHandshakeError.None, answer.Error);
        Assert.NotNull(answer.Session);
        // A PSK Hello produces the upstream returning flight: ServerHello + CCS + short Finished-sized data.
        Assert.Single(answer.Segments);
        Assert.All(answer.Segments, segment => Assert.InRange(segment.Length, 1, 1400));

        TlsLookClientResult received = client.Receive(answer.Segments[0]);
        Assert.Equal(TlsLookClientVerdict.Completed, received.Verdict);
        Assert.Equal(TlsLookHandshakeError.None, received.Error);
        Assert.True(client.IsCompleted);
        Assert.False(client.Gone);
        Assert.Equal(TlsLookWire.SuiteAes128GcmSha256, client.NegotiatedSuite);
        Session clientSession = Assert.IsType<Session>(client.Session);
        Assert.Same(clientSession, received.Session);
        Session serverSession = Assert.IsType<Session>(answer.Session);
        Assert.Equal(clientSession.SessionId, serverSession.SessionId);
        Assert.True(clientSession.IsInitiator);
        Assert.False(serverSession.IsInitiator);
        Assert.True(clientSession.Has(ProtocolV2.CapPq));
        Assert.True(clientSession.Has(ProtocolV2.Cap312));
        Assert.True(serverSession.Has(ProtocolV2.CapPq));
        Assert.True(serverSession.Has(ProtocolV2.Cap312));
        Assert.Equal(8, clientSession.HeaderSize);
        Assert.Equal(1, clientSession.SendPhase);
        Assert.Equal(1, serverSession.SendPhase);
        Assert.False(clientSession.CanUpgradePostQuantum);
        Assert.False(serverSession.CanUpgradePostQuantum);

        byte[] wire = clientSession.Send([1, 2, 3, 4, 5]);
        SessionOpenResult opened = serverSession.Open(wire);
        Assert.True(opened.Success);
        Assert.Equal(new byte[] { 1, 2, 3, 4, 5 }, opened.Plaintext);
        byte[] reverse = serverSession.Send([9, 8, 7]);
        SessionOpenResult reverseOpened = clientSession.Open(reverse);
        Assert.True(reverseOpened.Success);
        Assert.Equal(new byte[] { 9, 8, 7 }, reverseOpened.Plaintext);

        byte[] finished = client.Finished();
        Assert.Equal(6 + 5 + TlsLookWire.FinishedLength(client.NegotiatedSuite!.Value), finished.Length);
        Assert.Equal(TlsLookWire.ContentTypeChangeCipherSpec, finished[0]);
        Assert.Equal([1], finished.AsSpan(5, 1).ToArray());
        Assert.Equal(TlsLookWire.ContentTypeApplicationData, finished[6]);
        Assert.Equal(3, finished[7]);
        Assert.Equal(TlsLookClientVerdict.Failed, client.Receive(answer.Segments[0]).Verdict);
        Assert.Throws<InvalidOperationException>(() => new TlsLookClientHandshake(psk, "x").Finished());
        clientSession.Dispose();
        serverSession.Dispose();
    }

    [Fact]
    public void SecondHelloWithSameEphemeral_IsReplay_AndGetsNoSession()
    {
        byte[] psk = FixedPsk(3);
        ManualTimeProvider time = new();
        TlsLookClientHandshake client = new(psk, "replay.test", new TlsLookClientOptions { TimeProvider = time });
        TlsLookServer server = NewServer(psk, time);
        byte[] hello = WholeHello(client);
        TlsLookServerResult first = server.AcceptClientHello(hello);
        Assert.Equal(TlsLookServerVerdict.Answered, first.Verdict);
        TlsLookServerResult second = server.AcceptClientHello(hello);
        Assert.Equal(TlsLookServerVerdict.Ignored, second.Verdict);
        Assert.Equal(TlsLookHandshakeError.Replay, second.Error);
        Assert.Null(second.Answer);
        Assert.Equal(-1, second.KeyIndex);
        first.Answer!.Session!.Dispose();
    }

    [Fact]
    public void WrongPsk_AndStaleTimestamp_AreIgnored()
    {
        byte[] psk = FixedPsk(7);
        ManualTimeProvider time = new();
        TlsLookClientHandshake wrongClient = new(psk, "wrong.test", new TlsLookClientOptions { TimeProvider = time });
        TlsLookServer otherServer = NewServer(FixedPsk(99), time);
        TlsLookServerResult wrong = otherServer.AcceptClientHello(WholeHello(wrongClient));
        Assert.Equal(TlsLookServerVerdict.Ignored, wrong.Verdict);
        Assert.Equal(TlsLookHandshakeError.AuthFailed, wrong.Error);
        Assert.Null(wrong.Answer);

        TlsLookClientHandshake staleClient = new(psk, "stale.test", new TlsLookClientOptions { TimeProvider = time });
        time.Advance(TimeSpan.FromSeconds(121));
        TlsLookServer server = NewServer(psk, time);
        TlsLookServerResult stale = server.AcceptClientHello(WholeHello(staleClient));
        Assert.Equal(TlsLookServerVerdict.Ignored, stale.Verdict);
        Assert.Equal(TlsLookHandshakeError.StaleTimestamp, stale.Error);
        Assert.Null(stale.Answer);
    }

    [Fact]
    public void MultiKeyServer_ReportsMatchingKeyIndex()
    {
        byte[] good = FixedPsk(10);
        ManualTimeProvider time = new();
        TlsLookClientHandshake client = new(good, "keys.test", new TlsLookClientOptions { TimeProvider = time });
        TlsLookServer server = NewServer(good, time, FixedPsk(1), FixedPsk(2), good);
        TlsLookServerResult accepted = server.AcceptClientHello(WholeHello(client));
        Assert.Equal(TlsLookServerVerdict.Answered, accepted.Verdict);
        Assert.Equal(2, accepted.KeyIndex);
        Assert.Equal(2, accepted.Answer!.KeyIndex);
        Assert.Equal(TlsLookClientVerdict.Completed, client.Receive(accepted.Answer.Segments[0]).Verdict);
        accepted.Answer.Session!.Dispose();
        client.Session!.Dispose();
    }

    [Fact]
    public void NoCommonVersion_GetsAuthenticatedRefusalThatFailsClient()
    {
        byte[] psk = FixedPsk(20);
        ManualTimeProvider time = new();
        TlsLookClientHandshake client = new(psk, "version.test", new TlsLookClientOptions
        {
            TimeProvider = time,
            MinVersion = 3,
            MaxVersion = 3,
        });
        TlsLookServer server = NewServer(psk, time);
        TlsLookServerResult result = server.AcceptClientHello(WholeHello(client));
        Assert.Equal(TlsLookServerVerdict.Answered, result.Verdict);
        Assert.Equal(TlsLookHandshakeError.NoCommonVersion, result.Error);
        Assert.NotNull(result.Answer);
        Assert.Null(result.Answer.Session);
        Assert.Equal(TlsLookHandshakeError.NoCommonVersion, result.Answer.Error);
        TlsLookClientResult received = client.Receive(result.Answer.Segments[0]);
        Assert.Equal(TlsLookClientVerdict.Failed, received.Verdict);
        Assert.Equal(TlsLookHandshakeError.NoCommonVersion, received.Error);
        Assert.Null(received.Session);
        Assert.False(client.IsCompleted);
    }

    [Fact]
    public void PathJoin_ReportsHereResultAndDoesNotHidePath()
    {
        byte[] psk = FixedPsk(30);
        ManualTimeProvider time = new();
        const uint existingSession = 0x01020304;
        TlsLookClientHandshake missing = new(psk, "path.test", new TlsLookClientOptions
        {
            TimeProvider = time,
            Path = new TlsLookPathJoin(existingSession, 9, Back: true),
        });
        TlsLookServer server = new(new TlsLookServerOptions
        {
            PreSharedKeys = [psk],
            TimeProvider = time,
            Here = id => id == existingSession,
        });
        TlsLookServerResult result = server.AcceptClientHello(WholeHello(missing));
        Assert.Equal(TlsLookServerVerdict.Answered, result.Verdict);
        Assert.Equal(new TlsLookPathJoin(existingSession, 9, true), result.Answer!.Path);
        Assert.NotNull(result.Answer.Session);
        TlsLookClientResult received = missing.Receive(result.Answer.Segments[0]);
        Assert.Equal(TlsLookClientVerdict.Completed, received.Verdict);
        Assert.False(missing.Gone);
        Assert.NotEqual(existingSession, result.Answer.Session!.SessionId);
        Assert.Equal(result.Answer.Session.SessionId, received.Session!.SessionId);
        Assert.NotEqual(existingSession, received.Session!.SessionId);
        result.Answer.Session.Dispose();
        received.Session!.Dispose();

        TlsLookClientHandshake present = new(psk, "path.test", new TlsLookClientOptions
        {
            TimeProvider = time,
            Path = new TlsLookPathJoin(77, 2, Back: true),
        });
        server = new(new TlsLookServerOptions { PreSharedKeys = [psk], TimeProvider = time, Here = _ => false });
        TlsLookServerResult second = server.AcceptClientHello(WholeHello(present));
        Assert.Equal(new TlsLookPathJoin(77, 2, true), second.Answer!.Path);
        TlsLookClientResult presentResult = present.Receive(second.Answer.Segments[0]);
        Assert.Equal(TlsLookClientVerdict.Completed, presentResult.Verdict);
        Assert.True(present.Gone);
        second.Answer.Session!.Dispose();
        presentResult.Session!.Dispose();
    }

    [Fact]
    public void SiteFlightShape_SelectsSuiteAndLaterRecordForReply()
    {
        byte[] psk = FixedPsk(40);
        ManualTimeProvider time = new();
        TlsLookClientHandshake client = new(psk, "shape.test", new TlsLookClientOptions
        {
            TimeProvider = time,
        });
        TlsLookServer server = NewServer(psk, time);
        server.SetFlights("shape.test", [new TlsLookFlight(0x1302, [32, 200, 53])]);
        TlsLookServerResult result = server.AcceptClientHello(WholeHello(client));
        Assert.Equal(TlsLookServerVerdict.Answered, result.Verdict);
        Assert.Equal(TlsLookHandshakeError.None, result.Error);
        TlsLookClientResult received = client.Receive(result.Answer!.Segments[0]);
        Assert.Equal(TlsLookClientVerdict.Completed, received.Verdict);
        Assert.Equal((ushort)0x1302, client.NegotiatedSuite);
        Assert.True(client.Session!.Has(ProtocolV2.Cap312));
        Assert.Equal(69, TlsLookWire.FinishedLength(0x1302));
        Assert.Equal(6 + 5 + 69, client.Finished().Length);
        server.SetFlights("shape.test", null);
        result.Answer.Session!.Dispose();
        client.Session!.Dispose();
    }

    [Fact]
    public void ModifiedOrStrayServerSegment_IsIgnored_ThenRealReplyStillCompletes()
    {
        byte[] psk = FixedPsk(50);
        ManualTimeProvider time = new();
        TlsLookClientHandshake client = new(psk, "tamper.test", new TlsLookClientOptions { TimeProvider = time });
        TlsLookServer server = NewServer(psk, time);
        TlsLookServerResult result = server.AcceptClientHello(WholeHello(client));
        byte[] first = result.Answer!.Segments[0];
        byte[] tampered = first.ToArray();
        tampered[1300] ^= 0x80;
        Assert.Equal(TlsLookClientVerdict.Ignored, client.Receive(tampered).Verdict);
        Assert.False(client.IsCompleted);
        Assert.Equal(TlsLookClientVerdict.Ignored, client.Receive(new byte[] { 1, 2, 3, 4, 5 }).Verdict);
        Assert.Equal(TlsLookClientVerdict.Completed, client.Receive(first).Verdict);
        result.Answer.Session!.Dispose();
        client.Session!.Dispose();
    }

    [Fact]
    public void ClientHelloRecord_HasExpectedTlsShapeAndHybridShares()
    {
        byte[] psk = FixedPsk(60);
        ManualTimeProvider time = new();
        TlsLookClientHandshake client = new(psk, "shape.tls.test", new TlsLookClientOptions { TimeProvider = time, Returns = true });
        byte[] record = WholeHello(client);
        Assert.True(TlsLookWire.TryCutRecord(record, out byte type, out ReadOnlySpan<byte> body, out ReadOnlySpan<byte> trailing));
        Assert.Equal(22, type);
        Assert.Empty(trailing.ToArray());
        Assert.True(TlsLookWire.TryParseClientHello(body, out TlsLookClientHello? hello));
        Assert.NotNull(hello);
        Assert.Equal("shape.tls.test", TlsLookWire.ServerName(hello));
        Assert.Contains((ushort)0x0304, TlsLookWire.SupportedVersions(hello));
        Assert.Contains((ushort)0xfe0d, hello.Extensions.Select(e => e.Type));
        Assert.Equal(41, hello.Extensions[^1].Type);
        Assert.True(TlsLookWire.TryExtractHybridInit(hello, out byte[] x, out byte[] kem, out byte[] nonce, out byte[] sealedBytes));
        Assert.Equal(32, x.Length);
        Assert.Equal(TlsLookWire.HybridKemKeySize, kem.Length);
        Assert.Equal(TlsLookWire.NonceLength, nonce.Length);
        Assert.True(sealedBytes.Length >= TlsLookWire.HybridInitMin);
        Assert.Equal(176 - 12, sealedBytes.Length);
    }

    [Fact]
    public void ReturningTickets_FollowSiteSizes_AndFirstVisitOffersNoPreSharedKey()
    {
        byte[] psk = FixedPsk(61);
        ManualTimeProvider time = new();
        Assert.Equal(192, TlsLookTickets.GivenBeforeTicketLength("example.test"));
        Assert.Equal(393 + "google.com".Length, TlsLookTickets.GivenBeforeTicketLength("google.com"));
        Assert.Equal(393 + "www.youtube.com".Length, TlsLookTickets.GivenBeforeTicketLength("www.youtube.com"));
        Assert.Equal(192, TlsLookTickets.GivenBeforeTicketLength("notgoogle.com"));
        TlsLookClientHandshake first = new(psk, "www.google.com", new TlsLookClientOptions { TimeProvider = time });
        byte[] firstRecord = WholeHello(first);
        Assert.True(TlsLookWire.TryCutRecord(firstRecord, out byte firstType, out ReadOnlySpan<byte> firstBody, out _));
        Assert.Equal(TlsLookWire.ContentTypeHandshake, firstType);
        Assert.True(TlsLookWire.TryParseClientHello(firstBody, out TlsLookClientHello? firstHello));
        Assert.NotNull(firstHello);
        Assert.Null(TlsLookWire.ExtensionData(firstHello, TlsLookWire.ExtensionPreSharedKey));
        TlsLookClientHandshake returning = new(psk, "www.google.com", new TlsLookClientOptions { TimeProvider = time, Returns = true });
        byte[] record = WholeHello(returning);
        Assert.True(TlsLookWire.TryCutRecord(record, out byte type, out ReadOnlySpan<byte> body, out _));
        Assert.Equal(TlsLookWire.ContentTypeHandshake, type);
        Assert.True(TlsLookWire.TryParseClientHello(body, out TlsLookClientHello? hello));
        Assert.NotNull(hello);
        byte[]? pskData = TlsLookWire.ExtensionData(hello, TlsLookWire.ExtensionPreSharedKey);
        Assert.NotNull(pskData);
        int expectedTicket = 393 + "www.google.com".Length;
        Assert.Equal(expectedTicket + 43, pskData.Length);
        Assert.Equal(expectedTicket, (pskData[2] << 8) | pskData[3]);
        Assert.Equal(TlsLookWire.ExtensionPreSharedKey, hello.Extensions[^1].Type);
        TlsLookServer server = NewServer(psk, time);
        TlsLookServerResult accepted = server.AcceptClientHello(record);
        Assert.Equal(TlsLookServerVerdict.Answered, accepted.Verdict);
        Assert.Single(accepted.Answer!.Segments);
        TlsLookClientResult received = returning.Receive(accepted.Answer.Segments[0]);
        Assert.Equal(TlsLookClientVerdict.Completed, received.Verdict);
        Assert.NotNull(received.Session);
        accepted.Answer.Session!.Dispose();
        received.Session!.Dispose();
    }

    [Fact]
    public void DirectPath_IsReported_AndClientGoneStaysFalse()
    {
        byte[] psk = FixedPsk(62);
        ManualTimeProvider time = new();
        TlsLookServer server = NewServer(psk, time);
        TlsLookClientHandshake client = new(psk, "direct-path.test", new TlsLookClientOptions
        {
            TimeProvider = time,
            Path = new TlsLookPathJoin(0x11223344, 7),
        });
        TlsLookServerResult accepted = server.AcceptClientHello(WholeHello(client));
        Assert.Equal(TlsLookServerVerdict.Answered, accepted.Verdict);
        Assert.Equal(new TlsLookPathJoin(0x11223344, 7), accepted.Answer!.Path);
        Assert.Null(accepted.Answer.NegotiatedSession);
        TlsLookClientResult received = client.Receive(accepted.Answer.Segments[0]);
        Assert.Equal(TlsLookClientVerdict.Completed, received.Verdict);
        Assert.False(client.Gone);
        Assert.Null(client.NegotiatedSession);
        accepted.Answer.Session!.Dispose();
        received.Session!.Dispose();
    }
    [Fact]
    public void InvalidOptions_AreRejected()
    {
        Assert.Throws<ArgumentException>(() => new TlsLookClientHandshake(new byte[31], "x"));
        Assert.Throws<ArgumentException>(() => new TlsLookClientHandshake(FixedPsk(), " "));
        Assert.Throws<ArgumentOutOfRangeException>(() => new TlsLookClientHandshake(FixedPsk(), "x", new TlsLookClientOptions { EchPayloadLength = 175 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new TlsLookClientHandshake(FixedPsk(), "x", new TlsLookClientOptions { MinVersion = 3, MaxVersion = 2 }));
        Assert.Throws<ArgumentException>(() => new TlsLookServer(new TlsLookServerOptions { PreSharedKeys = [new byte[31]] }));
        TlsLookServer server = new(new TlsLookServerOptions { PreSharedKeys = [FixedPsk()] });
        Assert.Throws<ArgumentException>(() => server.SetFlights("x", [new TlsLookFlight(0x1301, [])]));
        Assert.Throws<ArgumentOutOfRangeException>(() => server.SetFlights("x", [new TlsLookFlight(0x1301, [16641])]));
    }

    [Fact]
    public void CompletedHandshake_ExposesHybridKeyMaterial_ThroughAcceptor()
    {
        byte[] psk = FixedPsk();
        ManualTimeProvider time = new();
        var client = new TlsLookClientHandshake(psk, "example.test", new TlsLookClientOptions { TimeProvider = time });
        TlsLookServer server = NewServer(psk, time);
        TlsLookSegmentAcceptor acceptor = new(server, time);
        IPEndPoint remote = new(IPAddress.Parse("203.0.113.7"), 443);
        TlsLookSegmentOffer offer = default;
        foreach (byte[] segment in client.Hello)
            offer = acceptor.Offer(remote, segment);
        Assert.Equal(TlsLookSegmentVerdict.Answered, offer.Verdict);
        Assert.NotNull(offer.Session);
        TlsLookNegotiatedSession? serverSession = offer.NegotiatedSession;
        Assert.NotNull(serverSession);
        TlsLookClientResult result = client.Receive(offer.Out[0]);
        Assert.Equal(TlsLookClientVerdict.Completed, result.Verdict);
        TlsLookNegotiatedSession? clientSession = client.NegotiatedSession;
        Assert.NotNull(clientSession);
        Assert.NotSame(clientSession, serverSession);
        Assert.True(clientSession.IsClient);
        Assert.True(clientSession.IsInitiator);
        Assert.False(serverSession.IsClient);
        Assert.Equal(client.Session!.SessionId, clientSession.SessionId);
        Assert.Equal(offer.Session!.SessionId, serverSession.SessionId);
        Assert.Equal(ProtocolV2.Version, clientSession.Version);
        Assert.Equal(clientSession.LocalCapabilities & clientSession.PeerCapabilities, clientSession.NegotiatedCapabilities);
        Assert.Equal(ProtocolV2.CapPq, clientSession.NegotiatedCapabilities & ProtocolV2.CapPq);
        Assert.Equal(clientSession.NegotiatedCapabilities, serverSession.NegotiatedCapabilities);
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
        Assert.Equal(clientSession.ClientToServerKey, serverSession.ClientToServerKey);
        Assert.Equal(clientSession.ServerToClientKey, serverSession.ServerToClientKey);
        Assert.NotEqual(clientSession.ClientToServerInitialKey, clientSession.ClientToServerKey);
        offer.Session.Dispose();
        result.Session!.Dispose();
    }
}
