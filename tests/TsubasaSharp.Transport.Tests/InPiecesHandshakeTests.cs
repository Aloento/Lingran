using System.Buffers.Binary;
using System.Collections;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using TsubasaSharp.Crypto;
using Xunit;

namespace TsubasaSharp.Transport.Tests;

public sealed class InPiecesHandshakeTests
{
    private static TransportOptions ServerOptions(bool pieces = true) => new()
    {
        Psk = TestSupport.Psk,
        ReorderHold = TimeSpan.FromMilliseconds(10),
        HandshakeInPiecesEnabled = pieces,
    };

    private static TransportOptions ClientOptions(int ports = 4) => new()
    {
        Psk = TestSupport.Psk,
        InnerPrefixes = new[] { new InnerPrefix(IPAddress.Parse("192.0.2.10"), 32) },
        ReorderHold = TimeSpan.FromMilliseconds(10),
        ConnectTimeout = TimeSpan.FromSeconds(15),
        HandshakeInPiecesPorts = ports,
    };

    private static Socket NewSocket()
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return socket;
    }

    private static byte[]? TryReceive(Socket socket, int waitMs)
    {
        if (!socket.Poll(waitMs * 1000, SelectMode.SelectRead)) return null;
        byte[] buffer = new byte[2048];
        try { return buffer[..socket.Receive(buffer)]; }
        catch (SocketException) { return null; }
    }

    private static List<byte[]> ReceiveResponses(Socket socket, byte[] clientPublic, int count, int timeoutMs)
    {
        var received = new List<byte[]>();
        DateTime deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (received.Count < count)
        {
            int left = (int)(deadline - DateTime.UtcNow).TotalMilliseconds;
            if (left <= 0) break;
            byte[]? next = TryReceive(socket, Math.Min(left, 250));
            if (next == null) continue;
            // After completing the key the responder is already an established session and may
            // send its declarations (phase-one session packets) from the same port; those are not
            // handshake answers and are deliberately skipped here.
            if (HandshakeCodec.TryParseResponse(next, TestSupport.Psk, clientPublic, out HandshakeResponseMessage? _) == HandshakeError.None)
                received.Add(next);
        }
        return received;
    }

    private static byte[] BuildPieceInit(byte[] ephemeral, HandshakePiece? piece = null)
    {
        var options = new TransportOptions { Psk = TestSupport.Psk };
        byte[] extra = piece == null ? Array.Empty<byte>() : HandshakePieces.EncodeField(piece.Sources, piece.Which, piece.Data);
        return HandshakeCodec.BuildInit(TestSupport.Psk, ephemeral, DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            LatestCapabilities.Version, LatestCapabilities.Version, LatestCapabilities.OfferedBy(options), extra);
    }

    private static IDictionary PieceStates(UdpTransportServer server)
    {
        FieldInfo field = typeof(UdpTransportServer).GetField("_pieceHandshakes", BindingFlags.Instance | BindingFlags.NonPublic)
            ?? throw new InvalidOperationException("piece handshake state field not found");
        return (IDictionary)field.GetValue(server)!;
    }

    [Fact]
    public async Task DefaultClientAndServer_CompleteInPieces_InOneHandshakeSession_AndEchoRawIp()
    {
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), ServerOptions());
        server.DatagramReceived += d => _ = server.SendAsync(d.SessionId, d.Datagram.Payload);
        await server.StartAsync();
        await using var client = new UdpTransportClient(server.LocalEndPoint, ClientOptions());
        var echoed = new TaskCompletionSource<RawIpDatagram>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.DatagramReceived += d => echoed.TrySetResult(d);
        await client.StartAsync().WaitAsync(TimeSpan.FromSeconds(15));

        Assert.True(client.IsEstablished);
        Assert.Equal(1, client.Statistics.HandshakeInitiations);
        Assert.Equal(0, client.Statistics.HandshakeRetransmits);
        Assert.Equal(1, client.Statistics.HandshakesCompleted);
        Assert.Equal(1, server.Statistics.HandshakesCompleted);
        Assert.Equal(1, server.Statistics.SessionsAccepted);
        Assert.Equal(0, server.Statistics.HandshakeRetransmits);
        await TestSupport.WaitUntilAsync(() => server.Sessions.Count == 1, TimeSpan.FromSeconds(5), "one in-pieces session");
        Assert.True(server.Sessions[0].IsEstablished);
        Assert.Equal(client.SessionId, server.Sessions[0].SessionId);
        Assert.Single(PieceStates(server).Values.Cast<object>());

        byte[] packet = TestSupport.V4("192.0.2.10", "198.51.100.7", 80);
        await client.SendAsync(packet);
        RawIpDatagram got = await TestSupport.WithTimeout(echoed.Task);
        Assert.Equal(packet, got.Payload);
        Assert.Equal(IPAddress.Parse("192.0.2.10"), got.Source);
    }

    [Fact]
    public async Task Client_SendsField5Pieces_FromAllFourLocalPorts_WithDistinctNonces()
    {
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), ServerOptions());
        await server.StartAsync();
        await using var proxy = new HandshakeScriptProxy(server.LocalEndPoint);
        await using var client = new UdpTransportClient(proxy.ListenEndPoint, ClientOptions(4));
        await client.StartAsync().WaitAsync(TimeSpan.FromSeconds(15));
        Assert.True(client.IsEstablished);
        await TestSupport.WaitUntilAsync(() => server.Sessions.Count == 1, TimeSpan.FromSeconds(5), "server session from proxy");

        byte[][] data = proxy.ClientDatagrams.Select(d => d.Data).ToArray();
        Assert.True(data.Length >= 8, "expected at least the eight key pieces");
        byte[][] inits = data.Where(d => d.Length >= 36 && BinaryPrimitives.ReadUInt32BigEndian(d) == 0).ToArray();
        byte[] ephemeral = inits[0].AsSpan(4, 32).ToArray();
        var parsed = new List<HandshakeInitMessage>();
        foreach (byte[] d in inits)
        {
            if (!d.AsSpan(4, 32).SequenceEqual(ephemeral)) continue;
            Assert.Equal(HandshakeError.None, HandshakeCodec.TryParseInit(d, TestSupport.Psk, out HandshakeInitMessage? message));
            Assert.NotNull(message!.Piece);
            parsed.Add(message);
        }
        int n = parsed[0].Piece!.Sources;
        Assert.InRange(n, 8, 10);
        Assert.All(parsed, m => Assert.Equal(n, m.Piece!.Sources));
        for (int which = 0; which < n; which++)
            Assert.Equal(1, parsed.Count(m => m.Piece!.Which == which));
        Assert.All(parsed, m => Assert.True(HandshakePieces.MatchesShape(m.Piece!, ProtocolV2.MlKem768EncapsulationKeySize)));
        Assert.Equal(n, parsed.Select(m => Convert.ToHexString(m.Piece!.Data)).Distinct().Count());
        // Fresh nonce each time (wire bytes 36..48) is what makes every piece handshake distinct.
        Assert.Equal(inits.Length, inits.Select(d => Convert.ToHexString(d, 36, 12)).Distinct().Count());
        Assert.Equal(4, proxy.ClientEndpoints.Count);
        Assert.Equal(1, server.Statistics.HandshakesCompleted);
        Assert.Single(server.Sessions);
    }

    [Fact]
    public async Task Client_RepairsMissingCiphertextPiece_OnSameEphC_WithoutASecondSession()
    {
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), ServerOptions());
        await server.StartAsync();
        await using var proxy = new HandshakeScriptProxy(server.LocalEndPoint) { AnswersToDrop = 1 };
        await using var client = new UdpTransportClient(proxy.ListenEndPoint, ClientOptions(1));
        await client.StartAsync().WaitAsync(TimeSpan.FromSeconds(15));

        Assert.True(client.IsEstablished);
        Assert.Equal(1, client.Statistics.HandshakeInitiations);
        Assert.True(client.Statistics.HandshakeRetransmits >= 1);
        Assert.Equal(1, client.Statistics.HandshakesCompleted);
        Assert.Equal(1, server.Statistics.HandshakesCompleted);
        Assert.Equal(1, server.Statistics.SessionsAccepted);
        await TestSupport.WaitUntilAsync(() => server.Sessions.Count == 1 && server.Sessions[0].IsEstablished, TimeSpan.FromSeconds(5), "single session after repair");

        byte[][] initBytes = proxy.ClientDatagrams.Select(d => d.Data).Where(d => d.Length >= 36 && BinaryPrimitives.ReadUInt32BigEndian(d) == 0).ToArray();
        byte[] ephemeral = initBytes[0].AsSpan(4, 32).ToArray();
        var parsed = new List<HandshakeInitMessage>();
        foreach (byte[] d in initBytes)
        {
            if (!d.AsSpan(4, 32).SequenceEqual(ephemeral)) continue;
            Assert.Equal(HandshakeError.None, HandshakeCodec.TryParseInit(d, TestSupport.Psk, out HandshakeInitMessage? m));
            parsed.Add(m!);
        }
        int n = parsed[0].Piece!.Sources;
        Assert.Single(parsed.Select(m => Convert.ToHexString(m.Ephemeral)).Distinct());
        Assert.Contains(parsed, m => m.Piece!.Which >= n);
        Assert.All(parsed.Where(m => m.Piece!.Which >= n), m => Assert.Equal(n, m.Piece!.Sources));
        // A repaired key piece is a key-size symbol: source length + 2 bytes, not an ordinary source.
        Assert.All(parsed.Where(m => m.Piece!.Which >= n), m => Assert.True(HandshakePieces.MatchesShape(m.Piece!, ProtocolV2.MlKem768EncapsulationKeySize)));
    }

    [Theory]
    [InlineData(8)]
    [InlineData(9)]
    [InlineData(10)]
    public async Task RawClient_OutOfOrderPiecesAcrossPorts_Completes_ThenRepairPiecesAreAnsweredOnce(int sourcesByte)
    {
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), ServerOptions());
        server.DatagramReceived += d => _ = server.SendAsync(d.SessionId, d.Datagram.Payload);
        await server.StartAsync();
        IPEndPoint target = server.LocalEndPoint;

        using Socket primary = NewSocket();
        using Socket second = NewSocket();
        using Socket third = NewSocket();
        byte[] clientPrivate = new byte[32];
        byte[] clientPublic = new byte[32];
        X25519Agreement.GenerateKeyPair(clientPrivate, clientPublic);
        MlKem768KeyPair kem = MlKem768.GenerateKeyPair();
        byte[] encapsulationKey = kem.EncapsulationKey;
        byte sources = (byte)sourcesByte;
        byte[][] pieces = HandshakePieces.Split(encapsulationKey, sources);

        // Reverse source order; the first one is also sent twice and nothing may be answered yet.
        int[] order = Enumerable.Range(0, sources).Reverse().ToArray();
        byte[] firstInit = BuildPieceInit(clientPublic, new HandshakePiece(sources, (byte)order[0], pieces[order[0]]));
        primary.SendTo(firstInit, target);
        primary.SendTo(firstInit, target);
        for (int i = 1; i < sources - 1; i++)
            primary.SendTo(BuildPieceInit(clientPublic, new HandshakePiece(sources, (byte)order[i], pieces[order[i]])), target);
        Assert.Null(TryReceive(primary, 200));
        Assert.Equal(0, server.Statistics.HandshakesCompleted);
        Assert.Empty(server.Sessions);
        Assert.Equal(0, server.Statistics.HandshakeRetransmits);

        // The final source comes from a second local port: same address, any port is accepted.
        second.SendTo(BuildPieceInit(clientPublic, new HandshakePiece(sources, (byte)order[^1], pieces[order[^1]])), target);
        List<byte[]> replyDatagrams = ReceiveResponses(second, clientPublic, sources, 3000);
        Assert.Equal(sources, replyDatagrams.Count);

        var responses = new List<HandshakeResponseMessage>();
        foreach (byte[] wire in replyDatagrams)
        {
            Assert.Equal(HandshakeError.None, HandshakeCodec.TryParseResponse(wire, TestSupport.Psk, clientPublic, out HandshakeResponseMessage? m));
            Assert.NotNull(m!.Piece);
            responses.Add(m);
        }
        uint sessionId = responses[0].SessionId;
        Assert.NotEqual(0u, sessionId);
        byte[] serverPublic = responses[0].Ephemeral;
        Assert.All(responses, m => Assert.Equal(sessionId, m.SessionId));
        Assert.All(responses, m => Assert.Equal(serverPublic, m.Ephemeral));
        Assert.Equal(sources, responses.Select(m => m.Piece!.Which).Distinct().Count());
        Assert.All(responses, m => Assert.True(HandshakePieces.MatchesShape(m.Piece!, ProtocolV2.MlKem768CiphertextSize)));
        var ctAssembler = new HandshakePieceAssembler(ProtocolV2.MlKem768CiphertextSize);
        for (int i = 0; i < responses.Count; i++)
        {
            HandshakePieceResult result = ctAssembler.TryAdd(responses[i].Piece!);
            Assert.Equal(i == responses.Count - 1 ? HandshakePieceResult.Complete : HandshakePieceResult.Added, result);
        }
        byte[] ciphertext = ctAssembler.Value!;
        Assert.Equal(ProtocolV2.MlKem768CiphertextSize, ciphertext.Length);
        Assert.Equal(1, server.Statistics.HandshakesCompleted);
        Assert.Equal(1, server.Statistics.SessionsAccepted);
        await TestSupport.WaitUntilAsync(() => server.Sessions.Count == 1 && server.Sessions[0].SessionId == sessionId, TimeSpan.FromSeconds(3), "raw client server session");

        // Derive the hybrid phase-one session exactly as another end would from the rebuilt ciphertext and echo through it.
        byte[] kemShared = kem.Decapsulate(ciphertext);
        byte[] xShared = X25519Agreement.DeriveSharedSecret(clientPrivate, serverPublic);
        TransportOptions clientOptions = ClientOptions();
        TransportOptions serverOptions = ServerOptions();
        using var session = new LatestSession(TestSupport.Psk, isClient: true, sessionId, clientPublic, serverPublic, xShared,
            LatestCapabilities.OfferedBy(clientOptions), LatestCapabilities.OfferedBy(serverOptions), clientOptions, DateTime.UtcNow,
            TimeSpan.FromMilliseconds(10), ipv6Path: false, hybridKemSharedSecret: kemShared, hybridEncapsulationKey: encapsulationKey,
            hybridCiphertext: ciphertext);
        Assert.True(session.IsEstablished);
        foreach (byte[] wire in session.Begin(DateTime.UtcNow)) second.SendTo(wire, target);
        byte[] packet = TestSupport.V4("192.0.2.10", "198.51.100.7", 80);
        bool echoed = false;
        DateTime lastSent = DateTime.MinValue;
        DateTime deadline = DateTime.UtcNow.AddSeconds(6);
        while (!echoed && DateTime.UtcNow < deadline)
        {
            foreach (byte[] wire in session.Tick(DateTime.UtcNow)) second.SendTo(wire, target);
            if (DateTime.UtcNow - lastSent > TimeSpan.FromMilliseconds(100))
            {
                foreach (byte[] wire in session.SendRawIp(packet, DateTime.UtcNow)) second.SendTo(wire, target);
                lastSent = DateTime.UtcNow;
            }
            byte[]? reply = TryReceive(second, 40);
            if (reply == null) continue;
            foreach (byte[] wire in session.HandleDatagram(reply, DateTime.UtcNow)) second.SendTo(wire, target);
            foreach (RawIpDatagram d in session.TakeReady())
                if (d.Payload.AsSpan().SequenceEqual(packet)) echoed = true;
        }
        Assert.True(echoed, "echo through the reconstructed in-pieces session did not arrive");

        // A later init with a new key repair which (>= n) gets exactly one more ciphertext piece.
        byte[] repairData = HandshakePieces.Repair(sources, sources, pieces);
        third.SendTo(BuildPieceInit(clientPublic, new HandshakePiece(sources, sources, repairData)), target);
        byte[]? repairReply = TryReceive(third, 2000);
        Assert.NotNull(repairReply);
        Assert.Equal(HandshakeError.None, HandshakeCodec.TryParseResponse(repairReply!, TestSupport.Psk, clientPublic, out HandshakeResponseMessage? repairMessage));
        Assert.Equal(sessionId, repairMessage!.SessionId);
        Assert.Equal(serverPublic, repairMessage.Ephemeral);
        Assert.NotNull(repairMessage.Piece);
        Assert.Equal(sources, repairMessage.Piece!.Sources);
        Assert.Equal(sources, repairMessage.Piece.Which);
        Assert.True(HandshakePieces.MatchesShape(repairMessage.Piece, ProtocolV2.MlKem768CiphertextSize));
        Assert.Null(TryReceive(third, 150));
        var repaired = new HandshakePieceAssembler(ProtocolV2.MlKem768CiphertextSize);
        foreach (HandshakeResponseMessage m in responses)
            if (m.Piece!.Which != 0) Assert.Equal(HandshakePieceResult.Added, repaired.TryAdd(m.Piece));
        Assert.Equal(HandshakePieceResult.Complete, repaired.TryAdd(repairMessage.Piece));
        Assert.Equal(ciphertext, repaired.Value);

        // The same which again is a recorded duplicate: no answer. A new which gets a new (different) equation.
        third.SendTo(BuildPieceInit(clientPublic, new HandshakePiece(sources, sources, repairData)), target);
        Assert.Null(TryReceive(third, 250));
        byte which2 = (byte)(sources + 1);
        third.SendTo(BuildPieceInit(clientPublic, new HandshakePiece(sources, which2, HandshakePieces.Repair(sources, which2, pieces))), target);
        byte[]? reply2 = TryReceive(third, 2000);
        Assert.NotNull(reply2);
        Assert.Equal(HandshakeError.None, HandshakeCodec.TryParseResponse(reply2!, TestSupport.Psk, clientPublic, out HandshakeResponseMessage? m2));
        Assert.Equal(which2, m2!.Piece!.Which);
        Assert.Equal(sessionId, m2.SessionId);
        Assert.Null(TryReceive(third, 150));

        // A piece init claiming a different source count for the same ephC is a replay/mismatch and is dropped.
        byte otherSources = sources == 8 ? (byte)9 : (byte)8;
        byte[][] otherSplit = HandshakePieces.Split(encapsulationKey, otherSources);
        long replayBefore = server.Statistics.ReplayRejected;
        third.SendTo(BuildPieceInit(clientPublic, new HandshakePiece(otherSources, 0, otherSplit[0])), target);
        await TestSupport.WaitUntilAsync(() => server.Statistics.ReplayRejected > replayBefore, TimeSpan.FromSeconds(3), "mismatched source count rejected");
        Assert.Null(TryReceive(third, 150));
        Assert.Equal(1, server.Statistics.HandshakesCompleted);
        Assert.Equal(1, server.Statistics.SessionsAccepted);
    }

    [Fact]
    public async Task DefaultClient_FallsBackToPhaseZeroKem_WhenServerIgnoresField5()
    {
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), ServerOptions(pieces: false));
        server.DatagramReceived += d => _ = server.SendAsync(d.SessionId, d.Datagram.Payload);
        await server.StartAsync();
        await using var client = new UdpTransportClient(server.LocalEndPoint, ClientOptions());
        var echoed = new TaskCompletionSource<RawIpDatagram>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.DatagramReceived += d => echoed.TrySetResult(d);
        await client.StartAsync().WaitAsync(TimeSpan.FromSeconds(20));

        Assert.True(client.IsEstablished);
        Assert.Equal(1, client.Statistics.HandshakesCompleted);
        Assert.Equal(1, server.Statistics.HandshakesCompleted);
        Assert.Equal(1, server.Statistics.SessionsAccepted);
        Assert.True(server.Statistics.HandshakeRetransmits >= 1, "pieces with the same ephC reach an unaware server as retransmits");
        await TestSupport.WaitUntilAsync(() => server.Sessions.Count == 1 && server.Sessions[0].IsEstablished, TimeSpan.FromSeconds(5), "fallback session established");
        byte[] packet = TestSupport.V4("192.0.2.10", "198.51.100.7", 80);
        await client.SendAsync(packet);
        RawIpDatagram got = await TestSupport.WithTimeout(echoed.Task);
        Assert.Equal(packet, got.Payload);
    }

    [Fact]
    public async Task PartialPieceState_ExpiresAfterIdleTimeout_AndRemainingPiecesAloneCannotComplete()
    {
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), ServerOptions());
        await server.StartAsync();
        IPEndPoint target = server.LocalEndPoint;
        using Socket socket = NewSocket();
        byte[] privateKey = new byte[32];
        byte[] publicKey = new byte[32];
        X25519Agreement.GenerateKeyPair(privateKey, publicKey);
        MlKem768KeyPair kem = MlKem768.GenerateKeyPair();
        byte[][] pieces = HandshakePieces.Split(kem.EncapsulationKey, 8);

        socket.SendTo(BuildPieceInit(publicKey, new HandshakePiece(8, 0, pieces[0])), target);
        await TestSupport.WaitUntilAsync(() => PieceStates(server).Count == 1, TimeSpan.FromSeconds(3), "partial state created");
        Assert.Null(TryReceive(socket, 150));
        IDictionary states = PieceStates(server);
        object state = states.Values.Cast<object>().Single();
        state.GetType().GetProperty("LastAt")!.SetValue(state, DateTime.UtcNow.AddSeconds(-31));
        await TestSupport.WaitUntilAsync(() => PieceStates(server).Count == 0, TimeSpan.FromSeconds(3), "idle partial state pruned");

        for (int which = 1; which < 8; which++)
            socket.SendTo(BuildPieceInit(publicKey, new HandshakePiece(8, (byte)which, pieces[which])), target);
        Assert.Null(TryReceive(socket, 250));
        Assert.Equal(0, server.Statistics.HandshakesCompleted);
        Assert.Empty(server.Sessions);
        Assert.Single(PieceStates(server).Values.Cast<object>());
    }

    [Fact]
    public async Task PieceStateTable_IsBounded_AndEvictsAnIncompleteEntryAtCapacity()
    {
        await using var server = new UdpTransportServer(new IPEndPoint(IPAddress.Loopback, 0), ServerOptions());
        await server.StartAsync();
        IPEndPoint target = server.LocalEndPoint;
        using Socket socket = NewSocket();
        byte[] dummy = new byte[148];
        int sent = 0;
        while (PieceStates(server).Count < 128 && sent < 300)
        {
            byte[] eph = RandomNumberGenerator.GetBytes(32);
            socket.SendTo(BuildPieceInit(eph, new HandshakePiece(8, 0, dummy)), target);
            sent++;
            if (sent % 8 == 0) await Task.Delay(15);
        }
        Assert.Equal(128, PieceStates(server).Count);
        byte[] extraEph = RandomNumberGenerator.GetBytes(32);
        socket.SendTo(BuildPieceInit(extraEph, new HandshakePiece(8, 0, dummy)), target);
        string extraKey = Convert.ToHexString(extraEph);
        await TestSupport.WaitUntilAsync(() => PieceStates(server).Contains(extraKey), TimeSpan.FromSeconds(3), "new partial state admitted at capacity");
        Assert.Equal(128, PieceStates(server).Count);
        Assert.Equal(0, server.Statistics.HandshakesCompleted);
        Assert.Empty(server.Sessions);
    }
}
