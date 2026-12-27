using System.Collections;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using TsubasaSharp.Cli;
using TsubasaSharp.Obfs;
using TsubasaSharp.Transport;
using THandshakeCodec = TsubasaSharp.Transport.HandshakeCodec;
using THandshakeError = TsubasaSharp.Transport.HandshakeError;
using THandshakeResponseMessage = TsubasaSharp.Transport.HandshakeResponseMessage;

namespace TsubasaSharp.Protocol.Tests;

public sealed class CliRelayUdpFrontInPiecesTests
{
    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout, string what)
    {
        DateTime deadline = DateTime.UtcNow + timeout;
        while (!condition())
        {
            if (DateTime.UtcNow >= deadline) throw new TimeoutException("timed out waiting for " + what);
            await Task.Delay(15);
        }
    }

    private static int FrontCarrierCount(RelayUdpFront front)
    {
        FieldInfo field = typeof(RelayUdpFront).GetField("_carriers", BindingFlags.Instance | BindingFlags.NonPublic)
            ?? throw new InvalidOperationException("RelayUdpFront carrier map not found");
        return ((ICollection)field.GetValue(front)!).Count;
    }

    private static int CompletedPieceHandshakeCount(UdpTransportServer server)
    {
        FieldInfo field = typeof(UdpTransportServer).GetField("_pieceHandshakes", BindingFlags.Instance | BindingFlags.NonPublic)
            ?? throw new InvalidOperationException("piece handshake map not found");
        return ((ICollection)field.GetValue(server)!).Count;
    }

    private static int HandshakeCarrierCount(UdpTransportServer server)
    {
        FieldInfo field = typeof(UdpTransportServer).GetField("_pieceHandshakes", BindingFlags.Instance | BindingFlags.NonPublic)
            ?? throw new InvalidOperationException("piece handshake map not found");
        IDictionary states = (IDictionary)field.GetValue(server)!;
        object state = Assert.Single(states.Values.Cast<object>());
        PropertyInfo carriers = state.GetType().GetProperty("Carriers")
            ?? throw new InvalidOperationException("piece state carriers not found");
        return ((IEnumerable)carriers.GetValue(state)!).Cast<object>().Count();
    }

    private static Socket NewSocket()
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return socket;
    }

    private static byte[] BuildPieceInit(byte[] psk, byte[] ephC, ulong capabilities, HandshakePiece piece)
    {
        byte[] extra = HandshakePieces.EncodeField(piece.Sources, piece.Which, piece.Data);
        return THandshakeCodec.BuildInit(psk, ephC, DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            LatestCapabilities.Version, LatestCapabilities.Version, capabilities, extra);
    }

    private static List<THandshakeResponseMessage> ReceiveWrappedResponses(Socket socket, ObfsCodec obfs, byte[] psk, byte[] ephC,
        int count, int timeoutMs)
    {
        var responses = new List<THandshakeResponseMessage>();
        DateTime deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        byte[] buffer = new byte[4096];
        while (responses.Count < count)
        {
            int left = (int)(deadline - DateTime.UtcNow).TotalMilliseconds;
            if (left <= 0) break;
            if (!socket.Poll(Math.Min(left, 200) * 1000, SelectMode.SelectRead)) continue;
            int received;
            try { received = socket.Receive(buffer); }
            catch (SocketException) { break; }
            if (!obfs.TryUnwrap(buffer.AsSpan(0, received), out byte[] inner)) continue;
            if (THandshakeCodec.TryParseResponse(inner, psk, ephC, out THandshakeResponseMessage? message) == THandshakeError.None)
                responses.Add(message!);
        }
        return responses;
    }

    private static void SendShort(Socket socket, ObfsCodec obfs, IPEndPoint target, IEnumerable<byte[]> wires)
    {
        foreach (byte[] wire in wires) socket.SendTo(obfs.WrapShort(wire), target);
    }

    [Fact]
    public async Task DefaultClient_InPiecesThroughRelayUdpFront_EchoesAndRetiresAllSourcePortCarriers()
    {
        byte[] psk = PasswordKeyDerivation.DerivePsk("relay-udp-front-in-pieces-default");
        var options = new TransportOptions
        {
            Psk = psk,
            ReorderHold = TimeSpan.FromMilliseconds(10),
            ConnectTimeout = TimeSpan.FromSeconds(10),
        };
        await using var server = new UdpTransportServer(options);
        var serverPayloads = new ConcurrentQueue<ServerPayload>();
        byte[] greeting = Enumerable.Range(1, 24).Select(i => (byte)(0x80 + i)).ToArray();
        // The hybrid session is established when the last key piece arrives, before the
        // first authenticated packet names the relay carrier of path zero. Higher layers
        // already send at SessionOpened; that output must not be dropped on the floor.
        server.SessionOpened += info =>
        {
            if (info.IsEstablished) _ = server.SendPayloadAsync(info.SessionId, greeting);
        };
        server.PayloadReceived += payload =>
        {
            serverPayloads.Enqueue(payload);
            _ = server.SendPayloadAsync(payload.SessionId, payload.Payload);
        };
        await server.StartAsync();
        using var obfs = new ObfsCodec(psk);
        await using var front = new RelayUdpFront(new IPEndPoint(IPAddress.Loopback, 0), server, obfs, psk);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        front.Start(timeout.Token);

        for (int round = 0; round < 3; round++)
        {
            var received = new ConcurrentQueue<TransportPayload>();
            var greetings = new ConcurrentQueue<TransportPayload>();
            uint sessionId;
            await using (var client = new UdpTransportClient(front.LocalEndPoint, options))
            {
                client.PayloadReceived += payload =>
                {
                    if (payload.Payload.AsSpan().SequenceEqual(greeting)) greetings.Enqueue(payload);
                    else received.Enqueue(payload);
                };
                await client.StartAsync(timeout.Token).WaitAsync(TimeSpan.FromSeconds(10), timeout.Token);
                sessionId = client.SessionId;
                Assert.True(client.IsEstablished, "round " + round + " was not established");
                Assert.Equal(1, client.Statistics.HandshakesCompleted);
                Assert.Equal(1, client.Statistics.HandshakeInitiations);
                // One initiation means one ephC. The retransmit counter may legitimately advance
                // while sending repair pieces if a busy loopback delays the first answers past
                // the retry tick; that is not the front's supersede/fallback regression.
                if (round == 0)
                {
                    // All four client source ports contributed key pieces to one server-side
                    // piece state. A fallback to the old two-round exchange would not create it.
                    Assert.Equal(1, CompletedPieceHandshakeCount(server));
                    Assert.Equal(4, HandshakeCarrierCount(server));
                }
                await WaitUntilAsync(() => greetings.Count > 0, TimeSpan.FromSeconds(5), "early server payload round " + round);
                Assert.Equal(greeting, Assert.Single(greetings).Payload);
                byte[] payload = Enumerable.Range(1, 48).Select(i => (byte)(i + round)).ToArray();
                await client.SendPayloadAsync(payload, 0, timeout.Token);
                await WaitUntilAsync(() => received.Count > 0, TimeSpan.FromSeconds(5), "relay-udp-front payload echo round " + round);
                Assert.Equal(payload, Assert.Single(received).Payload);
                await WaitUntilAsync(() => serverPayloads.Any(p => p.SessionId == sessionId), TimeSpan.FromSeconds(3), "server payload");
            }
            Assert.Equal(1, server.ActiveSessionCount);
            Assert.True(await server.EndSessionAsync(sessionId), "server should end the session of round " + round);
            await WaitUntilAsync(() => server.ActiveSessionCount == 0, TimeSpan.FromSeconds(5), "server session close");
            await WaitUntilAsync(() => FrontCarrierCount(front) == 0, TimeSpan.FromSeconds(5), "relay-udp-front carrier cleanup");
        }
    }

    [Theory]
    [InlineData(ObfsPrefixStyle.Random)]
    [InlineData(ObfsPrefixStyle.TlsRecord)]
    public async Task ObfsWrappedInPieces_AcrossFourPorts_ThroughFront_CompletesAndEchoes(ObfsPrefixStyle style)
    {
        byte[] psk = PasswordKeyDerivation.DerivePsk("relay-udp-front-in-pieces-obfs-" + style);
        var options = new TransportOptions
        {
            Psk = psk,
            InnerPrefixes = new[] { new InnerPrefix(IPAddress.Parse("192.0.2.10"), 32) },
            ReorderHold = TimeSpan.FromMilliseconds(10),
            ConnectTimeout = TimeSpan.FromSeconds(10),
        };
        await using var server = new UdpTransportServer(options);
        server.PayloadReceived += payload => _ = server.SendPayloadAsync(payload.SessionId, payload.Payload);
        await server.StartAsync();
        using var obfs = new ObfsCodec(psk, style);
        await using var front = new RelayUdpFront(new IPEndPoint(IPAddress.Loopback, 0), server, obfs, psk);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        front.Start(timeout.Token);
        IPEndPoint target = front.LocalEndPoint;
        Socket[] sockets = Enumerable.Range(0, 4).Select(_ => NewSocket()).ToArray();
        try
        {
            byte[] clientPrivate = new byte[32];
            byte[] clientPublic = new byte[32];
            X25519Agreement.GenerateKeyPair(clientPrivate, clientPublic);
            MlKem768KeyPair kem = MlKem768.GenerateKeyPair();
            byte[] encapsulationKey = kem.EncapsulationKey;
            const byte sources = 8;
            byte[][] keyPieces = HandshakePieces.Split(encapsulationKey, sources);
            ulong capabilities = LatestCapabilities.OfferedBy(options);
            for (int i = 0; i < sources; i++)
            {
                byte[] init = BuildPieceInit(psk, clientPublic, capabilities, new HandshakePiece(sources, (byte)i, keyPieces[i]));
                sockets[i % sockets.Length].SendTo(obfs.Wrap(init), target);
            }

            // The completing key piece arrives from the fourth port; every ciphertext response
            // comes back, obfuscated, at that same source port.
            Socket completing = sockets[(sources - 1) % sockets.Length];
            List<THandshakeResponseMessage> responses = ReceiveWrappedResponses(completing, obfs, psk, clientPublic, sources, 5000);
            Assert.Equal(sources, responses.Count);
            uint sessionId = responses[0].SessionId;
            byte[] serverPublic = responses[0].Ephemeral;
            Assert.NotEqual(0u, sessionId);
            Assert.All(responses, m => Assert.Equal(sessionId, m.SessionId));
            Assert.All(responses, m => Assert.Equal(serverPublic, m.Ephemeral));
            Assert.Equal(sources, responses.Select(m => m.Piece!.Which).Distinct().Count());
            var ciphertextAssembler = new HandshakePieceAssembler(ProtocolV2.MlKem768CiphertextSize);
            foreach (THandshakeResponseMessage response in responses)
            {
                HandshakePieceResult added = ciphertextAssembler.TryAdd(response.Piece!);
                Assert.Contains(added, new[] { HandshakePieceResult.Added, HandshakePieceResult.Complete });
            }
            Assert.True(ciphertextAssembler.IsComplete);
            byte[] ciphertext = ciphertextAssembler.Value!;
            Assert.Equal(1, server.Statistics.HandshakesCompleted);
            Assert.Equal(1, server.Statistics.SessionsAccepted);

            byte[] kemShared = kem.Decapsulate(ciphertext);
            byte[] xShared = X25519Agreement.DeriveSharedSecret(clientPrivate, serverPublic);
            DateTime now = DateTime.UtcNow;
            using var session = new LatestSession(psk, isClient: true, sessionId, clientPublic, serverPublic, xShared,
                capabilities, capabilities, options, now, TimeSpan.FromMilliseconds(10), ipv6Path: false,
                hybridKemSharedSecret: kemShared, hybridEncapsulationKey: encapsulationKey, hybridCiphertext: ciphertext);
            Assert.True(session.IsEstablished);
            Socket primary = sockets[0];
            SendShort(primary, obfs, target, session.Begin(now));

            byte[] payload = Enumerable.Range(1, 64).Select(i => (byte)i).ToArray();
            bool echoed = false;
            DateTime lastSent = DateTime.MinValue;
            byte[] buffer = new byte[4096];
            DateTime deadline = DateTime.UtcNow.AddSeconds(8);
            while (!echoed && DateTime.UtcNow < deadline)
            {
                now = DateTime.UtcNow;
                SendShort(primary, obfs, target, session.Tick(now));
                if (now - lastSent > TimeSpan.FromMilliseconds(100))
                {
                    SendShort(primary, obfs, target, session.SendPayload(payload, 0, now));
                    lastSent = now;
                }
                if (!primary.Poll(40_000, SelectMode.SelectRead)) continue;
                while (primary.Available > 0)
                {
                    int received = primary.Receive(buffer);
                    if (!obfs.TryUnwrapShort(buffer.AsSpan(0, received), out byte[] inner)) continue;
                    SendShort(primary, obfs, target, session.HandleDatagram(inner, DateTime.UtcNow));
                    foreach (TransportPayload ready in session.TakeReadyPayloads())
                        if (ready.Payload.AsSpan().SequenceEqual(payload)) echoed = true;
                }
            }
            Assert.True(echoed, "payload echo through the obfuscated in-pieces session did not arrive");
            Assert.True(await server.EndSessionAsync(sessionId), "server should end the obfuscated session");
            await WaitUntilAsync(() => FrontCarrierCount(front) == 0, TimeSpan.FromSeconds(5), "relay-udp-front obfs carrier cleanup");
        }
        finally
        {
            foreach (Socket socket in sockets) socket.Dispose();
        }
    }
}
