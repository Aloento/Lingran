using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using Lingran.Auth;
using Lingran.FastTcp.Appearance;
using Lingran.StreamCore;
using Lingran.StreamCore.Security;

namespace Lingran.FastTcp.Tests;

public sealed class FakeTcpBootstrapWiringTests
{
    private static readonly IPEndPoint ServerV4 = new(IPAddress.Parse("10.77.0.2"), 18443);
    private static readonly IPAddress ClientV4 = IPAddress.Parse("10.77.0.1");

    private sealed class ManualTimeProvider : TimeProvider
    {
        private DateTimeOffset _now = new(2027, 1, 2, 0, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now += delta;
    }

    private sealed class RecordingCoverBackend : IFakeTcpCoverBackend
    {
        private readonly object _gate = new();
        private readonly MemoryStream _received = new();
        private readonly TaskCompletionSource<byte[]> _first = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public int Connections { get; private set; }
        public Task<byte[]> ReceivedOnce => _first.Task;
        public byte[] ReceivedSnapshot { get { lock (_gate) return _received.ToArray(); } }
        public ValueTask<IFakeTcpCoverConnection> ConnectAsync(FakeTcpCoverConnectRequest request, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            lock (_gate) Connections++;
            return ValueTask.FromResult<IFakeTcpCoverConnection>(new Connection(this));
        }
        private sealed class Connection(RecordingCoverBackend owner) : IFakeTcpCoverConnection
        {
            private readonly TaskCompletionSource _sent = new(TaskCreationOptions.RunContinuationsAsynchronously);
            public ValueTask SendAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
            {
                cancellationToken.ThrowIfCancellationRequested();
                lock (owner._gate) owner._received.Write(data.Span);
                owner._first.TrySetResult(owner.ReceivedSnapshot);
                _sent.TrySetResult();
                return ValueTask.CompletedTask;
            }
            public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                await _sent.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
                return 0;
            }
            public ValueTask CompleteSendingAsync(CancellationToken cancellationToken = default) => ValueTask.CompletedTask;
            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }

    private sealed class StubHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => responder(request, cancellationToken);
    }

    [Fact]
    public void BootstrapWire_IsFixedWidthBase64url_AndRejectsMalformedFrames()
    {
        string token = new('A', 43);
        byte[] frame = FakeTcpBootstrapWire.Encode(token);
        Assert.Equal(47, frame.Length);
        Assert.Equal("FTB1", Encoding.ASCII.GetString(frame, 0, 4));
        Assert.True(FakeTcpBootstrapWire.TryParse(frame, out string parsed));
        Assert.Equal(token, parsed);
        Assert.False(FakeTcpBootstrapWire.TryParse(frame.AsSpan(0, 46), out _));
        byte[] badMagic = (byte[])frame.Clone(); badMagic[0] = (byte)'X';
        Assert.False(FakeTcpBootstrapWire.TryParse(badMagic, out _));
        byte[] badChar = (byte[])frame.Clone(); badChar[10] = (byte)'+';
        Assert.False(FakeTcpBootstrapWire.TryParse(badChar, out _));
        Assert.Throws<ArgumentException>(() => FakeTcpBootstrapWire.Encode("too-short"));
    }

    private static FastTcpPacket Parse(byte[] raw)
    {
        Assert.True(FakeTcpAppearanceCodec.TryParse(raw, out FastTcpPacket packet, out FastTcpParseError error), error.ToString());
        return packet;
    }

    private static async Task WaitUntilAsync(Func<bool> condition, int timeoutMs = 5000)
    {
        DateTime deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (!condition() && DateTime.UtcNow < deadline) await Task.Delay(5);
        Assert.True(condition(), "Condition was not reached before the timeout.");
    }

    private static async Task<byte[]> WaitForBackendBytesAsync(RecordingCoverBackend backend, int length)
    {
        DateTime deadline = DateTime.UtcNow.AddSeconds(5);
        while (DateTime.UtcNow < deadline)
        {
            byte[] current = backend.ReceivedSnapshot;
            if (current.Length >= length) return current;
            await Task.Delay(5);
        }
        throw new TimeoutException($"Cover backend did not receive {length} bytes; got {backend.ReceivedSnapshot.Length}.");
    }

    private static uint Handshake(FakeTcpAppearanceServer server, Queue<byte[]> queue, IPEndPoint client, uint clientIsn = 1000)
    {
        server.ProcessIncomingPacket(FakeTcpAppearanceCodec.BuildPacket(client, ServerV4, clientIsn, 0, FastTcpFlags.Syn, default,
            FakeTcpAppearanceCodec.DefaultWindow, FakeTcpAppearanceCodec.BuildSynOptions()));
        FastTcpPacket synAck = Parse(queue.Dequeue());
        Assert.Equal(FastTcpFlags.Syn | FastTcpFlags.Ack, synAck.Flags);
        return synAck.SequenceNumber;
    }

    private static byte[] Record(byte[] admissionKey, uint clientIsn, uint serverIsn, uint sequence, IPEndPoint client, byte[] inner)
    {
        byte[] lookKey = FakeTcpTlsRecordLook.DeriveFlowMaskKey(admissionKey, clientIsn, serverIsn, client, ServerV4);
        byte[] record = new byte[FakeTcpTlsRecordLook.GetEncodedLength(inner.Length)];
        FakeTcpTlsRecordLook.EncodeInto(record, inner, lookKey, isIpv6: false, sequence: sequence);
        return record;
    }

    private static byte[] StreamCoreHello()
    {
        byte[] hello = new byte[64];
        hello[0] = (byte)'T'; hello[1] = (byte)'S'; hello[2] = 3; hello[3] = 1;
        RandomNumberGenerator.Fill(hello.AsSpan(4));
        return hello;
    }

    [Fact]
    public async Task BootstrapServer_ValidTokenPromotesOnNextStreamCoreRecord_AndTls13Ts1qEchoHas1408Symbols()
    {
        using var pki = new FastTcpTestPki("localhost");
        var store = new InMemoryBearerTokenStore();
        var tokens = new BearerTokenService(store);
        using IssuedBearerToken issued = await tokens.IssueAsync("fasttcp-bootstrap-device", TimeSpan.FromMinutes(10));
        string bearer = issued.RevealSecret();
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        byte[] authorityKey = RandomNumberGenerator.GetBytes(32);
        var authority = new FakeTcpBootstrapTokenAuthority(authorityKey);
        FakeTcpBootstrapTokenIssueResult ticket = authority.Issue(ClientV4, ServerV4.Port);
        Assert.Equal(FakeTcpBootstrapTokenIssueStatus.Issued, ticket.Status);
        byte[] ticketFrame = FakeTcpBootstrapWire.Encode(ticket.Ticket!.Token);
        FakeTcpAppearanceServerOptions appearanceServer = FakeTcpAppearancePublicProfile.CreateServerOptions(
            ServerV4, admissionKey, "127.0.0.1", 18444, FakeTcpAppearanceOsTemplate.Windows,
            bootstrapTokens: authority);
        FakeTcpAppearanceClientOptions appearanceClient = FakeTcpAppearancePublicProfile.CreateClientOptions(
            ClientV4, ServerV4, admissionKey, FakeTcpAppearanceOsTemplate.Windows, bootstrapToken: ticket.Ticket.Token);
        ProtocolConfig BuildProtocol(int symbolBytes) => new()
        {
            K = 16, SymbolBytes = symbolBytes, MtuBytes = 1500, AdaptiveMaxBaseParityRows = 8,
            ReportIntervalMs = 5, InitialRateMbps = 50, TailFlushMs = 5,
        };
        ProtocolConfig protocol = appearanceServer.CreateSessionProtocolConfig(BuildProtocol);
        ProtocolConfig clientProtocol = appearanceClient.CreateSessionProtocolConfig(BuildProtocol);
        Assert.Equal(1408, protocol.SymbolBytes);
        Assert.Equal(1408, clientProtocol.SymbolBytes);
        var wire = new AppearanceWirePump();
        int clientRecords = 0; byte[] firstClientRecord = [];
        void Observe(byte[] raw, bool fromClient)
        {
            if (!fromClient || !FakeTcpAppearanceCodec.TryParse(raw, out FastTcpPacket packet, out _) || !FakeTcpAppearanceCodec.IsAppearanceData(packet)) return;
            if (clientRecords++ == 0) firstClientRecord = packet.Payload.ToArray();
        }
        await using var server = new FakeTcpStreamCoreServer(appearanceServer, wire.ServerSend, protocolConfig: protocol);
        await using var client = new FakeTcpAppearanceClient(appearanceClient, wire.ClientSend);
        wire.DeliverToServer = raw => { Observe(raw.ToArray(), true); server.ProcessIncomingPacket(raw); };
        wire.DeliverToClient = raw => { Observe(raw.ToArray(), false); client.ProcessIncomingPacket(raw); };
        var clientTlsOptions = new StreamCoreTlsClientOptions
        {
            TargetHost = "localhost", TrustRoots = [pki.Root], BearerToken = bearer, ProtocolConfig = clientProtocol,
            HandshakeTimeout = TimeSpan.FromSeconds(10), AdmissionTimeout = TimeSpan.FromSeconds(10),
        };
        var serverTlsOptions = new StreamCoreTlsServerOptions
        {
            ServerCertificate = pki.Leaf, Authenticator = tokens, ProtocolConfig = protocol,
            HandshakeTimeout = TimeSpan.FromSeconds(10), AdmissionTimeout = TimeSpan.FromSeconds(10),
        };
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        Task pump = wire.RunAsync(cts.Token);
        try
        {
            Task<FakeTcpStreamCoreAcceptedSession> acceptTask = server.AcceptAsync(cts.Token).AsTask();
            FakeTcpAppearanceSessionTransport transport = await client.ConnectAsync(45710, cts.Token);
            await WaitUntilAsync(() => authority.RedeemedTokenCount == 1);
            Assert.Equal(0, authority.OutstandingTokenCount);
            Task<StreamCoreTlsSession> clientTask = StreamCoreTlsSecurity.CreateClientAsync(transport, clientTlsOptions, cts.Token);
            FakeTcpStreamCoreAcceptedSession accepted = await acceptTask.WaitAsync(cts.Token);
            Task<StreamCoreTlsSession> serverTask = StreamCoreTlsSecurity.CreateServerAsync(accepted.Transport, accepted.Context, serverTlsOptions, cts.Token);
            await using StreamCoreTlsSession clientTls = await clientTask.WaitAsync(cts.Token);
            await using StreamCoreTlsSession serverTls = await serverTask.WaitAsync(cts.Token);
            Assert.Equal(System.Security.Authentication.SslProtocols.Tls13, clientTls.SslProtocol);
            Assert.Equal(System.Security.Authentication.SslProtocols.Tls13, serverTls.SslProtocol);
            Assert.Equal("fasttcp-bootstrap-device", serverTls.Identity!.Label);
            byte[] payload = RandomNumberGenerator.GetBytes(4096);
            await clientTls.WriteAsync(payload, cts.Token);
            await clientTls.FlushAsync(cts.Token);
            byte[] received = new byte[payload.Length];
            int offset = 0;
            while (offset < received.Length)
            {
                int read = await serverTls.ReadAsync(received.AsMemory(offset), cts.Token);
                Assert.True(read > 0);
                offset += read;
            }
            Assert.Equal(payload, received);
            await serverTls.WriteAsync(received, cts.Token);
            await serverTls.FlushAsync(cts.Token);
            byte[] echoed = new byte[payload.Length]; offset = 0;
            while (offset < echoed.Length)
            {
                int read = await clientTls.ReadAsync(echoed.AsMemory(offset), cts.Token);
                Assert.True(read > 0);
                offset += read;
            }
            Assert.Equal(payload, echoed);
            Assert.Equal(1, server.Appearance.BootstrapTokensAccepted);
            Assert.Equal(0, server.Appearance.BootstrapTokenRejections);
            Assert.Equal(1, server.Appearance.AcceptedSessions);
            Assert.Equal(0, server.Appearance.CoverResponses);
            Assert.NotEmpty(firstClientRecord);
            Assert.Equal((byte)0x17, firstClientRecord[0]);
            string visible = Encoding.ASCII.GetString(firstClientRecord);
            Assert.DoesNotContain(ticket.Ticket.Token, visible, StringComparison.Ordinal);
            Assert.DoesNotContain("FTB1", visible, StringComparison.Ordinal);
        }
        finally
        {
            cts.Cancel();
            try { await pump; } catch (OperationCanceledException) { }
        }
    }

    [Fact]
    public async Task BootstrapServer_ReplayWrongAddressAndExpiredTokens_AreRejectedAndRelayedByteForByteToRealCover()
    {
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        byte[] authorityKey = RandomNumberGenerator.GetBytes(32);
        var time = new ManualTimeProvider();
        var authority = new FakeTcpBootstrapTokenAuthority(authorityKey, new FakeTcpBootstrapTokenOptions { Lifetime = TimeSpan.FromSeconds(5) }, time);
        var backend = new RecordingCoverBackend();
        var queue = new Queue<byte[]>();
        FakeTcpAppearanceServerOptions options = FakeTcpAppearancePublicProfile.CreateServerOptions(
            ServerV4, admissionKey, backend, FakeTcpAppearanceOsTemplate.Linux, bootstrapTokens: authority);
        await using var server = new FakeTcpAppearanceServer(options, queue.Enqueue);
        var client = new IPEndPoint(ClientV4, 45900);
        const uint clientIsn = 1000;
        uint clientNext = unchecked(clientIsn + 1);
        uint serverNext = unchecked(Handshake(server, queue, client, clientIsn) + 1);
        queue.Clear();
        FakeTcpBootstrapTokenIssueResult validTicket = authority.Issue(ClientV4, ServerV4.Port);
        byte[] frame = FakeTcpBootstrapWire.Encode(validTicket.Ticket!.Token);
        byte[] tokenRecord = Record(admissionKey, clientIsn, unchecked(serverNext - 1), clientNext, client, frame);
        server.ProcessIncomingPacket(FakeTcpAppearanceCodec.BuildData(client, ServerV4, clientNext, serverNext, tokenRecord));
        clientNext = unchecked(clientNext + (uint)tokenRecord.Length);
        Assert.Equal(1, server.BootstrapTokensAccepted);
        Assert.Equal(0, server.AcceptedSessions);
        Assert.Equal(1, server.PendingFlowCount);
        FastTcpPacket tokenAck = Parse(queue.Dequeue());
        Assert.Equal(FastTcpFlags.Ack, tokenAck.Flags);
        Assert.Equal(clientNext, tokenAck.AcknowledgmentNumber);
        Assert.Equal(serverNext, tokenAck.SequenceNumber);
        // A retransmitted token record after acceptance must not consume the ticket twice; it earns a cumulative ACK.
        server.ProcessIncomingPacket(FakeTcpAppearanceCodec.BuildData(client, ServerV4, unchecked(clientIsn + 1), serverNext, tokenRecord));
        FastTcpPacket duplicateAck = Parse(queue.Dequeue());
        Assert.Equal(FastTcpFlags.Ack, duplicateAck.Flags);
        Assert.Equal(clientNext, duplicateAck.AcknowledgmentNumber);
        Assert.Equal(1, server.BootstrapTokensAccepted);
        Assert.Equal(1, server.PendingFlowCount);
        Assert.Equal(0, server.AcceptedSessions);
        byte[] helloRecord = Record(admissionKey, clientIsn, unchecked(serverNext - 1), clientNext, client, StreamCoreHello());
        server.ProcessIncomingPacket(FakeTcpAppearanceCodec.BuildData(client, ServerV4, clientNext, serverNext, helloRecord));
        Assert.Equal(1, server.AcceptedSessions);
        Assert.Equal(0, server.CoverBackendConnections);

        // The same ticket is now a replay; its token record and every following byte must reach cover unchanged.
        var replayClient = new IPEndPoint(ClientV4, 45901);
        const uint replayIsn = 2000;
        uint replayNext = unchecked(replayIsn + 1);
        uint replayServerNext = unchecked(Handshake(server, queue, replayClient, replayIsn) + 1);
        queue.Clear();
        byte[] replayRecord = Record(admissionKey, replayIsn, unchecked(replayServerNext - 1), replayNext, replayClient, frame);
        byte[] replayHello = Record(admissionKey, replayIsn, unchecked(replayServerNext - 1), unchecked(replayNext + (uint)replayRecord.Length), replayClient, StreamCoreHello());
        server.ProcessIncomingPacket(FakeTcpAppearanceCodec.BuildData(replayClient, ServerV4, replayNext, replayServerNext, replayRecord));
        replayNext = unchecked(replayNext + (uint)replayRecord.Length);
        server.ProcessIncomingPacket(FakeTcpAppearanceCodec.BuildData(replayClient, ServerV4, replayNext, replayServerNext, replayHello));
        byte[] replayBytes = await WaitForBackendBytesAsync(backend, replayRecord.Length + replayHello.Length);
        Assert.Equal([.. replayRecord, .. replayHello], replayBytes);
        Assert.Equal(1, server.BootstrapTokenRejections);
        Assert.Equal(1, server.AcceptedSessions);
        Assert.Equal(1, server.CoverBackendConnections);
        Assert.Equal(0, server.CoverResponses);
        Assert.Equal(1, server.CoverHandshakes);

        // Expired token.
        var expiredBackend = new RecordingCoverBackend();
        var expiredQueue = new Queue<byte[]>();
        FakeTcpAppearanceServerOptions expiredOptions = FakeTcpAppearancePublicProfile.CreateServerOptions(
            ServerV4, admissionKey, expiredBackend, FakeTcpAppearanceOsTemplate.Linux, timeProvider: time, bootstrapTokens: authority);
        await using var expiredServer = new FakeTcpAppearanceServer(expiredOptions, expiredQueue.Enqueue);
        var expiredClient = new IPEndPoint(ClientV4, 45902);
        const uint expiredIsn = 3000;
        uint expiredNext = unchecked(expiredIsn + 1);
        uint expiredServerNext = unchecked(Handshake(expiredServer, expiredQueue, expiredClient, expiredIsn) + 1);
        FakeTcpBootstrapTokenIssueResult expiring = authority.Issue(ClientV4, ServerV4.Port);
        time.Advance(TimeSpan.FromSeconds(6));
        byte[] expiringFrame = FakeTcpBootstrapWire.Encode(expiring.Ticket!.Token);
        byte[] expiringRecord = Record(admissionKey, expiredIsn, unchecked(expiredServerNext - 1), expiredNext, expiredClient, expiringFrame);
        byte[] expiringHello = Record(admissionKey, expiredIsn, unchecked(expiredServerNext - 1), unchecked(expiredNext + (uint)expiringRecord.Length), expiredClient, StreamCoreHello());
        expiredServer.ProcessIncomingPacket(FakeTcpAppearanceCodec.BuildData(expiredClient, ServerV4, expiredNext, expiredServerNext, expiringRecord));
        expiredNext = unchecked(expiredNext + (uint)expiringRecord.Length);
        expiredServer.ProcessIncomingPacket(FakeTcpAppearanceCodec.BuildData(expiredClient, ServerV4, expiredNext, expiredServerNext, expiringHello));
        byte[] expiredBytes = await WaitForBackendBytesAsync(expiredBackend, expiringRecord.Length + expiringHello.Length);
        Assert.Equal([.. expiringRecord, .. expiringHello], expiredBytes);
        Assert.Equal(1, expiredServer.BootstrapTokenRejections);
        Assert.Equal(0, expiredServer.AcceptedSessions);
        Assert.Equal(0, expiredServer.CoverResponses);

        // Token bound to another client address.
        var otherIp = IPAddress.Parse("10.77.0.9");
        var wrongBackend = new RecordingCoverBackend();
        var wrongQueue = new Queue<byte[]>();
        FakeTcpAppearanceServerOptions wrongOptions = FakeTcpAppearancePublicProfile.CreateServerOptions(
            ServerV4, admissionKey, wrongBackend, FakeTcpAppearanceOsTemplate.Linux, timeProvider: time, bootstrapTokens: authority);
        await using var wrongServer = new FakeTcpAppearanceServer(wrongOptions, wrongQueue.Enqueue);
        var wrongClient = new IPEndPoint(otherIp, 45903);
        const uint wrongIsn = 4000;
        uint wrongNext = unchecked(wrongIsn + 1);
        uint wrongServerNext = unchecked(Handshake(wrongServer, wrongQueue, wrongClient, wrongIsn) + 1);
        FakeTcpBootstrapTokenIssueResult bound = authority.Issue(ClientV4, ServerV4.Port);
        time.Advance(TimeSpan.FromSeconds(1));
        byte[] wrongFrame = FakeTcpBootstrapWire.Encode(bound.Ticket!.Token);
        byte[] wrongRecord = Record(admissionKey, wrongIsn, unchecked(wrongServerNext - 1), wrongNext, wrongClient, wrongFrame);
        byte[] wrongHello = Record(admissionKey, wrongIsn, unchecked(wrongServerNext - 1), unchecked(wrongNext + (uint)wrongRecord.Length), wrongClient, StreamCoreHello());
        wrongServer.ProcessIncomingPacket(FakeTcpAppearanceCodec.BuildData(wrongClient, ServerV4, wrongNext, wrongServerNext, wrongRecord));
        wrongNext = unchecked(wrongNext + (uint)wrongRecord.Length);
        wrongServer.ProcessIncomingPacket(FakeTcpAppearanceCodec.BuildData(wrongClient, ServerV4, wrongNext, wrongServerNext, wrongHello));
        byte[] wrongBytes = await WaitForBackendBytesAsync(wrongBackend, wrongRecord.Length + wrongHello.Length);
        Assert.Equal([.. wrongRecord, .. wrongHello], wrongBytes);
        Assert.Equal(1, wrongServer.BootstrapTokenRejections);
        Assert.Equal(0, wrongServer.AcceptedSessions);
        Assert.Equal(0, wrongServer.CoverResponses);
    }

    [Fact]
    public async Task BootstrapHttpClient_UsesPostAndBearer_AndParsesOnlyWellFormedLeases()
    {
        DateTimeOffset expires = DateTimeOffset.UtcNow.AddSeconds(30);
        string token = new('Z', 43);
        int requests = 0;
        string? seenAuthorization = null, seenMethod = null, seenUri = null;
        var handler = new StubHandler((request, _) =>
        {
            requests++;
            seenAuthorization = request.Headers.Authorization?.ToString();
            seenMethod = request.Method.Method;
            seenUri = request.RequestUri?.ToString();
            string json = JsonSerializer.Serialize(new { token, expiresAt = expires, targetPort = 18443 });
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") });
        });
        using var client = new FakeTcpBootstrapHttpClient(new Uri("https://cover.example:8443/"), "bearer-secret-value", 18443, handler);
        FakeTcpBootstrapLease lease = await client.FetchAsync();
        Assert.Equal(token, lease.Token);
        Assert.Equal(expires, lease.ExpiresAt);
        Assert.Equal(18443, lease.TargetPort);
        Assert.Equal(1, requests);
        Assert.Equal("Bearer bearer-secret-value", seenAuthorization);
        Assert.Equal("POST", seenMethod);
        Assert.Equal("https://cover.example:8443/api/fasttcp/bootstrap", seenUri);
        Assert.DoesNotContain("bearer-secret-value", lease.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(token, lease.ToString(), StringComparison.Ordinal);

        using var unauthorized = new FakeTcpBootstrapHttpClient(new Uri("https://cover.example/"), "bad", 18443,
            new StubHandler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized))));
        var error = await Assert.ThrowsAsync<FakeTcpBootstrapHttpException>(async () => await unauthorized.FetchAsync());
        Assert.Equal(HttpStatusCode.Unauthorized, error.StatusCode);

        using var wrongPort = new FakeTcpBootstrapHttpClient(new Uri("https://cover.example/"), "bearer", 443,
            new StubHandler((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent($"{{\"token\":\"{token}\",\"expiresAt\":\"{expires:O}\",\"targetPort\":18443}}", Encoding.UTF8, "application/json"),
            })));
        await Assert.ThrowsAsync<FakeTcpBootstrapHttpException>(async () => await wrongPort.FetchAsync());
        Assert.Throws<ArgumentException>(() => new FakeTcpBootstrapHttpClient(new Uri("http://cover.example/"), "bearer", 443));
        // privacy-scan: allow-next-line secret.assignment reason="Deliberately short bootstrap-token literal used only to assert rejection; not a credential"
        Assert.Throws<ArgumentException>(() => FakeTcpAppearancePublicProfile.CreateClientOptions(ClientV4, ServerV4, RandomNumberGenerator.GetBytes(32), bootstrapToken: "short"));
        Assert.Throws<ArgumentException>(() => new FakeTcpAppearanceServerOptions
        {
            ListenEndPoint = ServerV4, AdmissionKey = RandomNumberGenerator.GetBytes(32), RequireAdmission = true, EnableTlsRecordLook = false,
            BootstrapTokens = new FakeTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32)),
        }.CreateSessionProtocolConfig(symbolBytes => new ProtocolConfig { K = 16, SymbolBytes = symbolBytes, MtuBytes = 1500 }));
    }
}
