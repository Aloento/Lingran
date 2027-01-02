using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Channels;
using Lingran.Cover;
using Lingran.Cover.Certificates;
using Lingran.FastTcp.Appearance;
using Lingran.StreamCore;
using Lingran.TlsPortable;

namespace Lingran.FastTcp.Tests;

public sealed class FastTcpAppearanceRealCoverTests
{
    private static readonly IPAddress ClientAddress = IPAddress.Parse("10.77.0.1");
    private static readonly IPEndPoint LogicalServer = new(IPAddress.Parse("10.77.0.2"), 18443);

    [Fact]
    public void PublicProfile_IsDefaultRealCover_NoLegacyOption_Geometry1408()
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        const int unusedPort = 18444;
        FastTcpAppearanceServerOptions server = FastTcpAppearancePublicProfile.CreateServerOptions(
            LogicalServer, key, "127.0.0.1", unusedPort, FastTcpAppearanceOsTemplate.Windows);
        Assert.True(server.RequireRealCoverBackend);
        Assert.False(server.RequireAdmission);
        Assert.True(server.EnableCover);
        Assert.True(server.EnableTlsRecordLook);
        Assert.False(server.EnableTcpTimestamps);
        Assert.IsType<TcpFastTcpCoverBackend>(server.CoverBackend);
        Assert.Equal(FastTcpAppearanceOsTemplate.Windows, server.OsTemplate);
        Assert.Null(server.AllowedDestinationPorts);
        var protocol = server.CreateSessionProtocolConfig(symbolBytes => new ProtocolConfig { K = 16, SymbolBytes = symbolBytes, MtuBytes = 1500 });
        Assert.Equal(FastTcpAppearancePublicProfile.SymbolBytesDefault, protocol.SymbolBytes);
        Assert.Equal(1408, protocol.SymbolBytes);
        Assert.ThrowsAny<ArgumentException>(() => FastTcpAppearancePublicProfile.CreateServerOptions(
            LogicalServer, key, (IFastTcpCoverBackend)null!, FastTcpAppearanceOsTemplate.Linux));
        Assert.Throws<ArgumentException>(() => FastTcpAppearancePublicProfile.CreateServerOptions(
            LogicalServer, key, "127.0.0.1", unusedPort, mtuBytes: 1200).CreateSessionProtocolConfig(
            symbolBytes => new ProtocolConfig { K = 16, SymbolBytes = 1408, MtuBytes = 1500 }));
        Assert.Throws<ArgumentException>(() => new FastTcpAppearanceServer(new FastTcpAppearanceServerOptions
        {
            ListenEndPoint = LogicalServer,
            AdmissionKey = key,
            RequireRealCoverBackend = true,
            CoverBackend = null,
        }, _ => { }));
        Assert.Throws<ArgumentException>(() => new FastTcpAppearanceServer(new FastTcpAppearanceServerOptions
        {
            ListenEndPoint = LogicalServer,
            AdmissionKey = key,
            RequireRealCoverBackend = true,
            RequireAdmission = true,
            CoverBackend = new TcpFastTcpCoverBackend("127.0.0.1", unusedPort),
        }, _ => { }));

        FastTcpAppearanceServerOptions withTimestamps = FastTcpAppearancePublicProfile.CreateServerOptions(
            LogicalServer, key, "127.0.0.1", unusedPort, enableTcpTimestamps: true);
        var tsProtocol = withTimestamps.CreateSessionProtocolConfig(symbolBytes => new ProtocolConfig { K = 16, SymbolBytes = symbolBytes, MtuBytes = 1500 });
        Assert.Equal(1396, tsProtocol.SymbolBytes);

        FastTcpAppearanceClientOptions client = FastTcpAppearancePublicProfile.CreateClientOptions(
            ClientAddress, LogicalServer, key, FastTcpAppearanceOsTemplate.Linux);
        Assert.False(client.SendSynAdmissionToken);
        Assert.True(client.EnableTlsRecordLook);
        Assert.Equal(1408, client.CreateSessionProtocolConfig(symbolBytes => new ProtocolConfig { K = 16, SymbolBytes = symbolBytes, MtuBytes = 1500 }).SymbolBytes);
        var serverLinux = FastTcpAppearancePublicProfile.CreateServerOptions(LogicalServer, key, "127.0.0.1", unusedPort, FastTcpAppearanceOsTemplate.Linux);
        Assert.Equal(FastTcpAppearanceOsTemplate.Linux, serverLinux.OsTemplate);
        var serverDefault = FastTcpAppearancePublicProfile.CreateServerOptions(LogicalServer, key, "127.0.0.1", unusedPort);
        Assert.Equal(FastTcpAppearancePublicProfile.CurrentPlatformTemplate, serverDefault.OsTemplate);
    }

    [Fact]
    public async Task RealKestrel_Http11_ServesRealCertificateAndCoverSite_NotStaticPage()
    {
        await using RealCoverTlsFixture cover = await RealCoverTlsFixture.StartAsync();
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(cover.LeafRaw)), cover.Server.CertificateStatus.Sha256Fingerprint);
        Assert.NotEqual(CertificateTrustLevel.SelfSigned, cover.Server.CertificateStatus.TrustLevel);
        await using RealCoverFlow flow = RealCoverFlow.Create(new TcpFastTcpCoverBackend("127.0.0.1", cover.Port), RandomNumberGenerator.GetBytes(32));
        await flow.ConnectAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var observation = new TlsObservation();
        await using Stream tls = await ConnectTlsAsync(flow, cover, RealCoverTlsFixture.Host, "http/1.1", observation, timeout.Token);
        Assert.Equal(cover.ExpectedTlsVersion, GetTlsVersion(tls));
        Assert.Equal("http/1.1", GetAlpn(tls));
        if (cover.IsTls12Fallback)
        {
            Assert.True(observation.ChainBuilt);
            Assert.False(observation.NameMismatch);
            Assert.Equal(cover.LeafRaw, observation.LeafRaw);
        }

        string response = await SendHttp11Async(tls, timeout.Token);
        Assert.StartsWith("HTTP/1.1 200", response, StringComparison.Ordinal);
        Assert.Contains("Example Studio", response, StringComparison.Ordinal);
        Assert.DoesNotContain("lingran-static-should-not-appear", response, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("\r\nServer: nginx\r\n", response, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Welcome</h1><p>This site is under construction", response, StringComparison.Ordinal);

        await WaitUntilAsync(() => flow.ServerStats.CoverBackendResponses >= 1 && flow.ServerStats.CoverBackendConnections >= 1);
        Assert.Equal(0, flow.ServerStats.CoverResponses);
        Assert.Equal(0, flow.ServerStats.AcceptedSessions);
        Assert.Equal(0, flow.ServerStats.CoverProtocolResets);
        Assert.True(flow.ServerStats.CoverBackendConnections >= 1);
    }

    [Fact]
    public async Task RealKestrel_FragmentedClientHelloAndRequestSegments_AreReassembled()
    {
        await using RealCoverTlsFixture cover = await RealCoverTlsFixture.StartAsync();
        await using RealCoverFlow flow = RealCoverFlow.Create(
            new TcpFastTcpCoverBackend("127.0.0.1", cover.Port), RandomNumberGenerator.GetBytes(32), maxWriteSegment: 7);
        await flow.ConnectAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var observation = new TlsObservation();
        await using Stream tls = await ConnectTlsAsync(flow, cover, RealCoverTlsFixture.Host, "http/1.1", observation, timeout.Token);
        Assert.Equal(cover.ExpectedTlsVersion, GetTlsVersion(tls));
        string response = await SendHttp11Async(tls, timeout.Token);
        Assert.StartsWith("HTTP/1.1 200", response, StringComparison.Ordinal);
        Assert.Contains("Example Studio", response, StringComparison.Ordinal);
        Assert.True(flow.SegmentsWritten > 20, "The ClientHello and HTTP request should have been split across many 7-byte TCP segments.");
        await WaitUntilAsync(() => flow.ServerStats.CoverBackendResponses >= 1);
        Assert.Equal(0, flow.ServerStats.CoverResponses);
        Assert.Equal(0, flow.ServerStats.AcceptedSessions);
    }

    [Fact]
    public async Task RealKestrel_Http2_NegotiatesH2_AndReturnsRealSite()
    {
        await using RealCoverTlsFixture cover = await RealCoverTlsFixture.StartAsync();
        if (!cover.IsTls12Fallback)
        {
            await using RealCoverFlow flow = RealCoverFlow.Create(
                new TcpFastTcpCoverBackend("127.0.0.1", cover.Port), RandomNumberGenerator.GetBytes(32));
            await flow.ConnectAsync();
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            await using PortableTls13Stream tls = (PortableTls13Stream)await PortableTls13.ConnectAsync(
                flow.Stream, RealCoverTlsFixture.Host, [cover.RootCertificate], "h2", timeout.Token);
            Assert.Equal(new Version(1, 3), tls.NegotiatedTlsVersion);
            Assert.Equal("h2", tls.NegotiatedApplicationProtocol);
            (string status, byte[] _, byte[] body) = await SendMinimalHttp2Async(tls, RealCoverTlsFixture.Host, timeout.Token);
            Assert.Equal("200", status);
            string html = Encoding.UTF8.GetString(body);
            Assert.Contains("Example Studio", html, StringComparison.Ordinal);
            Assert.DoesNotContain("Welcome</h1><p>This site is under construction", html, StringComparison.Ordinal);
            Assert.Equal(0, flow.ServerStats.CoverResponses);
            Assert.Equal(0, flow.ServerStats.AcceptedSessions);
            return;
        }

        // Native TLS 1.3 is unavailable on Windows 10 Schannel; exercise real HTTP/2 through Kestrel on TLS 1.2
        // so the framing/ALPN/cover-backend path is still covered on this host. TLS 1.3 is used automatically on
        // Linux/macOS and Windows 11+ where Schannel or OpenSSL provides it.
        var flows = new List<RealCoverFlow>();
        var observation = new TlsObservation();
        try
        {
            using var handler = new SocketsHttpHandler
            {
                UseProxy = false,
                ConnectCallback = async (_, cancellationToken) =>
                {
                    RealCoverFlow flow = RealCoverFlow.Create(new TcpFastTcpCoverBackend("127.0.0.1", cover.Port), RandomNumberGenerator.GetBytes(32));
                    await flow.ConnectAsync(cancellationToken);
                    flows.Add(flow);
                    return flow.Stream;
                },
                SslOptions = new SslClientAuthenticationOptions
                {
                    TargetHost = RealCoverTlsFixture.Host,
                    EnabledSslProtocols = SslProtocols.Tls12,
                    ApplicationProtocols = [new SslApplicationProtocol("h2")],
                    RemoteCertificateValidationCallback = (_, certificate, _, errors) => cover.ValidateSsl(certificate, errors, RealCoverTlsFixture.Host, observation),
                },
            };
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(20) };
            using var request = new HttpRequestMessage(HttpMethod.Get, $"https://{RealCoverTlsFixture.Host}:{cover.Port}/")
            {
                Version = HttpVersion.Version20,
                VersionPolicy = HttpVersionPolicy.RequestVersionExact,
            };
            using HttpResponseMessage response = await client.SendAsync(request);
            Assert.Equal(2, response.Version.Major);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            string body = await response.Content.ReadAsStringAsync();
            Assert.Contains("Example Studio", body, StringComparison.Ordinal);
            Assert.True(observation.ChainBuilt);
            Assert.False(observation.NameMismatch);
            Assert.Equal(cover.LeafRaw, observation.LeafRaw);
            Assert.NotEmpty(flows);
            await WaitUntilAsync(() => flows.All(f => f.ServerStats.CoverResponses == 0));
            Assert.All(flows, f => Assert.Equal(0, f.ServerStats.AcceptedSessions));
        }
        finally
        {
            foreach (RealCoverFlow flow in flows) await flow.DisposeAsync();
        }
    }

    [Fact]
    public async Task RealKestrel_WrongSni_FailsTlsValidation_AndTls12IsRejectedByTls13OnlyListener()
    {
        await using RealCoverTlsFixture cover = await RealCoverTlsFixture.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var observation = new TlsObservation();
        await using (RealCoverFlow wrongSniFlow = RealCoverFlow.Create(new TcpFastTcpCoverBackend("127.0.0.1", cover.Port), RandomNumberGenerator.GetBytes(32)))
        {
            await wrongSniFlow.ConnectAsync(timeout.Token);
            Exception failure = await Assert.ThrowsAnyAsync<Exception>(async () =>
            {
                await using Stream _ = await ConnectTlsAsync(wrongSniFlow, cover, RealCoverTlsFixture.WrongHost, "http/1.1", observation, timeout.Token);
            });
            Assert.DoesNotContain("lingran-static-should-not-appear", failure.Message, StringComparison.OrdinalIgnoreCase);
            await WaitUntilAsync(() => wrongSniFlow.ServerStats.CoverBackendConnections >= 1);
            Assert.Equal(0, wrongSniFlow.ServerStats.AcceptedSessions);
            Assert.Equal(0, wrongSniFlow.ServerStats.CoverResponses);
            if (cover.IsTls12Fallback)
            {
                Assert.True(observation.NameMismatch);
                Assert.Equal(cover.LeafRaw, observation.LeafRaw);
            }
        }

        await using RealCoverTlsFixture tls13Only = await RealCoverTlsFixture.StartAsync(tls13Only: true);
        await using RealCoverFlow tls12Flow = RealCoverFlow.Create(new TcpFastTcpCoverBackend("127.0.0.1", tls13Only.Port), RandomNumberGenerator.GetBytes(32));
        await tls12Flow.ConnectAsync(timeout.Token);
        await using SslStream ssl = new(tls12Flow.Stream, leaveInnerStreamOpen: true, static (_, _, _, _) => true);
        Exception tls12Failure = await Assert.ThrowsAnyAsync<Exception>(() => ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = RealCoverTlsFixture.Host,
            EnabledSslProtocols = SslProtocols.Tls12,
        }, timeout.Token));
        Assert.True(tls12Flow.SegmentsWritten > 0, "TLS 1.2 client did not even emit a ClientHello: " + tls12Failure);
        Assert.Equal(0, tls12Flow.ServerStats.AcceptedSessions);
        Assert.Equal(0, tls12Flow.ServerStats.CoverResponses);
    }

    [Fact]
    public async Task PublicProfile_RejectsSyntheticTlsAndPlainHtml_AndNeverFallsBackToStaticCover()
    {
        await using RealCoverTlsFixture cover = await RealCoverTlsFixture.StartAsync();
        byte[] key = RandomNumberGenerator.GetBytes(32);
        await using RealCoverFlow flow = RealCoverFlow.Create(new TcpFastTcpCoverBackend("127.0.0.1", cover.Port), key);
        await flow.ConnectAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        byte[] plaintext = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: cover.example\r\nConnection: close\r\n\r\n");
        await flow.Stream.WriteAsync(plaintext, timeout.Token);
        byte[] received = await ReadToEndAsync(flow.Stream, timeout.Token);
        string text = Encoding.ASCII.GetString(received);
        Assert.DoesNotContain("Example Studio", text, StringComparison.Ordinal);
        Assert.DoesNotContain("HTTP/1.1 200", text, StringComparison.Ordinal);
        Assert.DoesNotContain("lingran", text, StringComparison.OrdinalIgnoreCase);
        await WaitUntilAsync(() => flow.ServerStats.CoverBackendConnections >= 1);
        Assert.Equal(0, flow.ServerStats.CoverResponses);
        Assert.Equal(0, flow.ServerStats.AcceptedSessions);
    }

    [Fact]
    public async Task RealKestrel_WithBootstrapAuthority_MissingInvalidAndNonStreamCoreFollowUpsStayCover()
    {
        await using RealCoverTlsFixture cover = await RealCoverTlsFixture.StartAsync();
        byte[] key = RandomNumberGenerator.GetBytes(32);
        var authority = new FastTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32));

        // A normal browser-like TLS probe with no bootstrap token still receives the real certificate and site.
        await using RealCoverFlow browser = RealCoverFlow.Create(new TcpFastTcpCoverBackend("127.0.0.1", cover.Port), key, clientPort: 46010, bootstrapTokens: authority);
        await browser.ConnectAsync();
        using var browserTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var observation = new TlsObservation();
        await using Stream tls = await ConnectTlsAsync(browser, cover, RealCoverTlsFixture.Host, "http/1.1", observation, browserTimeout.Token);
        Assert.Equal(cover.ExpectedTlsVersion, GetTlsVersion(tls));
        string response = await SendHttp11Async(tls, browserTimeout.Token);
        Assert.StartsWith("HTTP/1.1 200", response, StringComparison.Ordinal);
        Assert.Contains("Example Studio", response, StringComparison.Ordinal);
        Assert.Equal(0, browser.ServerStats.BootstrapTokensAccepted);
        Assert.Equal(0, browser.ServerStats.BootstrapTokenRejections);
        Assert.Equal(0, browser.ServerStats.CoverResponses);
        Assert.Equal(0, browser.ServerStats.AcceptedSessions);
        await WaitUntilAsync(() => browser.ServerStats.CoverBackendConnections >= 1);

        // A token-shaped first record with an unissued token must be relayed to Kestrel unchanged, never promoted.
        await using RealCoverFlow invalid = RealCoverFlow.Create(new TcpFastTcpCoverBackend("127.0.0.1", cover.Port), key, clientPort: 46011, bootstrapTokens: authority);
        await invalid.ConnectAsync();
        byte[] invalidTokenWire = RecordLookFrame(invalid, key, FastTcpBootstrapWire.Encode(new string('A', 43)));
        await invalid.WriteAsync(invalidTokenWire);
        await invalid.Stream.WriteAsync("GET / HTTP/1.1\r\nHost: cover.example\r\nConnection: close\r\n\r\n"u8.ToArray());
        byte[] invalidReceived = await ReadToEndAsync(invalid.Stream, new CancellationTokenSource(TimeSpan.FromSeconds(10)).Token);
        string invalidText = Encoding.ASCII.GetString(invalidReceived);
        Assert.DoesNotContain("Example Studio", invalidText, StringComparison.Ordinal);
        Assert.DoesNotContain("lingran", invalidText, StringComparison.OrdinalIgnoreCase);
        await WaitUntilAsync(() => invalid.ServerStats.BootstrapTokenRejections >= 1 && invalid.ServerStats.CoverBackendConnections >= 1);
        Assert.Equal(0, invalid.ServerStats.BootstrapTokensAccepted);
        Assert.Equal(0, invalid.ServerStats.AcceptedSessions);
        Assert.Equal(0, invalid.ServerStats.CoverResponses);

        // A valid token is consumed once; a non-StreamCore follow-up replays the complete client byte stream to cover.
        await using RealCoverFlow followUp = RealCoverFlow.Create(new TcpFastTcpCoverBackend("127.0.0.1", cover.Port), key, clientPort: 46012, bootstrapTokens: authority);
        await followUp.ConnectAsync();
        FastTcpBootstrapTokenIssueResult issued = authority.Issue(followUp.ClientEndPoint.Address, followUp.ServerEndPoint.Port);
        Assert.Equal(FastTcpBootstrapTokenIssueStatus.Issued, issued.Status);
        byte[] validTokenWire = RecordLookFrame(followUp, key, FastTcpBootstrapWire.Encode(issued.Ticket!.Token));
        await followUp.WriteAsync(validTokenWire);
        await WaitUntilAsync(() => followUp.ServerStats.BootstrapTokensAccepted >= 1);
        await followUp.Stream.WriteAsync("GET / HTTP/1.1\r\nHost: cover.example\r\nConnection: close\r\n\r\n"u8.ToArray());
        byte[] followUpReceived = await ReadToEndAsync(followUp.Stream, new CancellationTokenSource(TimeSpan.FromSeconds(10)).Token);
        string followUpText = Encoding.ASCII.GetString(followUpReceived);
        Assert.DoesNotContain("Example Studio", followUpText, StringComparison.Ordinal);
        Assert.DoesNotContain("lingran", followUpText, StringComparison.OrdinalIgnoreCase);
        await WaitUntilAsync(() => followUp.ServerStats.CoverBackendConnections >= 1);
        Assert.Equal(0, followUp.ServerStats.AcceptedSessions);
        Assert.Equal(0, followUp.ServerStats.CoverResponses);
    }

    private static byte[] RecordLookFrame(RealCoverFlow flow, byte[] admissionKey, byte[] inner)
    {
        byte[] lookKey = FastTcpTlsRecordLook.DeriveFlowMaskKey(admissionKey, flow.ClientInitialSequence, flow.ServerInitialSequence,
            flow.ClientEndPoint, flow.ServerEndPoint);
        byte[] record = new byte[FastTcpTlsRecordLook.GetEncodedLength(inner.Length)];
        FastTcpTlsRecordLook.EncodeInto(record, inner, lookKey, isIpv6: false, sequence: flow.ClientSequenceSnapshot.Sequence);
        return record;
    }

    [Fact]
    public async Task CoverProxy_ReassemblesOutOfOrderOverlappingRetransmittedSegments_AndHonorsFinOrder()
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        byte[] response = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello");
        // Model a real HTTP backend: it does not answer until the complete request (including FIN) has arrived.
        // Without this gate the synthetic backend replies and closes as soon as ConnectAsync runs, which races
        // the proxy's background start-up against the client's injected segments; a backend EOF then legitimately
        // puts the proxy into drain before the test's later segments are delivered, and the client data is dropped.
        var backend = new RecordingCoverBackend { Response = response, ResponseAfterRequestCompleted = true };
        await using var flow = RealCoverFlow.Create(backend, key, maxWriteSegment: 4096);
        await flow.ConnectAsync();
        byte[] request = Encoding.ASCII.GetBytes("GET /probe HTTP/1.1\r\nHost: cover.example\r\n\r\n");
        (uint seq, uint ack) = flow.ClientSequenceSnapshot;
        // Deliver [10..end] out of order, then [0..20] so the buffered tail becomes contiguous, then an
        // entirely duplicated [0..10], then FIN after the tail. The backend must see the request exactly once.
        flow.InjectRaw(FastTcpAppearanceCodec.BuildData(flow.ClientEndPoint, flow.ServerEndPoint, unchecked(seq + 10), ack, request.AsSpan(10)));
        flow.InjectRaw(FastTcpAppearanceCodec.BuildData(flow.ClientEndPoint, flow.ServerEndPoint, seq, ack, request.AsSpan(0, 20)));
        flow.InjectRaw(FastTcpAppearanceCodec.BuildData(flow.ClientEndPoint, flow.ServerEndPoint, seq, ack, request.AsSpan(0, 10)));
        // FIN follows the tail. It may only complete the backend writer once every preceding byte is contiguous.
        flow.InjectRaw(FastTcpAppearanceCodec.BuildPacket(flow.ClientEndPoint, flow.ServerEndPoint,
            unchecked(seq + (uint)request.Length), ack, FastTcpFlags.Fin | FastTcpFlags.Ack, default, FastTcpAppearanceCodec.DefaultWindow));
        byte[] requestBytes = await backend.RequestCompleted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(request, requestBytes);
        await backend.EofObserved.Task.WaitAsync(TimeSpan.FromSeconds(5));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        byte[] received = await ReadToEndAsync(flow.Stream, timeout.Token);
        Assert.Equal(response, received);
        Assert.Equal(1, backend.ConnectCount);
        Assert.Equal(0, flow.ServerStats.CoverResponses);
        Assert.Equal(0, flow.ServerStats.AcceptedSessions);
        Assert.Equal(0, flow.ServerStats.CoverProtocolResets);
    }

    [Fact]
    public async Task CoverProxy_RetransmitsOldestUnackedSegment_OnThreeDuplicateAcks()
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        var backend = new RecordingCoverBackend { Response = Enumerable.Repeat((byte)'r', 3000).ToArray() };
        Channel<byte[]> outbound = Channel.CreateUnbounded<byte[]>();
        await using var server = new FastTcpAppearanceServer(FastTcpAppearancePublicProfile.CreateServerOptions(
            LogicalServer, key, backend, FastTcpAppearanceOsTemplate.Linux), raw => outbound.Writer.TryWrite(raw));
        IPEndPoint client = new(ClientAddress, 47001);
        const uint clientIsn = 51000;
        uint serverIsn;
        server.ProcessIncomingPacket(FastTcpAppearanceCodec.BuildPacket(client, LogicalServer, clientIsn, 0, FastTcpFlags.Syn,
            default, FastTcpAppearanceCodec.DefaultWindow, FastTcpAppearanceCodec.BuildSynOptions()));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        FastTcpPacket synAck = await ReadPacketAsync(outbound.Reader, packet => packet.HasFlag(FastTcpFlags.Syn) && packet.HasFlag(FastTcpFlags.Ack), timeout.Token);
        serverIsn = synAck.SequenceNumber;
        byte[] request = Encoding.ASCII.GetBytes("GET /retransmit HTTP/1.1\r\nHost: cover.example\r\n\r\n");
        uint clientNext = unchecked(clientIsn + 1 + (uint)request.Length);
        uint serverNext = unchecked(serverIsn + 1);
        server.ProcessIncomingPacket(FastTcpAppearanceCodec.BuildData(client, LogicalServer, unchecked(clientIsn + 1), serverNext, request));
        FastTcpPacket firstData = await ReadPacketAsync(outbound.Reader,
            packet => packet.HasFlag(FastTcpFlags.Ack) && !packet.HasFlag(FastTcpFlags.Syn) && !packet.HasFlag(FastTcpFlags.Rst) && packet.Payload.Length > 0, timeout.Token);
        byte[] firstPayload = firstData.Payload.ToArray();
        Assert.Equal(serverNext, firstData.SequenceNumber);
        // Three duplicate ACKs that do not advance the send window must trigger a retransmission of the oldest
        // unacknowledged segment with the same sequence number and identical payload.
        for (int i = 0; i < 3; i++)
        {
            server.ProcessIncomingPacket(FastTcpAppearanceCodec.BuildPacket(client, LogicalServer, clientNext, serverNext,
                FastTcpFlags.Ack, default, FastTcpAppearanceCodec.DefaultWindow));
        }
        FastTcpPacket retransmitted = await ReadPacketAsync(outbound.Reader,
            packet => packet.SequenceNumber == firstData.SequenceNumber && packet.Payload.Length == firstPayload.Length
                && packet.Payload.Span.SequenceEqual(firstPayload), timeout.Token);
        Assert.Equal(firstData.SequenceNumber, retransmitted.SequenceNumber);
        Assert.Equal(firstPayload, retransmitted.Payload.ToArray());
        // A cumulative ACK covering the first segment advances the oldest unacknowledged sequence so the next
        // duplicate-ACK burst retransmits the following segment, not the already acknowledged one.
        uint secondSequence = unchecked(firstData.SequenceNumber + (uint)firstPayload.Length);
        server.ProcessIncomingPacket(FastTcpAppearanceCodec.BuildPacket(client, LogicalServer, clientNext, secondSequence,
            FastTcpFlags.Ack, default, FastTcpAppearanceCodec.DefaultWindow));
        await WaitUntilAsync(() => server.CoverBackendResponses >= 1);
        Assert.Equal(0, server.CoverResponses);
        Assert.Equal(0, server.AcceptedSessions);
    }

    private static async Task<FastTcpPacket> ReadPacketAsync(ChannelReader<byte[]> reader, Func<FastTcpPacket, bool> predicate, CancellationToken cancellationToken)
    {
        while (true)
        {
            byte[] raw = await reader.ReadAsync(cancellationToken);
            if (!FastTcpAppearanceCodec.TryParse(raw, out FastTcpPacket packet, out _)) continue;
            if (predicate(packet)) return packet;
        }
    }

    private static async Task<Stream> ConnectTlsAsync(RealCoverFlow flow, RealCoverTlsFixture cover, string targetHost, string alpn,
        TlsObservation observation, CancellationToken cancellationToken)
    {
        if (!cover.IsTls12Fallback)
        {
            Stream stream = await PortableTls13.ConnectAsync(flow.Stream, targetHost, [cover.RootCertificate], alpn, cancellationToken);
            observation.ChainBuilt = true;
            observation.LeafRaw = cover.LeafRaw;
            return stream;
        }
        SslStream ssl = new(flow.Stream, leaveInnerStreamOpen: true,
            (_, certificate, _, errors) => cover.ValidateSsl(certificate, errors, targetHost, observation));
        await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = targetHost,
            EnabledSslProtocols = SslProtocols.Tls12,
            ApplicationProtocols = [new SslApplicationProtocol(alpn)],
        }, cancellationToken);
        return ssl;
    }

    private static Version GetTlsVersion(Stream stream) => stream switch
    {
        PortableTls13Stream portable => portable.NegotiatedTlsVersion,
        SslStream ssl => ssl.SslProtocol switch
        {
            SslProtocols.Tls13 => new Version(1, 3),
            SslProtocols.Tls12 => new Version(1, 2),
            _ => throw new InvalidOperationException("Unexpected TLS protocol " + ssl.SslProtocol + "."),
        },
        _ => throw new InvalidOperationException("Unknown TLS stream."),
    };

    private static string GetAlpn(Stream stream) => stream switch
    {
        PortableTls13Stream portable => portable.NegotiatedApplicationProtocol,
        SslStream ssl => ssl.NegotiatedApplicationProtocol.ToString(),
        _ => throw new InvalidOperationException("Unknown TLS stream."),
    };

    private static async Task<byte[]> ReadToEndAsync(Stream stream, CancellationToken cancellationToken)
    {
        using var output = new MemoryStream();
        byte[] buffer = new byte[4096];
        while (true)
        {
            int read = await stream.ReadAsync(buffer, cancellationToken);
            if (read <= 0) break;
            output.Write(buffer, 0, read);
        }
        return output.ToArray();
    }

    private static async Task<string> SendHttp11Async(Stream stream, CancellationToken cancellationToken)
    {
        byte[] request = Encoding.ASCII.GetBytes($"GET / HTTP/1.1\r\nHost: {RealCoverTlsFixture.Host}\r\nConnection: close\r\n\r\n");
        await stream.WriteAsync(request, cancellationToken);
        await stream.FlushAsync(cancellationToken);
        // Kestrel completes HTTP/1.1 Connection: close by disposing SslStream without ShutdownAsync, so it does not
        // emit a TLS close_notify alert. BouncyCastle TLS 1.3 correctly reports transport EOF without close_notify
        // as TlsNoCloseNotifyException. Read the framed HTTP response by Content-Length instead of waiting for EOF.
        return Encoding.UTF8.GetString(await ReadHttp11ResponseAsync(stream, cancellationToken));
    }

    private static async Task<byte[]> ReadHttp11ResponseAsync(Stream stream, CancellationToken cancellationToken)
    {
        using var headerBytes = new MemoryStream();
        byte[] single = new byte[1];
        while (true)
        {
            int read = await stream.ReadAsync(single, cancellationToken);
            if (read <= 0) throw new IOException("The connection closed before the HTTP/1.1 response headers completed.");
            headerBytes.WriteByte(single[0]);
            if (headerBytes.Length > 64 * 1024) throw new IOException("HTTP/1.1 response headers exceeded 64 KiB.");
            if (single[0] == (byte)'\n' && headerBytes.Length >= 4)
            {
                byte[] buffered = headerBytes.GetBuffer();
                int length = (int)headerBytes.Length;
                if (buffered[length - 4] == (byte)'\r' && buffered[length - 3] == (byte)'\n'
                    && buffered[length - 2] == (byte)'\r' && buffered[length - 1] == (byte)'\n') break;
            }
        }
        byte[] headers = headerBytes.ToArray();
        string headerText = Encoding.ASCII.GetString(headers);
        int contentLength = -1;
        foreach (string line in headerText.Split("\r\n", StringSplitOptions.RemoveEmptyEntries))
        {
            int colon = line.IndexOf(':');
            if (colon <= 0) continue;
            if (line.AsSpan(0, colon).Trim().Equals("Content-Length", StringComparison.OrdinalIgnoreCase)
                && int.TryParse(line.AsSpan(colon + 1).Trim(), out int parsed))
            {
                contentLength = parsed;
            }
        }
        if (contentLength < 0) throw new IOException("The HTTP/1.1 response did not declare Content-Length.");
        byte[] body = contentLength == 0 ? [] : await ReadExactAsync(stream, contentLength, cancellationToken);
        byte[] response = new byte[headers.Length + body.Length];
        headers.CopyTo(response, 0);
        body.CopyTo(response, headers.Length);
        return response;
    }

    private static async Task<(string Status, byte[] HeaderBlock, byte[] Body)> SendMinimalHttp2Async(Stream stream, string authority, CancellationToken cancellationToken)
    {
        byte[] preface = Encoding.ASCII.GetBytes("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        await stream.WriteAsync(preface, cancellationToken);
        await stream.WriteAsync(Http2Frame(4, 0, 0, []), cancellationToken);
        byte[] authorityBytes = Encoding.ASCII.GetBytes(authority);
        byte[] headers = [0x82, 0x87, 0x84, 0x41, (byte)authorityBytes.Length, .. authorityBytes];
        await stream.WriteAsync(Http2Frame(1, 0x5, 1, headers), cancellationToken);
        await stream.FlushAsync(cancellationToken);

        using var body = new MemoryStream();
        List<byte>? headerBlock = null;
        bool endStream = false;
        while (!endStream)
        {
            byte[] frameHeader = await ReadExactAsync(stream, 9, cancellationToken);
            int length = (frameHeader[0] << 16) | (frameHeader[1] << 8) | frameHeader[2];
            byte type = frameHeader[3];
            byte flags = frameHeader[4];
            uint streamId = BinaryPrimitives.ReadUInt32BigEndian(frameHeader.AsSpan(5)) & 0x7FFFFFFFu;
            byte[] payload = length == 0 ? [] : await ReadExactAsync(stream, length, cancellationToken);
            switch (type)
            {
                case 4 when (flags & 0x1) == 0:
                    await stream.WriteAsync(Http2Frame(4, 0x1, 0, []), cancellationToken);
                    break;
                case 1 when streamId == 1:
                    headerBlock ??= [];
                    headerBlock.AddRange(payload);
                    while ((flags & 0x4) == 0)
                    {
                        byte[] continuationHeader = await ReadExactAsync(stream, 9, cancellationToken);
                        int continuationLength = (continuationHeader[0] << 16) | (continuationHeader[1] << 8) | continuationHeader[2];
                        Assert.Equal(9, continuationHeader[3]);
                        Assert.Equal(1u, BinaryPrimitives.ReadUInt32BigEndian(continuationHeader.AsSpan(5)) & 0x7FFFFFFFu);
                        headerBlock.AddRange(await ReadExactAsync(stream, continuationLength, cancellationToken));
                        flags = continuationHeader[4];
                    }
                    if ((flags & 0x1) != 0) endStream = true;
                    break;
                case 0 when streamId == 1:
                    body.Write(payload);
                    if ((flags & 0x1) != 0) endStream = true;
                    break;
                case 3:
                    throw new IOException("HTTP/2 RST_STREAM received");
                case 7:
                    throw new IOException("HTTP/2 GOAWAY received");
            }
        }
        byte[] headersBlock = headerBlock?.ToArray() ?? [];
        string status = DecodeHttp2Status(headersBlock);
        return (status, headersBlock, body.ToArray());
    }

    private static byte[] Http2Frame(byte type, byte flags, uint streamId, ReadOnlySpan<byte> payload)
    {
        byte[] frame = new byte[9 + payload.Length];
        frame[0] = (byte)(payload.Length >> 16);
        frame[1] = (byte)(payload.Length >> 8);
        frame[2] = (byte)payload.Length;
        frame[3] = type;
        frame[4] = flags;
        BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(5), streamId & 0x7FFFFFFFu);
        payload.CopyTo(frame.AsSpan(9));
        return frame;
    }

    private static string DecodeHttp2Status(ReadOnlySpan<byte> headerBlock)
    {
        if (headerBlock.Length > 0 && (headerBlock[0] & 0x80) != 0)
        {
            int index = headerBlock[0] & 0x7F;
            return index switch
            {
                8 => "200",
                9 => "204",
                10 => "206",
                11 => "304",
                12 => "400",
                13 => "404",
                14 => "500",
                _ => "indexed-" + index.ToString(),
            };
        }
        return "unknown";
    }

    private static async Task<byte[]> ReadExactAsync(Stream stream, int count, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[count];
        int offset = 0;
        while (offset < count)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset, count - offset), cancellationToken);
            if (read <= 0) throw new IOException("Unexpected EOF while reading HTTP/2 frame.");
            offset += read;
        }
        return buffer;
    }

    private static async Task WaitUntilAsync(Func<bool> condition, int timeoutMs = 5000)
    {
        DateTime deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (!condition() && DateTime.UtcNow < deadline) await Task.Delay(10);
        Assert.True(condition(), "Condition was not satisfied before the timeout.");
    }
}

internal sealed class RecordingCoverBackend : IFastTcpCoverBackend
{
    public int ConnectCount { get; private set; }
    public TaskCompletionSource<byte[]> RequestCompleted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public TaskCompletionSource<string> EofObserved { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public byte[] Response { get; set; } = [];
    public bool ResponseAfterRequestCompleted { get; set; }

    public ValueTask<IFastTcpCoverConnection> ConnectAsync(FastTcpCoverConnectRequest request, CancellationToken cancellationToken = default)
    {
        ConnectCount++;
        return ValueTask.FromResult<IFastTcpCoverConnection>(new Connection(this));
    }

    private sealed class Connection(RecordingCoverBackend owner) : IFastTcpCoverConnection
    {
        private readonly MemoryStream _received = new();
        private int _responseOffset;

        public ValueTask SendAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
        {
            lock (_received) _received.Write(data.Span);
            return ValueTask.CompletedTask;
        }

        public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (owner.ResponseAfterRequestCompleted) await owner.RequestCompleted.Task.WaitAsync(cancellationToken);
            byte[] response = owner.Response;
            if (_responseOffset >= response.Length) return 0;
            int count = Math.Min(buffer.Length, response.Length - _responseOffset);
            response.AsSpan(_responseOffset, count).CopyTo(buffer.Span);
            _responseOffset += count;
            return count;
        }

        public ValueTask CompleteSendingAsync(CancellationToken cancellationToken = default)
        {
            owner.RequestCompleted.TrySetResult(_received.ToArray());
            owner.EofObserved.TrySetResult("eof");
            return ValueTask.CompletedTask;
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}

internal sealed class TlsObservation
{
    public byte[]? LeafRaw;
    public SslPolicyErrors Errors;
    public bool ChainBuilt;
    public bool NameMismatch;
}

internal sealed class RealCoverTlsFixture : IAsyncDisposable
{
    public const string Host = "cover.example";
    public const string WrongHost = "wrong.cover.example";

    // Schannel on Windows 10 does not implement TLS 1.3. On that host the fixture starts the real Kestrel
    // CoverServer with explicit TLS 1.2 compatibility and drives it with real OS TLS 1.2. Linux, macOS and
    // Windows 11+ run the TLS 1.3-only production configuration with the portable TLS 1.3 client.
    public static readonly bool NativeTls13Available = !OperatingSystem.IsWindows() || Environment.OSVersion.Version.Build >= 22000;

    private RealCoverTlsFixture(CoverServer server, byte[] leafRaw, X509Certificate2 rootCertificate, bool isTls12Fallback)
    {
        Server = server;
        LeafRaw = leafRaw;
        RootCertificate = rootCertificate;
        IsTls12Fallback = isTls12Fallback;
    }

    public CoverServer Server { get; }
    public byte[] LeafRaw { get; }
    public X509Certificate2 RootCertificate { get; }
    public bool IsTls12Fallback { get; }
    public Version ExpectedTlsVersion => IsTls12Fallback ? new Version(1, 2) : new Version(1, 3);
    public int Port => Server.BoundPort;

    public static async Task<RealCoverTlsFixture> StartAsync(bool tls13Only = false)
    {
        bool fallback = !tls13Only && !NativeTls13Available;
        var pki = CreatePki();
        X509Certificate2 root = X509CertificateLoader.LoadCertificate(pki.RootRaw);
        var source = new EphemeralPfxCertificateSource(pki.Pfx, pki.RootRaw);
        var server = new CoverServer(new CoverServerOptions
        {
            Mode = CoverSiteMode.Welcome,
            ListenAddress = IPAddress.Loopback,
            ListenPort = 0,
            EnableHttp1 = true,
            EnableHttp2 = true,
            EnableHttp3 = false,
            TlsProtocols = fallback ? SslProtocols.Tls12 | SslProtocols.Tls13 : SslProtocols.Tls13,
            Certificates = new CoverCertificateOptions
            {
                Source = source,
                Domains = [Host, "localhost"],
            },
        });
        try
        {
            await server.StartAsync();
            return new RealCoverTlsFixture(server, pki.LeafRaw, root, fallback);
        }
        catch
        {
            root.Dispose();
            await server.DisposeAsync();
            throw;
        }
    }

    public bool ValidateSsl(System.Security.Cryptography.X509Certificates.X509Certificate? certificate, SslPolicyErrors errors, string targetHost, TlsObservation observation)
    {
        if (certificate is null)
        {
            observation.Errors = errors;
            return false;
        }
        observation.LeafRaw = certificate.GetRawCertData();
        observation.Errors = errors;
        observation.NameMismatch = (errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0;
        using X509Certificate2 leaf = X509CertificateLoader.LoadCertificate(observation.LeafRaw);
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(RootCertificate);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        observation.ChainBuilt = chain.Build(leaf);
        bool acceptedHost = string.Equals(targetHost, Host, StringComparison.OrdinalIgnoreCase)
            || string.Equals(targetHost, "localhost", StringComparison.OrdinalIgnoreCase);
        return observation.ChainBuilt && acceptedHost && !observation.NameMismatch;
    }

    private static (byte[] Pfx, byte[] LeafRaw, byte[] RootRaw) CreatePki()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using RSA rootKey = RSA.Create(2048);
        var rootRequest = new CertificateRequest(new X500DistinguishedName("CN=Lingran E2E Cover Root " + Guid.NewGuid().ToString("N")),
            rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        using X509Certificate2 root = rootRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));

        using RSA leafKey = RSA.Create(2048);
        var leafRequest = new CertificateRequest(new X500DistinguishedName("CN=" + Host), leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(Host);
        san.AddDnsName("localhost");
        san.AddIpAddress(IPAddress.Loopback);
        leafRequest.CertificateExtensions.Add(san.Build());
        byte[] serial = new byte[12];
        RandomNumberGenerator.Fill(serial);
        serial[0] &= 0x7F;
        if (serial.All(value => value == 0)) serial[^1] = 1;
        using X509Certificate2 publicLeaf = leafRequest.Create(root, now.AddHours(-1), now.AddDays(7), serial);
        using X509Certificate2 leafWithKey = publicLeaf.CopyWithPrivateKey(leafKey);
        byte[] pfx = leafWithKey.Export(X509ContentType.Pkcs12) ?? throw new InvalidOperationException("PFX export failed.");
        return (pfx, leafWithKey.RawData, root.RawData);
    }

    public async ValueTask DisposeAsync()
    {
        await Server.DisposeAsync();
        RootCertificate.Dispose();
    }

    private sealed class EphemeralPfxCertificateSource(byte[] pfx, byte[] rootRaw) : ICertificateSource
    {
        public string Name => "e2e-ephemeral-ca";
        public CertificateSourceKind Kind => CertificateSourceKind.Other;

        public ValueTask<CertificateLoadResult> LoadAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            X509KeyStorageFlags flags = X509KeyStorageFlags.Exportable |
                (OperatingSystem.IsWindows() ? X509KeyStorageFlags.UserKeySet : X509KeyStorageFlags.EphemeralKeySet);
            X509Certificate2 leaf = X509CertificateLoader.LoadPkcs12(pfx, null, flags);
            X509Certificate2 root = X509CertificateLoader.LoadCertificate(rootRaw);
            return ValueTask.FromResult(CertificateLoadResult.Success(leaf, new X509Certificate2Collection { root }));
        }

        public async IAsyncEnumerable<CertificateReloadSignal> WatchAsync([System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken)
        {
            await Task.CompletedTask.ConfigureAwait(false);
            yield break;
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}

internal sealed class RealCoverFlow : IAsyncDisposable
{
    private readonly FastTcpAppearanceServer _server;
    private readonly Channel<byte[]> _serverPackets = Channel.CreateUnbounded<byte[]>();
    private readonly Channel<byte[]> _received = Channel.CreateUnbounded<byte[]>();
    private readonly CancellationTokenSource _lifetime = new();
    private readonly object _stateGate = new();
    private readonly AppearanceTcpStream _stream;
    private readonly ushort _clientPort;
    private readonly int _maxWriteSegment;
    private Task _receiveTask = Task.CompletedTask;
    private uint _clientNext;
    private uint _serverNext;
    private byte[]? _readChunk;
    private int _readOffset;
    private Exception? _failure;
    private bool _finSent;
    private int _disposed;
    private long _segmentsWritten;

    private RealCoverFlow(FastTcpAppearanceServerOptions serverOptions, ushort clientPort, int maxWriteSegment)
    {
        _clientPort = clientPort;
        ClientEndPoint = new IPEndPoint(IPAddress.Parse("10.77.0.1"), clientPort);
        ServerEndPoint = serverOptions.ListenEndPoint;
        _maxWriteSegment = maxWriteSegment;
        _server = new FastTcpAppearanceServer(serverOptions, packet => _serverPackets.Writer.TryWrite(packet));
        _stream = new AppearanceTcpStream(this);
    }

    public static RealCoverFlow Create(IFastTcpCoverBackend backend, byte[] admissionKey, ushort clientPort = 46000, int maxWriteSegment = 1400,
        FastTcpBootstrapTokenAuthority? bootstrapTokens = null)
    {
        FastTcpAppearanceServerOptions options = FastTcpAppearancePublicProfile.CreateServerOptions(
            new IPEndPoint(IPAddress.Parse("10.77.0.2"), 18443), admissionKey, backend,
            osTemplate: FastTcpAppearanceOsTemplate.Linux, bootstrapTokens: bootstrapTokens);
        return new RealCoverFlow(options, clientPort, maxWriteSegment);
    }

    public Stream Stream => _stream;
    public FastTcpAppearanceServer ServerStats => _server;
    public IPEndPoint ClientEndPoint { get; }
    public IPEndPoint ServerEndPoint { get; }
    public uint ClientInitialSequence { get; private set; }
    public uint ServerInitialSequence { get; private set; }
    public long SegmentsWritten => Interlocked.Read(ref _segmentsWritten);
    public (uint Sequence, uint Acknowledgment) ClientSequenceSnapshot { get { lock (_stateGate) return (_clientNext, _serverNext); } }

    public void InjectRaw(byte[] packet) => _server.ProcessIncomingPacket(packet);

    public async Task ConnectAsync(CancellationToken cancellationToken = default)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        uint clientIsn = 0x5A000000u + (uint)RandomNumberGenerator.GetInt32(1, 1_000_000);
        byte[] syn = FastTcpAppearanceCodec.BuildPacket(ClientEndPoint, ServerEndPoint, clientIsn, 0,
            FastTcpFlags.Syn, default, FastTcpAppearanceCodec.DefaultWindow, FastTcpAppearanceCodec.BuildSynOptions());
        _server.ProcessIncomingPacket(syn);
        byte[] synAckRaw = await _serverPackets.Reader.ReadAsync(timeout.Token);
        Assert.True(FastTcpAppearanceCodec.TryParse(synAckRaw, out FastTcpPacket synAck, out _));
        Assert.Equal(FastTcpFlags.Syn | FastTcpFlags.Ack, synAck.Flags);
        Assert.Equal(unchecked(clientIsn + 1), synAck.AcknowledgmentNumber);
        _clientNext = unchecked(clientIsn + 1);
        _serverNext = unchecked(synAck.SequenceNumber + 1);
        ClientInitialSequence = clientIsn;
        ServerInitialSequence = synAck.SequenceNumber;
        SendAck();
        _receiveTask = Task.Run(ReceiveLoopAsync);
    }

    public async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            cancellationToken.ThrowIfCancellationRequested();
            int length = Math.Min(_maxWriteSegment, buffer.Length - offset);
            byte[] payload = buffer.Slice(offset, length).ToArray();
            lock (_stateGate)
            {
                byte[] packet = FastTcpAppearanceCodec.BuildData(ClientEndPoint, ServerEndPoint, _clientNext, _serverNext, payload);
                _clientNext = unchecked(_clientNext + (uint)payload.Length);
                _server.ProcessIncomingPacket(packet);
            }
            Interlocked.Increment(ref _segmentsWritten);
            offset += length;
        }
        await Task.CompletedTask.ConfigureAwait(false);
    }

    public async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (buffer.Length == 0) return 0;
        if (_readChunk is not null && _readOffset < _readChunk.Length)
        {
            int n = Math.Min(buffer.Length, _readChunk.Length - _readOffset);
            _readChunk.AsSpan(_readOffset, n).CopyTo(buffer.Span);
            _readOffset += n;
            if (_readOffset >= _readChunk.Length) { _readChunk = null; _readOffset = 0; }
            return n;
        }
        while (true)
        {
            if (_failure is not null) throw new IOException("pseudo-TCP flow failed", _failure);
            bool available;
            try { available = await _received.Reader.WaitToReadAsync(cancellationToken); }
            catch (ChannelClosedException) { available = false; }
            if (!available)
            {
                if (_failure is not null) throw new IOException("pseudo-TCP flow failed", _failure);
                return 0;
            }
            if (!_received.Reader.TryRead(out byte[]? chunk) || chunk is null) continue;
            _readChunk = chunk;
            _readOffset = 0;
            int n = Math.Min(buffer.Length, chunk.Length);
            chunk.AsSpan(0, n).CopyTo(buffer.Span);
            _readOffset = n;
            if (_readOffset >= chunk.Length) { _readChunk = null; _readOffset = 0; }
            return n;
        }
    }

    private async Task ReceiveLoopAsync()
    {
        try
        {
            await foreach (byte[] raw in _serverPackets.Reader.ReadAllAsync(_lifetime.Token))
            {
                if (!FastTcpAppearanceCodec.TryParse(raw, out FastTcpPacket packet, out _)) continue;
                if (packet.HasFlag(FastTcpFlags.Rst))
                {
                    _failure = new IOException("peer sent RST");
                    _received.Writer.TryComplete();
                    return;
                }
                bool advanced = false;
                if (packet.HasFlag(FastTcpFlags.Ack) && packet.Payload.Length > 0)
                {
                    lock (_stateGate)
                    {
                        if (packet.SequenceNumber == _serverNext)
                        {
                            _serverNext = unchecked(_serverNext + (uint)packet.Payload.Length);
                            advanced = true;
                        }
                    }
                    if (advanced) _received.Writer.TryWrite(packet.Payload.ToArray());
                    SendAck();
                }
                if (packet.HasFlag(FastTcpFlags.Fin))
                {
                    lock (_stateGate)
                    {
                        if (packet.SequenceNumber == _serverNext) _serverNext = unchecked(_serverNext + 1);
                    }
                    SendAck();
                    _received.Writer.TryComplete();
                    return;
                }
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception exception)
        {
            _failure ??= exception;
            _received.Writer.TryComplete();
        }
    }

    private void SendAck()
    {
        lock (_stateGate)
        {
            if (_serverNext == 0 || _disposed != 0) return;
            byte[] ack = FastTcpAppearanceCodec.BuildPacket(ClientEndPoint, ServerEndPoint, _clientNext, _serverNext,
                FastTcpFlags.Ack, default, FastTcpAppearanceCodec.DefaultWindow);
            _server.ProcessIncomingPacket(ack);
        }
    }

    private void SendFin()
    {
        lock (_stateGate)
        {
            if (_finSent || _serverNext == 0) return;
            _finSent = true;
            byte[] fin = FastTcpAppearanceCodec.BuildPacket(ClientEndPoint, ServerEndPoint, _clientNext, _serverNext,
                FastTcpFlags.Fin | FastTcpFlags.Ack, default, FastTcpAppearanceCodec.DefaultWindow);
            _server.ProcessIncomingPacket(fin);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed != 0) return;
        try { SendFin(); } catch { }
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        try { _lifetime.Cancel(); } catch (ObjectDisposedException) { }
        try { await _receiveTask.WaitAsync(TimeSpan.FromSeconds(1)); } catch (Exception) { }
        await _server.DisposeAsync();
        _received.Writer.TryComplete();
        _lifetime.Dispose();
    }

    private sealed class AppearanceTcpStream(RealCoverFlow flow) : Stream
    {
        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
        public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            => ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            => flow.ReadAsync(buffer, cancellationToken);
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            => WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
            => flow.WriteAsync(buffer, cancellationToken);
        protected override void Dispose(bool disposing)
        {
            if (disposing) flow.DisposeAsync().AsTask().GetAwaiter().GetResult();
            base.Dispose(disposing);
        }
        public override ValueTask DisposeAsync() => flow.DisposeAsync();
    }
}
