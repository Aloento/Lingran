using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Channels;
using Lingran.Auth;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.FastTcp.Appearance;
using Lingran.FastTcp.Datagram;
using Lingran.FastTcp.Raw;
using Lingran.StreamCore;
using Lingran.StreamCore.Client;
using Lingran.StreamCore.Security;

namespace Lingran.ClientHost.Tests;

public sealed class FastTcpRawExitSessionDatagramTests
{
    private static readonly IPEndPoint ServerEndPoint = new(IPAddress.Parse("10.77.0.2"), 18443);
    private static readonly IPAddress ClientAddress = IPAddress.Parse("10.77.0.1");

    private sealed class IssueBootstrapHandler(FastTcpBootstrapTokenAuthority authority, int targetPort) : HttpMessageHandler
    {
        public int Requests;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref Requests);
            FastTcpBootstrapTokenIssueResult issued = authority.Issue(ClientAddress, targetPort);
            string json = $"{{\"token\":\"{issued.Ticket!.Token}\",\"expiresAt\":\"{issued.Ticket.ExpiresAt:O}\",\"targetPort\":{targetPort}}}";
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                RequestMessage = request,
                Content = new StringContent(json, Encoding.UTF8, "application/json"),
            };
            return Task.FromResult(response);
        }
    }

    private sealed class HoldingCoverBackend : IFastTcpCoverBackend
    {
        public ValueTask<IFastTcpCoverConnection> ConnectAsync(FastTcpCoverConnectRequest request, CancellationToken cancellationToken = default)
            => ValueTask.FromResult<IFastTcpCoverConnection>(new HoldingConnection());

        private sealed class HoldingConnection : IFastTcpCoverConnection
        {
            public ValueTask SendAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) => ValueTask.CompletedTask;
            public async ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                try { await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false); } catch (OperationCanceledException) { }
                return 0;
            }
            public ValueTask CompleteSendingAsync(CancellationToken cancellationToken = default) => ValueTask.CompletedTask;
            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }

    private sealed class PortPolicyAuthorizer : IUdpExitAuthorizer
    {
        public ValueTask<bool> AuthorizeAsync(UdpExitAuthorizationContext context, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(context.Request.DestinationPort != 9);
    }

    private sealed class AllowAllIcmpAuthorizer : IIcmpExitAuthorizer
    {
        public ValueTask<bool> AuthorizeAsync(IcmpExitAuthorizationContext context, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(true);
    }

    private sealed class EchoUdpConnection : IUdpExitConnection
    {
        private readonly Channel<byte[]> _toClient = Channel.CreateUnbounded<byte[]>();
        public int Sent;
        public int Disposed;
        public EndPoint LocalEndPoint { get; } = new IPEndPoint(IPAddress.Loopback, 45000);

        public ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default)
        {
            byte[] copy = datagram.ToArray();
            Interlocked.Increment(ref Sent);
            _toClient.Writer.TryWrite(copy);
            return ValueTask.CompletedTask;
        }

        public async ValueTask<UdpExitReceiveResult> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            byte[] payload;
            try { payload = await _toClient.Reader.ReadAsync(cancellationToken).ConfigureAwait(false); }
            catch (ChannelClosedException) { throw new OperationCanceledException("closed"); }
            if (payload.Length > buffer.Length) return new UdpExitReceiveResult(0, true);
            payload.CopyTo(buffer);
            return new UdpExitReceiveResult(payload.Length, false);
        }

        public ValueTask DisposeAsync()
        {
            Interlocked.Exchange(ref Disposed, 1);
            _toClient.Writer.TryComplete();
            return ValueTask.CompletedTask;
        }
    }

    private sealed class EchoUdpConnector : IUdpExitConnector
    {
        public int ConnectCount;
        public EchoUdpConnection? Last;

        public ValueTask<IUdpExitConnection> ConnectAsync(UdpExitRequest request, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref ConnectCount);
            Last = new EchoUdpConnection();
            return ValueTask.FromResult<IUdpExitConnection>(Last);
        }
    }

    private sealed class EchoIcmpConnector : IIcmpExitConnector
    {
        public int ConnectCount;
        public int EchoCount;
        public int Disposed;

        public ValueTask<IIcmpExitConnection> ConnectAsync(IcmpExitRequest request, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref ConnectCount);
            return ValueTask.FromResult<IIcmpExitConnection>(new Connection(this));
        }

        private sealed class Connection(EchoIcmpConnector owner) : IIcmpExitConnection
        {
            public ValueTask<IcmpEchoReply> EchoAsync(ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
            {
                Interlocked.Increment(ref owner.EchoCount);
                return ValueTask.FromResult(new IcmpEchoReply(true, payload.ToArray()));
            }

            public ValueTask DisposeAsync()
            {
                Interlocked.Increment(ref owner.Disposed);
                return ValueTask.CompletedTask;
            }
        }
    }

    private static (X509Certificate2 Root, X509Certificate2 Leaf) CreatePki()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootRequest = new CertificateRequest("CN=Lingran Raw Datagram Test Root", rootKey, HashAlgorithmName.SHA256);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
        rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
        using X509Certificate2 rootWithKey = rootRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        X509Certificate2 root = X509CertificateLoader.LoadCertificate(rootWithKey.Export(X509ContentType.Cert));
        using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafRequest = new CertificateRequest("CN=localhost", leafKey, HashAlgorithmName.SHA256);
        leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        leafRequest.CertificateExtensions.Add(san.Build());
        leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(StreamCoreTlsProtocol.ServerAuthOid) }, false));
        leafRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(leafRequest.PublicKey, false));
        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        using X509Certificate2 issuedLeaf = leafRequest.Create(rootWithKey, now.AddMinutes(-5), now.AddDays(1), serial);
        using X509Certificate2 leafWithKey = issuedLeaf.CopyWithPrivateKey(leafKey);
        byte[] pfx = leafWithKey.Export(X509ContentType.Pkcs12);
        X509Certificate2 leaf = X509CertificateLoader.LoadPkcs12(pfx, password: null, X509KeyStorageFlags.Exportable);
        return (root, leaf);
    }

    private static async Task WaitUntilAsync(Func<bool> condition, string because, int timeoutMs = 5000)
    {
        DateTime deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (!condition())
        {
            if (DateTime.UtcNow >= deadline) throw new TimeoutException("Condition was not met: " + because);
            await Task.Delay(10).ConfigureAwait(false);
        }
    }

    [Fact]
    public async Task RawExitSession_NativeUdpAndIcmp_ShareOneBootstrapAppearanceSessionWithoutTcpTlsAdmission()
    {
        (X509Certificate2 root, X509Certificate2 leaf) = CreatePki();
        using var rootHolder = root;
        using var leafHolder = leaf;
        byte[] admissionKey = RandomNumberGenerator.GetBytes(32);
        var authority = new FastTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32));
        FastTcpAppearanceServerOptions serverAppearance = FastTcpAppearancePublicProfile.CreateServerOptions(
            ServerEndPoint, admissionKey, new HoldingCoverBackend(), FastTcpAppearanceOsTemplate.Linux, bootstrapTokens: authority);
        ProtocolConfig BuildProtocol(int symbolBytes) => new()
        {
            K = 64, SymbolBytes = symbolBytes, MtuBytes = 1500,
        };
        ProtocolConfig serverProtocol = serverAppearance.CreateSessionProtocolConfig(BuildProtocol);
        var network = new InMemoryFastTcpPacketNetwork();
        await using var listener = new FastTcpRawListener(network.CreateDevice(ServerEndPoint.Address), serverAppearance,
            protocolConfig: serverProtocol);
        var udpConnector = new EchoUdpConnector();
        var icmpConnector = new EchoIcmpConnector();
        await using var datagramServer = new FastTcpDatagramServer(serverAppearance, new FastTcpDatagramServerOptions
        {
            UdpAuthorizer = new PortPolicyAuthorizer(),
            UdpConnector = udpConnector,
            IcmpAuthorizer = new AllowAllIcmpAuthorizer(),
            IcmpConnector = icmpConnector,
            IdleTimeout = TimeSpan.FromMilliseconds(400),
        });
        listener.Server.NativeDatagramHandler = datagramServer.Accept;
        var handler = new IssueBootstrapHandler(authority, ServerEndPoint.Port);
        var bootstrapOptions = new ClientHostFastTcpBootstrapOptions
        {
            CoverBaseUri = new Uri("https://cover.test/"),
            BearerToken = "unused-bearer-for-bootstrap-handler",
            TargetPort = ServerEndPoint.Port,
            HttpHandler = handler,
            LocalAddress = ClientAddress,
            ServerEndPoint = ServerEndPoint,
            AdmissionKey = admissionKey,
        };
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        ClientHostFastTcpBootstrapContext context = await ClientHostFastTcpBootstrap.AcquireAsync(bootstrapOptions, cts.Token);
        Assert.Equal(1, authority.OutstandingTokenCount);
        var rawOptions = new FastTcpRawExitOptions
        {
            NodeId = "node-raw",
            ServerName = "localhost",
            TrustRoots = [root],
            Device = new FastTcpRawDeviceOptions { PacketDeviceFactory = () => network.CreateDevice(ClientAddress) },
            TlsBackend = StreamCoreTlsBackend.Portable,
            HandshakeTimeout = TimeSpan.FromSeconds(10),
            AdmissionTimeout = TimeSpan.FromSeconds(10),
            ProtocolConfigFactory = BuildProtocol,
        };
        FastTcpRawExitSession rawExit = new("node-raw", rawOptions);
        try
        {
            await rawExit.ConfigureFastTcpAsync(context, cts.Token);
            await rawExit.StartAsync(cts.Token);
            Assert.Equal(ClientRuntimeState.Connected, rawExit.State);
            Assert.True(rawExit.IsUdpEnabled);
            Assert.True(rawExit.IsIcmpEnabled);
            Assert.Null(rawExit.SharedTunnelSessionForTesting);

            IEntryUdpFlow udp = await rawExit.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Parse("198.51.100.70"), 5353), cts.Token);
            FastTcpDatagramClientSession datagrams = rawExit.DatagramSessionForTesting!;
            Assert.Equal(1413, datagrams.MaxPayloadBytes);
            byte[] probe = Encoding.ASCII.GetBytes("native-fasttcp-udp");
            await udp.SendAsync(probe, cts.Token);
            EntryDatagram? reply = await udp.ReceiveAsync(cts.Token).AsTask().WaitAsync(TimeSpan.FromSeconds(5), cts.Token);
            Assert.NotNull(reply);
            Assert.Equal(probe, reply!.Value.Payload.ToArray());
            byte[] maximum = RandomNumberGenerator.GetBytes(datagrams.MaxPayloadBytes);
            await udp.SendAsync(maximum, cts.Token);
            EntryDatagram? maxReply = await udp.ReceiveAsync(cts.Token).AsTask().WaitAsync(TimeSpan.FromSeconds(5), cts.Token);
            Assert.NotNull(maxReply);
            Assert.Equal(maximum, maxReply!.Value.Payload.ToArray());
            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => udp.SendAsync(new byte[datagrams.MaxPayloadBytes + 1], cts.Token).AsTask());

            IEntryIcmpFlow icmp = await rawExit.OpenIcmpExitAsync(new IcmpExitRequest(IPAddress.Parse("203.0.113.70")), cts.Token);
            byte[] echoProbe = Encoding.ASCII.GetBytes("native-fasttcp-icmp");
            ReadOnlyMemory<byte>? echoReply = await icmp.EchoAsync(echoProbe, cts.Token).AsTask().WaitAsync(TimeSpan.FromSeconds(5), cts.Token);
            Assert.NotNull(echoReply);
            Assert.Equal(echoProbe, echoReply!.Value.ToArray());
            ReadOnlyMemory<byte>? emptyReply = await icmp.EchoAsync(ReadOnlyMemory<byte>.Empty, cts.Token).AsTask().WaitAsync(TimeSpan.FromSeconds(5), cts.Token);
            Assert.NotNull(emptyReply);
            Assert.Empty(emptyReply!.Value.ToArray());

            EntryFlowDispatchException denied = await Assert.ThrowsAsync<EntryFlowDispatchException>(
                () => rawExit.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Parse("198.51.100.71"), 9), cts.Token).AsTask());
            Assert.Equal(EntryFlowFailure.Denied, denied.Failure);
            Assert.Equal(1, udpConnector.ConnectCount);
            Assert.Equal(1, icmpConnector.ConnectCount);
            Assert.True(icmpConnector.EchoCount >= 2);

            // Both associations share one native appearance session; no reliable TunnelCore session, TLS or cover connection was used.
            Assert.Null(rawExit.SharedTunnelSessionForTesting);
            Assert.Equal(1, handler.Requests);
            Assert.Equal(1, authority.RedeemedTokenCount);
            Assert.Same(datagrams, rawExit.DatagramSessionForTesting);
            FastTcpDatagramServerStats stats = datagramServer.GetStats();
            Assert.Equal(1, stats.AcceptedSessions);
            Assert.Equal(1, stats.ActiveSessions);
            Assert.Equal(1, stats.UdpAssociationsOpened);
            Assert.Equal(1, stats.IcmpAssociationsOpened);
            Assert.Equal(2, stats.ActiveAssociations);
            Assert.True(stats.DeniedOpens >= 1);
            Assert.Equal(0, listener.Appearance.CoverResponses);
            Assert.Equal(1, listener.Appearance.AcceptedSessions);

            await udp.DisposeAsync();
            await icmp.DisposeAsync();
            await WaitUntilAsync(() => datagramServer.GetStats().ActiveAssociations == 0, "adapter flows close their associations");
            Assert.True(Volatile.Read(ref udpConnector.Last!.Disposed) == 1);
            Assert.Equal(1, icmpConnector.Disposed);
        }
        finally
        {
            await rawExit.DisposeAsync();
            Assert.False(rawExit.IsUdpEnabled);
            Assert.False(rawExit.IsIcmpEnabled);
        }
        await WaitUntilAsync(() => datagramServer.GetStats().ActiveSessions == 0, "idle datagram session reaped after raw exit disposal");
        Assert.Equal(1, datagramServer.GetStats().AcceptedSessions);
    }

    [Fact]
    public async Task RawExitSession_AdmissionKeyShorterThan32Bytes_FailsClosedForNativeDatagrams()
    {
        (X509Certificate2 root, X509Certificate2 leaf) = CreatePki();
        using var rootHolder = root;
        using var leafHolder = leaf;
        byte[] weakKey = RandomNumberGenerator.GetBytes(16);
        var authority = new FastTcpBootstrapTokenAuthority(RandomNumberGenerator.GetBytes(32));
        FastTcpBootstrapTokenIssueResult ticket = authority.Issue(ClientAddress, ServerEndPoint.Port);
        FastTcpAppearanceClientOptions appearance = FastTcpAppearancePublicProfile.CreateClientOptions(
            ClientAddress, ServerEndPoint, weakKey, FastTcpAppearanceOsTemplate.Linux, bootstrapToken: ticket.Ticket!.Token);
        var context = new ClientHostFastTcpBootstrapContext(
            new FastTcpBootstrapLease(ticket.Ticket.Token, ticket.Ticket.ExpiresAt, ServerEndPoint.Port), appearance);
        var rawOptions = new FastTcpRawExitOptions
        {
            NodeId = "node-raw-weak",
            ServerName = "localhost",
            TrustRoots = [root],
            Device = new FastTcpRawDeviceOptions
            {
                PacketDeviceFactory = () => new InMemoryFastTcpPacketNetwork().CreateDevice(ClientAddress),
            },
        };
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await using FastTcpRawExitSession rawExit = new("node-raw-weak", rawOptions);
        await rawExit.ConfigureFastTcpAsync(context, cts.Token);
        await rawExit.StartAsync(cts.Token);
        Assert.Equal(ClientRuntimeState.Connected, rawExit.State);
        Assert.False(rawExit.IsUdpEnabled);
        Assert.False(rawExit.IsIcmpEnabled);
        EntryFlowDispatchException udp = await Assert.ThrowsAsync<EntryFlowDispatchException>(
            () => rawExit.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Loopback, 1234), cts.Token).AsTask());
        Assert.Equal(EntryFlowFailure.Denied, udp.Failure);
        EntryFlowDispatchException icmp = await Assert.ThrowsAsync<EntryFlowDispatchException>(
            () => rawExit.OpenIcmpExitAsync(new IcmpExitRequest(IPAddress.Loopback), cts.Token).AsTask());
        Assert.Equal(EntryFlowFailure.Denied, icmp.Failure);
        Assert.Null(rawExit.DatagramSessionForTesting);
    }
}
