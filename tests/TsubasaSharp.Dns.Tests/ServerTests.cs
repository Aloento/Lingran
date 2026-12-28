using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.Dns.Tests;

public sealed class ServerTests
{
    [Fact]
    public async Task Server_DefaultsToUdpOnlyAndAnswersLoopbackQueries()
    {
        FakeUpstream upstream = FakeUpstream.AnswerA("203.0.113.20");
        var pool = new DnsPool("remote", upstream);
        var router = new DnsRouter([pool], new DnsRouterOptions("remote"));
        await using var server = new DnsServer(router);
        Assert.True(server.Options.EnableUdp);
        Assert.False(server.Options.EnableTcp);
        Assert.Null(server.UdpEndPoint);
        Assert.Null(server.TcpEndPoint);
        Assert.False(server.IsRunning);
        Assert.Null(server.BackgroundError);

        await server.StartAsync();
        Assert.True(server.IsRunning);
        Assert.NotNull(server.UdpEndPoint);
        Assert.Null(server.TcpEndPoint);
        Assert.Equal(IPAddress.Loopback, server.UdpEndPoint.Address);
        Assert.True(server.UdpEndPoint.Port > 0);
        await Assert.ThrowsAsync<InvalidOperationException>(() => server.StartAsync());

        (DnsMessage response, byte[] wire) = await UdpQueryAsync(server, TestDns.Query("loopback.example.test", id: 0x8101));
        Assert.True(wire.Length <= 512);
        Assert.Equal(0x8101, response.Id);
        Assert.True(response.IsResponse);
        Assert.Equal(DnsRcode.NoError, response.Rcode);
        Assert.True(Assert.Single(response.Questions).Matches(DnsQuestionFor("loopback.example.test")));
        Assert.Equal(IPAddress.Parse("203.0.113.20"), AnswerAddress(response));
        Assert.Equal(1, upstream.Calls);
        Assert.Null(server.BackgroundError);
        await server.StopAsync();
        Assert.False(server.IsRunning);
        await server.StopAsync();
        Assert.False(server.IsRunning);
        await Assert.ThrowsAsync<InvalidOperationException>(() => server.StartAsync());
    }

    [Fact]
    public async Task Server_TcpIsExplicitOnlyAndSupportsMultipleFramedQueriesPerConnection()
    {
        var resolver = new DelegateResolver(static (query, _) =>
            ValueTask.FromResult<DnsMessage?>(TestDns.AnswerA(query, "203.0.113.30")));
        await using var server = new DnsServer(resolver, new DnsServerOptions
        {
            ListenAddress = IPAddress.Loopback,
            EnableUdp = false,
            EnableTcp = true,
            Port = 0,
        });
        await server.StartAsync();
        Assert.Null(server.UdpEndPoint);
        Assert.NotNull(server.TcpEndPoint);
        Assert.True(server.TcpEndPoint.Port > 0);
        Assert.Equal(IPAddress.Loopback, server.TcpEndPoint.Address);

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var client = new TcpClient(AddressFamily.InterNetwork);
        await client.ConnectAsync(IPAddress.Loopback, server.TcpEndPoint.Port, timeout.Token);
        NetworkStream stream = client.GetStream();
        DnsQuestion firstQuestion = DnsQuestionFor("one.example.test");
        DnsQuestion secondQuestion = DnsQuestionFor("two.example.test");
        (DnsMessage first, byte[] firstWire) = await TcpQueryAsync(stream, TestDns.Query("one.example.test", id: 0x8201), timeout.Token);
        (DnsMessage second, byte[] secondWire) = await TcpQueryAsync(stream, TestDns.Query("two.example.test", id: 0x8202), timeout.Token);
        Assert.Equal(0x8201, first.Id);
        Assert.Equal(0x8202, second.Id);
        Assert.True(first.IsResponse);
        Assert.True(second.IsResponse);
        Assert.False(first.Truncated);
        Assert.False(second.Truncated);
        Assert.True(Assert.Single(first.Questions).Matches(firstQuestion));
        Assert.True(Assert.Single(second.Questions).Matches(secondQuestion));
        Assert.Equal(IPAddress.Parse("203.0.113.30"), AnswerAddress(first));
        Assert.Equal(IPAddress.Parse("203.0.113.30"), AnswerAddress(second));
        Assert.True(firstWire.Length > 12);
        Assert.True(secondWire.Length > 12);
        Assert.Equal(2, resolver.Calls);
        Assert.Null(server.BackgroundError);
    }

    [Fact]
    public async Task Server_TruncatesUdpResponsesToClientEdnsAndConfiguredCap()
    {
        var resolver = new DelegateResolver(static (query, _) =>
            ValueTask.FromResult<DnsMessage?>(LargeAnswer(query)));
        await using var server = new DnsServer(resolver, new DnsServerOptions
        {
            ListenAddress = IPAddress.Loopback,
            MaxUdpResponseBytes = 4096,
        });
        await server.StartAsync();
        DnsMessage plainQuery = TestDns.Query("large.example.test", id: 0x8301);
        Assert.Null(plainQuery.Edns);
        (DnsMessage plainResponse, byte[] plainWire) = await UdpQueryAsync(server, plainQuery);
        Assert.True(plainWire.Length <= 512);
        Assert.True(plainResponse.Truncated);
        Assert.Equal(0x8301, plainResponse.Id);
        Assert.Equal(DnsRcode.NoError, plainResponse.Rcode);
        Assert.Empty(plainResponse.Answers);
        Assert.Empty(plainResponse.Authority);
        Assert.Empty(plainResponse.Additional);
        Assert.Null(plainResponse.Edns);
        Assert.True(plainResponse.RecursionAvailable);

        DnsMessage ednsQuery = TestDns.Query("large.example.test", id: 0x8302,
            edns: new DnsEdns(udpPayloadSize: 4096, dnssecOk: true));
        (DnsMessage ednsResponse, byte[] ednsWire) = await UdpQueryAsync(server, ednsQuery);
        Assert.True(ednsWire.Length > 512);
        Assert.True(ednsWire.Length <= 4096);
        Assert.False(ednsResponse.Truncated);
        Assert.Equal(0x8302, ednsResponse.Id);
        Assert.Equal(60, ednsResponse.Answers.Count);
        Assert.NotNull(ednsResponse.Edns);
        Assert.True(ednsResponse.Edns.DnssecOk);
        Assert.Equal(0, resolver.Calls - 2);

        await using var capped = new DnsServer(resolver, new DnsServerOptions
        {
            ListenAddress = IPAddress.Loopback,
            MaxUdpResponseBytes = 600,
        });
        await capped.StartAsync();
        DnsMessage cappedQuery = TestDns.Query("large.example.test", id: 0x8303,
            edns: new DnsEdns(udpPayloadSize: 60000));
        (DnsMessage cappedResponse, byte[] cappedWire) = await UdpQueryAsync(capped, cappedQuery);
        Assert.True(cappedWire.Length <= 600);
        Assert.True(cappedResponse.Truncated);
        Assert.Empty(cappedResponse.Answers);
        Assert.NotNull(cappedResponse.Edns);
        Assert.Equal((ushort)600, cappedResponse.Edns.UdpPayloadSize);
        Assert.Equal(0, resolver.Calls - 3);
        Assert.Null(server.BackgroundError);
        Assert.Null(capped.BackgroundError);
    }

    [Fact]
    public async Task Server_MapsResolverFailureToServerFailureAndDropsDisallowedClients()
    {
        var failing = new DelegateResolver(static (_, _) =>
            ValueTask.FromException<DnsMessage?>(new InvalidOperationException("Synthetic resolver failure.")));
        await using var server = new DnsServer(failing);
        await server.StartAsync();
        DnsMessage query = TestDns.Query("failure.example.test", id: 0x8401);
        (DnsMessage response, _) = await UdpQueryAsync(server, query);
        Assert.Equal(0x8401, response.Id);
        Assert.True(response.IsResponse);
        Assert.Equal(DnsRcode.ServerFailure, response.Rcode);
        Assert.True(Assert.Single(response.Questions).Matches(query.Questions[0]));
        Assert.Equal(1, failing.Calls);
        Assert.Null(server.BackgroundError);

        var deniedResolver = new DelegateResolver(static (q, _) => ValueTask.FromResult<DnsMessage?>(TestDns.AnswerA(q, "203.0.113.40")));
        await using var denied = new DnsServer(deniedResolver, new DnsServerOptions
        {
            ListenAddress = IPAddress.Loopback,
            AllowedClients = [],
        });
        await denied.StartAsync();
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        byte[] wire = DnsWireCodec.Encode(TestDns.Query("denied.example.test", id: 0x8402));
        using var timeout = new CancellationTokenSource(TimeSpan.FromMilliseconds(300));
        await udp.SendAsync(wire.AsMemory(), denied.UdpEndPoint!, timeout.Token);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await udp.ReceiveAsync(timeout.Token));
        Assert.Equal(0, deniedResolver.Calls);
        Assert.Null(denied.BackgroundError);
    }

    [Fact]
    public async Task Server_UdpPolicyRegexTimeoutReturnsServerFailureWithoutUpstreamQuery()
    {
        FakeUpstream upstream = FakeUpstream.AnswerA("203.0.113.66");
        var pool = new DnsPool("default", upstream);
        var configuration = new DnsRoutingConfiguration(
            routes: [new DnsPoolRouteRule(DnsDomainMatchKind.Regex, TimeoutRegexTestFactory.Pattern, "default")],
            blocks: [new DnsBlockRule(DnsDomainMatchKind.Regex, TimeoutRegexTestFactory.Pattern, DnsRcode.NameError)]);
        var router = new DnsRouter(
            [pool],
            new DnsRouterOptions("default"),
            configuration,
            TimeoutRegexTestFactory.Create);
        await using var server = new DnsServer(router, new DnsServerOptions { EnableTcp = true });
        await server.StartAsync();

        DnsMessage query = TestDns.Query(TimeoutRegexTestFactory.Name, id: 0x8501);
        (DnsMessage response, _) = await UdpQueryAsync(server, query);
        Assert.True(response.IsResponse);
        Assert.Equal(0x8501, response.Id);
        Assert.Equal(DnsRcode.ServerFailure, response.Rcode);
        Assert.Empty(response.Answers);
        Assert.True(Assert.Single(response.Questions).Matches(query.Questions[0]));
        Assert.Equal(0, upstream.Calls);
        Assert.Equal(0, pool.GetHealth().TotalRequests);

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var tcp = new TcpClient(AddressFamily.InterNetwork);
        await tcp.ConnectAsync(IPAddress.Loopback, server.TcpEndPoint!.Port, timeout.Token);
        DnsMessage tcpQuery = TestDns.Query(TimeoutRegexTestFactory.Name, id: 0x8502);
        (DnsMessage tcpResponse, _) = await TcpQueryAsync(tcp.GetStream(), tcpQuery, timeout.Token);
        Assert.True(tcpResponse.IsResponse);
        Assert.Equal(0x8502, tcpResponse.Id);
        Assert.Equal(DnsRcode.ServerFailure, tcpResponse.Rcode);
        Assert.Empty(tcpResponse.Answers);
        Assert.True(Assert.Single(tcpResponse.Questions).Matches(tcpQuery.Questions[0]));
        Assert.Equal(0, upstream.Calls);
        Assert.Equal(0, pool.GetHealth().TotalRequests);
        Assert.Null(server.BackgroundError);
    }

    private static DnsQuestion DnsQuestionFor(string name) => new(DnsName.Parse(name), DnsRecordType.A, DnsClass.IN);

    [Fact]
    public async Task Server_RepeatedEphemeralDualListeners_ShareOneAvailablePort()
    {
        var servers = new List<DnsServer>();
        try
        {
            for (int index = 0; index < 32; index++)
            {
                var resolver = new DelegateResolver(static (q, _) =>
                    ValueTask.FromResult<DnsMessage?>(TestDns.AnswerA(q, "203.0.113.41")));
                var server = new DnsServer(resolver, new DnsServerOptions
                {
                    EnableTcp = true,
                    Port = 0,
                });
                servers.Add(server);
                await server.StartAsync();
                Assert.True(server.IsRunning);
                Assert.NotNull(server.UdpEndPoint);
                Assert.NotNull(server.TcpEndPoint);
                Assert.Equal(server.UdpEndPoint.Port, server.TcpEndPoint.Port);
            }
        }
        finally
        {
            foreach (DnsServer server in servers)
            {
                await server.DisposeAsync();
            }
        }
    }

    private static DnsMessage LargeAnswer(DnsMessage query)
    {
        DnsMessage response = TestDns.Reply(query);
        for (int i = 0; i < 60; i++)
        {
            response.Answers.Add(DnsRecord.CreateA(query.Questions[0].Name, IPAddress.Parse($"203.0.113.{i + 1}"), 60));
        }

        return response;
    }

    private static IPAddress AnswerAddress(DnsMessage response)
    {
        DnsRecord record = Assert.Single(response.Answers);
        Assert.True(record.TryGetAddress(out IPAddress? address));
        Assert.NotNull(address);
        return address;
    }

    private static async Task<(DnsMessage Response, byte[] Wire)> UdpQueryAsync(DnsServer server, DnsMessage query)
    {
        IPEndPoint endPoint = server.UdpEndPoint ?? throw new InvalidOperationException("UDP listener is not bound.");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        byte[] wire = DnsWireCodec.Encode(query);
        await client.SendAsync(wire.AsMemory(), endPoint, timeout.Token);
        UdpReceiveResult received = await client.ReceiveAsync(timeout.Token);
        return (DnsWireCodec.Decode(received.Buffer), received.Buffer);
    }

    private static async Task<(DnsMessage Response, byte[] Wire)> TcpQueryAsync(Stream stream, DnsMessage query, CancellationToken cancellationToken)
    {
        byte[] wire = DnsWireCodec.Encode(query);
        byte[] frame = new byte[2 + wire.Length];
        BinaryPrimitives.WriteUInt16BigEndian(frame, (ushort)wire.Length);
        Buffer.BlockCopy(wire, 0, frame, 2, wire.Length);
        await stream.WriteAsync(frame.AsMemory(), cancellationToken);
        await stream.FlushAsync(cancellationToken);
        byte[] lengthBytes = new byte[2];
        await stream.ReadExactlyAsync(lengthBytes.AsMemory(), cancellationToken);
        int length = BinaryPrimitives.ReadUInt16BigEndian(lengthBytes);
        Assert.InRange(length, 12, ushort.MaxValue);
        byte[] responseWire = new byte[length];
        await stream.ReadExactlyAsync(responseWire.AsMemory(), cancellationToken);
        return (DnsWireCodec.Decode(responseWire), responseWire);
    }

    private sealed class DelegateResolver(Func<DnsMessage, CancellationToken, ValueTask<DnsMessage?>> handler) : IDnsResolver
    {
        private int _calls;

        public int Calls => Volatile.Read(ref _calls);

        public ValueTask<DnsMessage?> ResolveAsync(DnsMessage query, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _calls);
            return handler(query, cancellationToken);
        }
    }
}
