using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using TsubasaSharp.Dns;
using TsubasaSharp.Entry;
using TsubasaSharp.Exit;
using TsubasaSharp.Policy;
using TsubasaSharp.Session;

namespace TsubasaSharp.ClientHost.Tests;

/// <summary>
/// End-to-end and failure-path coverage for explicit-domain SOCKS5 UDP ASSOCIATE flows.
/// Success tests use a real loopback DNS server through the explicitly injected DnsHost, the real
/// TS1 unreliable-messages flow and UdpExitService. Documentation prefixes are routed by a test
/// policy and only the test connector maps those approved addresses to loopback echoes.
/// </summary>
public sealed class ClientHostDomainUdpTests
{
    private static readonly IPAddress V4DomainAddress = IPAddress.Parse("203.0.113.10");
    private static readonly IPAddress V4NumericAddress = IPAddress.Parse("198.51.100.10");
    private static readonly IPAddress V6DomainAddress = IPAddress.Parse("2001:db8::10");

    private static RealExitTestCarrierFactory CreateMappedFactory()
    {
        var factory = new RealExitTestCarrierFactory();
        factory.UdpConnector.MapRequest = request => new UdpExitRequest(
            request.DestinationAddress.AddressFamily == AddressFamily.InterNetwork
                ? IPAddress.Loopback
                : IPAddress.IPv6Loopback,
            request.DestinationPort);
        return factory;
    }

    private static CompiledPolicySnapshot RouteDocumentationPolicy(params string[] domains)
    {
        PolicyActionDefinition route = PolicyActionDefinition.Route("route-primary");
        var rules = new List<PolicyRuleDefinition>
        {
            DomainPolicy.Rule("route-ipv4-testnet-3", PolicyMatcher.DestinationPrefix("203.0.113.0/24"), route),
            DomainPolicy.Rule("route-ipv4-testnet-2", PolicyMatcher.DestinationPrefix("198.51.100.0/24"), route),
            DomainPolicy.Rule("route-ipv6-documentation", PolicyMatcher.DestinationPrefix("2001:db8::/32"), route),
        };
        for (int index = 0; index < domains.Length; index++)
            rules.Add(DomainPolicy.Rule("route-domain-" + index, PolicyMatcher.DomainExact(domains[index]), route));
        rules.Add(DomainPolicy.Rule("block-unlisted", PolicyMatcher.MatchAll(), PolicyActionDefinition.Block()));
        return DomainPolicy.Compile(rules.ToArray());
    }

    private static ValueTask<DnsMessage?> AnswerAddresses(
        DnsMessage query,
        DnsRecordType type,
        string domain,
        IPAddress[] ipv4,
        IPAddress[] ipv6)
    {
        DnsQuestion question = query.Questions[0];
        if (!question.Name.Equals(DnsName.Parse(domain)))
            return ValueTask.FromResult<DnsMessage?>(DomainDns.Reply(query));
        if (type == DnsRecordType.A && ipv4.Length > 0)
        {
            DnsRecord[] answers = ipv4.Select(address => DomainDns.A(question.Name, address.ToString())).ToArray();
            return ValueTask.FromResult<DnsMessage?>(DomainDns.Reply(query, answers: answers));
        }
        if (type == DnsRecordType.AAAA && ipv6.Length > 0)
        {
            DnsRecord[] answers = ipv6.Select(address => DomainDns.Aaaa(question.Name, address.ToString())).ToArray();
            return ValueTask.FromResult<DnsMessage?>(DomainDns.Reply(query, answers: answers));
        }
        return ValueTask.FromResult<DnsMessage?>(DomainDns.Reply(query));
    }

    private static EntryFlowRequest UdpRequest(RealExitHostBuild build, string domain, int destinationPort)
        => new(
            EntryProtocol.Socks5UdpAssociate,
            EntryTransportProtocol.Udp,
            EntryDestination.FromDomain(domain, destinationPort),
            new IPEndPoint(IPAddress.Loopback, 41000),
            new IPEndPoint(IPAddress.Loopback, build.Port));

    private static async Task<EntryFlowDispatchException> AssertUdpDispatchFailsAsync(
        ClientHost host, EntryFlowRequest request, EntryFlowFailure expected, CancellationToken cancellationToken)
    {
        EntryFlowDispatchException exception = await Assert.ThrowsAsync<EntryFlowDispatchException>(
            async () => { await host.DispatchUdpAsync(request, cancellationToken); });
        Assert.Equal(expected, exception.Failure);
        return exception;
    }

    private static void AssertNoUdpBusinessFlow(RealExitHostBuild build)
    {
        Assert.Equal(0, build.Factory.Authorizer.UdpCalls);
        Assert.Equal(0, build.Factory.UdpConnector.Calls);
        Assert.Equal(0, build.Factory.UdpConnector.OpenConnections);
        if (build.Factory.LastUdpService is { } exit)
        {
            Assert.Equal(0L, exit.Statistics.AcceptedFlows);
            Assert.Equal(0L, exit.Statistics.ActiveFlows);
        }
    }

    private static async Task WaitForAsync(Func<bool> condition, string because)
    {
        Assert.True(await ClientHostTestData.WaitUntilAsync(condition, TimeSpan.FromSeconds(8)), because);
    }

    private static async Task MakeOnlyExitUnavailableAsync(RealExitHostBuild build)
    {
        build.Factory.Healthy = false;
        Ts1Session session = Assert.IsType<Ts1Session>(build.Factory.LastServerSession);
        await session.CloseAsync();
        Assert.True(await ClientHostTestData.WaitUntilAsync(
            () => build.Host.Status.Exits[0] is
                { State: ClientRuntimeState.Unavailable, Health: ExitHealth.Unhealthy },
            TimeSpan.FromSeconds(10)), "the only exit did not become unavailable after peer session close.");
    }

    private static string Describe(RealExitHostBuild build)
    {
        UdpExitService? exit = build.Factory.LastUdpService;
        return $"UdpExitService={exit?.Statistics}; LastError={exit?.LastError}; " +
            $"UdpCalls={build.Factory.Authorizer.UdpCalls}; ConnectorCalls={build.Factory.UdpConnector.Calls}; " +
            $"ServerErrors={string.Join(" | ", build.Factory.ServerErrors)}";
    }

    [Fact]
    public async Task Domain_udp_ipv4_echo_preserves_domain_header_datagram_boundaries_and_numeric_regression()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        CancellationToken ct = timeout.Token;
        const string domain = "udp-v4.example.test";
        await using DomainDnsFixture dns = DomainDnsFixture.Create(
            (query, type) => AnswerAddresses(query, type, domain, [V4DomainAddress], []));
        var resolver = new CountingDomainResolver(dns.Resolver);
        await using RealExitHostBuild build = await RealExitTestHost.CreateWithPolicyAsync(
            RouteDocumentationPolicy(domain),
            ClientHostTestData.CreateOptions(domainResolver: resolver),
            CreateMappedFactory());
        build.Factory.Authorizer.AllowUdp = true;
        await build.Host.StartAsync(ct);
        await using ExitLoopbackUdpEchoServer echo = ExitLoopbackUdpEchoServer.Start(IPAddress.Loopback);
        UdpExitService exit = Assert.IsType<UdpExitService>(build.Factory.LastUdpService);

        byte[] firstPayload = Encoding.ASCII.GetBytes("udp-domain-v4-echo");
        int maxDomainPayload = 65507 - (7 + Encoding.UTF8.GetByteCount(domain));
        byte[] boundaryPayload = ClientHostWireClient.CreatePayload(maxDomainPayload);
        byte[] numericPayload = Encoding.ASCII.GetBytes("udp-domain-numeric-regression");
        Socks5UdpTestAssociation association = await Socks5UdpTestAssociation.CreateAsync(build.Port, ct);
        try
        {
            await association.SendDomainAsync(domain, echo.EndPoint.Port, firstPayload, ct);
            Socks5UdpDomainReply reply = await association.ReceiveDomainReplyAsync(ct);
            Assert.Equal(domain, reply.Host);
            Assert.Equal(echo.EndPoint.Port, reply.Port);
            Assert.Equal(firstPayload, reply.Payload);

            await association.SendDomainAsync(domain, echo.EndPoint.Port, boundaryPayload, ct);
            Socks5UdpDomainReply boundaryReply = await association.ReceiveDomainReplyAsync(ct);
            Assert.Equal(domain, boundaryReply.Host);
            Assert.Equal(echo.EndPoint.Port, boundaryReply.Port);
            Assert.Equal(boundaryPayload, boundaryReply.Payload);

            int queriesAfterDomain = dns.QueryCount;
            Assert.True(queriesAfterDomain >= 2);
            Assert.Contains(DnsRecordType.A, dns.QueryTypes);
            Assert.Contains(DnsRecordType.AAAA, dns.QueryTypes);
            Assert.Equal(1, resolver.Calls);
            Assert.Equal(1, build.Factory.Authorizer.UdpCalls);
            Assert.Equal(1, build.Factory.UdpConnector.Calls);
            Assert.Equal(new UdpExitRequest(V4DomainAddress, echo.EndPoint.Port),
                Assert.Single(build.Factory.UdpConnector.Requests));

            // A numeric destination still uses the original numeric path without any resolver call.
            await association.SendAsync(V4NumericAddress, echo.EndPoint.Port, numericPayload, ct);
            Socks5UdpReply numericReply = await association.ReceiveAsync(ct);
            Assert.Equal(V4NumericAddress, numericReply.Address);
            Assert.Equal(echo.EndPoint.Port, numericReply.Port);
            Assert.Equal(numericPayload, numericReply.Payload);
            Assert.Equal(1, resolver.Calls);
            Assert.Equal(queriesAfterDomain, dns.QueryCount);
        }
        finally
        {
            association.Dispose();
        }

        await WaitForAsync(
            () => exit.Statistics.CompletedFlows == 2 && exit.Statistics.ActiveFlows == 0,
            "Closing the domain UDP association did not complete both flows. " + Describe(build));
        Assert.Equal(2L, exit.Statistics.AcceptedFlows);
        Assert.Equal(2, build.Factory.Authorizer.UdpCalls);
        Assert.Equal(2, build.Factory.UdpConnector.Calls);
        Assert.Equal(2, build.Factory.UdpConnector.OpenedConnections);
        Assert.Equal(2, build.Factory.UdpConnector.DisposedConnections);
        Assert.Equal(0, build.Factory.UdpConnector.OpenConnections);
        Assert.Equal(new UdpExitRequest(V4DomainAddress, echo.EndPoint.Port), build.Factory.UdpConnector.Requests[0]);
        Assert.Equal(new UdpExitRequest(V4NumericAddress, echo.EndPoint.Port), build.Factory.UdpConnector.Requests[1]);
        Assert.Empty(dns.ServerErrors);
        Assert.Empty(build.Factory.ServerErrors);
        Assert.Null(exit.LastError);
        Assert.Equal(ClientHostState.Running, build.Host.Status.State);
    }

    [Fact]
    public async Task Domain_udp_ipv6_echo_uses_a_numeric_ts1_exit_and_preserves_the_original_domain_header()
    {
        if (!Socket.OSSupportsIPv6)
            return;
        ExitLoopbackUdpEchoServer echo;
        try
        {
            echo = ExitLoopbackUdpEchoServer.Start(IPAddress.IPv6Loopback);
        }
        catch (SocketException ex) when (ex.SocketErrorCode is SocketError.AddressFamilyNotSupported
            or SocketError.ProtocolNotSupported or SocketError.AddressNotAvailable)
        {
            return;
        }
        await using (echo)
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            CancellationToken ct = timeout.Token;
            const string domain = "udp-v6.example.test";
            await using DomainDnsFixture dns = DomainDnsFixture.Create(
                (query, type) => AnswerAddresses(query, type, domain, [], [V6DomainAddress]));
            var resolver = new CountingDomainResolver(dns.Resolver);
            await using RealExitHostBuild build = await RealExitTestHost.CreateWithPolicyAsync(
                RouteDocumentationPolicy(domain),
                ClientHostTestData.CreateOptions(domainResolver: resolver),
                CreateMappedFactory());
            build.Factory.Authorizer.AllowUdp = true;
            await build.Host.StartAsync(ct);
            UdpExitService exit = Assert.IsType<UdpExitService>(build.Factory.LastUdpService);
            byte[] payload = Encoding.ASCII.GetBytes("udp-domain-v6-echo");
            Socks5UdpTestAssociation association = await Socks5UdpTestAssociation.CreateAsync(build.Port, ct);
            try
            {
                await association.SendDomainAsync(domain, echo.EndPoint.Port, payload, ct);
                Socks5UdpDomainReply? reply = await association.TryReceiveDomainReplyAsync(TimeSpan.FromSeconds(10), ct);
                Assert.True(reply is not null, "No IPv6 domain UDP reply. " + Describe(build));
                Assert.Equal(domain, reply!.Host);
                Assert.Equal(echo.EndPoint.Port, reply.Port);
                Assert.Equal(payload, reply.Payload);
                Assert.Equal(new UdpExitRequest(V6DomainAddress, echo.EndPoint.Port),
                    Assert.Single(build.Factory.UdpConnector.Requests));
                Assert.Equal(1, build.Factory.Authorizer.UdpCalls);
                Assert.Equal(1, resolver.Calls);
                Assert.True(dns.QueryCount >= 2);
                Assert.Contains(DnsRecordType.A, dns.QueryTypes);
                Assert.Contains(DnsRecordType.AAAA, dns.QueryTypes);
                Assert.Equal(1L, exit.Statistics.AcceptedFlows);
            }
            finally
            {
                association.Dispose();
            }

            await WaitForAsync(
                () => exit.Statistics.CompletedFlows == 1 && exit.Statistics.ActiveFlows == 0,
                "Closing the IPv6 domain UDP association did not complete the flow. " + Describe(build));
            Assert.Equal(1L, exit.Statistics.DatagramsToDestination);
            Assert.Equal(1L, exit.Statistics.DatagramsFromDestination);
            Assert.Equal(1, build.Factory.UdpConnector.DisposedConnections);
            Assert.Equal(0, build.Factory.UdpConnector.OpenConnections);
            Assert.Empty(dns.ServerErrors);
            Assert.Empty(build.Factory.ServerErrors);
            Assert.Null(exit.LastError);
        }
    }

    [Fact]
    public async Task Domain_udp_tries_policy_approved_answers_in_resolver_order_after_the_first_flow_fails()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        CancellationToken ct = timeout.Token;
        const string domain = "udp-order.example.test";
        IPAddress first = IPAddress.Parse("203.0.113.20");
        IPAddress second = IPAddress.Parse("203.0.113.21");
        await using DomainDnsFixture dns = DomainDnsFixture.Create(
            (query, type) => AnswerAddresses(query, type, domain, [first, second], []));
        var resolver = new CountingDomainResolver(dns.Resolver);
        RealExitTestCarrierFactory factory = CreateMappedFactory();
        factory.UdpConnector.ConnectFailure = request => request.DestinationAddress.Equals(first)
            ? new SocketException((int)SocketError.ConnectionRefused)
            : null;
        await using RealExitHostBuild build = await RealExitTestHost.CreateWithPolicyAsync(
            RouteDocumentationPolicy(domain),
            ClientHostTestData.CreateOptions(domainResolver: resolver),
            factory);
        build.Factory.Authorizer.AllowUdp = true;
        await build.Host.StartAsync(ct);
        await using ExitLoopbackUdpEchoServer echo = ExitLoopbackUdpEchoServer.Start(IPAddress.Loopback);
        UdpExitService exit = Assert.IsType<UdpExitService>(build.Factory.LastUdpService);
        byte[] payload = Encoding.ASCII.GetBytes("udp-domain-fallback-echo");
        Socks5UdpTestAssociation association = await Socks5UdpTestAssociation.CreateAsync(build.Port, ct);
        try
        {
            int destinationPort = echo.EndPoint.Port;
            await association.SendDomainAsync(domain, destinationPort, payload, ct);
            Socks5UdpDomainReply? reply = await association.TryReceiveDomainReplyAsync(TimeSpan.FromSeconds(10), ct);
            Assert.True(reply is not null, "The second policy-approved DNS answer was not tried. " + Describe(build));
            Assert.Equal(domain, reply!.Host);
            Assert.Equal(destinationPort, reply.Port);
            Assert.Equal(payload, reply.Payload);
            Assert.Equal(1, resolver.Calls);
            Assert.True(dns.QueryCount >= 2);
            Assert.Equal(
                [new UdpExitRequest(first, destinationPort), new UdpExitRequest(second, destinationPort)],
                build.Factory.UdpConnector.Requests);
            Assert.Equal(2, build.Factory.Authorizer.UdpCalls);
            Assert.Equal(1, build.Factory.UdpConnector.OpenedConnections);
            Assert.Equal(1, build.Factory.UdpConnector.OpenConnections);
            await WaitForAsync(
                () => exit.Statistics.AcceptedFlows == 2 && exit.Statistics.CompletedFlows == 1
                    && exit.Statistics.ActiveFlows == 1,
                "The failed first answer and successful second answer did not have the expected flow counts. " + Describe(build));
        }
        finally
        {
            association.Dispose();
        }

        await WaitForAsync(
            () => exit.Statistics.CompletedFlows == 2 && exit.Statistics.ActiveFlows == 0,
            "Closing the fallback association did not complete both flows. " + Describe(build));
        Assert.Equal(1, build.Factory.UdpConnector.DisposedConnections);
        Assert.Equal(0, build.Factory.UdpConnector.OpenConnections);
        Assert.Empty(dns.ServerErrors);
        Assert.Empty(build.Factory.ServerErrors);
        Assert.Null(exit.LastError);
        Assert.Equal(ClientHostState.Running, build.Host.Status.State);
    }

    [Fact]
    public async Task Domain_udp_all_policy_approved_answers_failing_returns_no_reply_and_leaves_no_flow()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        CancellationToken ct = timeout.Token;
        const string domain = "udp-all-fail.example.test";
        IPAddress first = IPAddress.Parse("203.0.113.30");
        IPAddress second = IPAddress.Parse("203.0.113.31");
        await using DomainDnsFixture dns = DomainDnsFixture.Create(
            (query, type) => AnswerAddresses(query, type, domain, [first, second], []));
        var resolver = new CountingDomainResolver(dns.Resolver);
        RealExitTestCarrierFactory factory = CreateMappedFactory();
        factory.UdpConnector.ConnectFailure = _ => new SocketException((int)SocketError.ConnectionRefused);
        await using RealExitHostBuild build = await RealExitTestHost.CreateWithPolicyAsync(
            RouteDocumentationPolicy(domain),
            ClientHostTestData.CreateOptions(domainResolver: resolver),
            factory);
        build.Factory.Authorizer.AllowUdp = true;
        await build.Host.StartAsync(ct);
        UdpExitService exit = Assert.IsType<UdpExitService>(build.Factory.LastUdpService);
        byte[] payload = Encoding.ASCII.GetBytes("udp-domain-all-answers-fail");
        Socks5UdpTestAssociation association = await Socks5UdpTestAssociation.CreateAsync(build.Port, ct);
        try
        {
            await association.SendDomainAsync(domain, 53000, payload, ct);
            await WaitForAsync(
                () => factory.Authorizer.UdpCalls == 2 && factory.UdpConnector.Calls == 2
                    && exit.Statistics.AcceptedFlows == 2 && exit.Statistics.CompletedFlows == 2
                    && exit.Statistics.ActiveFlows == 0,
                "Both policy-approved answers were not attempted and closed. " + Describe(build));
            Assert.Null(await association.TryReceiveDomainReplyAsync(TimeSpan.FromMilliseconds(300), ct));
            Assert.Equal(1, resolver.Calls);
            Assert.Equal(0, factory.UdpConnector.OpenedConnections);
            Assert.Equal(0, factory.UdpConnector.OpenConnections);
            Assert.Equal(2L, exit.Statistics.AcceptedFlows);
            Assert.Equal(2L, exit.Statistics.CompletedFlows);
            Assert.Equal(0L, exit.Statistics.ActiveFlows);
            Assert.Equal(0L, exit.Statistics.DatagramsToDestination);
            Assert.Equal(0L, exit.Statistics.DatagramsFromDestination);
            Assert.Null(exit.LastError);
            Assert.Empty(build.Factory.ServerErrors);

            // Entry caches the failed destination for this association; this slice has no TTL retry.
            await association.SendDomainAsync(domain, 53000, payload, ct);
            Assert.Null(await association.TryReceiveDomainReplyAsync(TimeSpan.FromMilliseconds(300), ct));
            Assert.Equal(1, resolver.Calls);
            Assert.Equal(2, factory.Authorizer.UdpCalls);
            Assert.Equal(2, factory.UdpConnector.Calls);
            Assert.Equal(2L, exit.Statistics.AcceptedFlows);
            Assert.Equal(ClientHostState.Running, build.Host.Status.State);
        }
        finally
        {
            association.Dispose();
        }
    }

    [Fact]
    public async Task Domain_udp_without_an_injected_resolver_is_denied()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        await using RealExitHostBuild build = await RealExitTestHost.CreateWithPolicyAsync(
            RouteDocumentationPolicy("udp-no-resolver.example.test"),
            ClientHostTestData.CreateOptions(domainResolver: null),
            CreateMappedFactory());
        await build.Host.StartAsync(ct);

        await AssertUdpDispatchFailsAsync(
            build.Host,
            UdpRequest(build, "udp-no-resolver.example.test", 53000),
            EntryFlowFailure.Denied,
            ct);

        AssertNoUdpBusinessFlow(build);
        Assert.Equal(ClientHostState.Running, build.Host.Status.State);
    }

    [Theory]
    [InlineData("bad name.example.test")]
    [InlineData("bad\\065.example.test")]
    [InlineData(".")]
    [InlineData("a..b.example.test")]
    public async Task Malformed_domain_udp_targets_are_invalid_without_resolution(string domain)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var resolver = new DelegateDomainResolver((_, _) =>
            ValueTask.FromResult(ClientHostDomainResolution.Resolved([V4DomainAddress])));
        await using RealExitHostBuild build = await RealExitTestHost.CreateWithPolicyAsync(
            DomainPolicy.OneAction(PolicyActionDefinition.Route("route-primary")),
            ClientHostTestData.CreateOptions(domainResolver: resolver),
            CreateMappedFactory());
        await build.Host.StartAsync(ct);

        await AssertUdpDispatchFailsAsync(
            build.Host, UdpRequest(build, domain, 53000), EntryFlowFailure.InvalidTarget, ct);

        Assert.Equal(0, resolver.Calls);
        AssertNoUdpBusinessFlow(build);
    }

    [Theory]
    [InlineData(PolicyActionKind.Direct)]
    [InlineData(PolicyActionKind.Block)]
    [InlineData(PolicyActionKind.Reject)]
    [InlineData(PolicyActionKind.Dns)]
    public async Task Initial_udp_domain_policy_denial_never_calls_the_resolver(PolicyActionKind kind)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var resolver = new DelegateDomainResolver((_, _) =>
            ValueTask.FromResult(ClientHostDomainResolution.Resolved([V4DomainAddress])));
        await using RealExitHostBuild build = await RealExitTestHost.CreateWithPolicyAsync(
            DomainPolicy.OneAction(DomainPolicy.Action(kind)),
            ClientHostTestData.CreateOptions(domainResolver: resolver),
            CreateMappedFactory());
        await build.Host.StartAsync(ct);

        // Runtime health is authoritative: make the only exit genuinely unusable via its real
        // peer session close and failed reconnect, rather than relying on missing observations.
        await MakeOnlyExitUnavailableAsync(build);

        await AssertUdpDispatchFailsAsync(
            build.Host, UdpRequest(build, DomainNames.Dual, 53000), EntryFlowFailure.Denied, ct);

        Assert.Equal(0, resolver.Calls);
        AssertNoUdpBusinessFlow(build);
    }

    [Fact]
    public async Task Initial_udp_domain_policy_without_a_usable_exit_never_calls_the_resolver()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var resolver = new DelegateDomainResolver((_, _) =>
            ValueTask.FromResult(ClientHostDomainResolution.Resolved([V4DomainAddress])));
        CompiledPolicySnapshot policy = DomainPolicy.Compile(
            DomainPolicy.Rule("domain-route", PolicyMatcher.DomainExact(DomainNames.Dual),
                PolicyActionDefinition.Route("route-primary")),
            DomainPolicy.Rule("default-block", PolicyMatcher.MatchAll(), PolicyActionDefinition.Block()));
        await using RealExitHostBuild build = await RealExitTestHost.CreateWithPolicyAsync(
            policy,
            ClientHostTestData.CreateOptions(context: PolicyEvaluationContext.Empty, domainResolver: resolver),
            CreateMappedFactory());
        await build.Host.StartAsync(ct);

        // Caller-supplied empty health no longer suppresses a live runtime. Lose the only
        // session for real before asserting that no resolver or exit operation is reached.
        await MakeOnlyExitUnavailableAsync(build);

        await AssertUdpDispatchFailsAsync(
            build.Host, UdpRequest(build, DomainNames.Dual, 53000), EntryFlowFailure.Denied, ct);

        Assert.Equal(0, resolver.Calls);
        AssertNoUdpBusinessFlow(build);
    }

    [Fact]
    public async Task Udp_domain_policy_sees_transport_source_port_and_destination_port_before_resolution()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        const string domain = "udp-facts.example.test";
        await using DomainDnsFixture dns = DomainDnsFixture.Create(
            (query, type) => AnswerAddresses(query, type, domain, [V4DomainAddress], []));
        var resolver = new CountingDomainResolver(dns.Resolver);
        CompiledPolicySnapshot policy = DomainPolicy.Compile(
            DomainPolicy.Rule("udp-facts", PolicyMatcher.And(
                PolicyMatcher.Transport(TransportProtocol.Udp),
                PolicyMatcher.SourcePort(41000),
                PolicyMatcher.DestinationPort(53000),
                PolicyMatcher.DomainExact(domain)), PolicyActionDefinition.Route("route-primary")),
            DomainPolicy.Rule("default-block", PolicyMatcher.MatchAll(), PolicyActionDefinition.Block()));
        await using RealExitHostBuild build = await RealExitTestHost.CreateWithPolicyAsync(
            policy,
            ClientHostTestData.CreateOptions(domainResolver: resolver),
            CreateMappedFactory());
        await build.Host.StartAsync(ct);

        await AssertUdpDispatchFailsAsync(
            build.Host, UdpRequest(build, domain, 53001), EntryFlowFailure.Denied, ct);
        Assert.Equal(0, resolver.Calls);

        // The same request with all policy facts present passes the initial gate, resolves once, and
        // reaches the exit. The default-deny authorizer then denies it without opening a socket.
        await AssertUdpDispatchFailsAsync(
            build.Host, UdpRequest(build, domain, 53000), EntryFlowFailure.Denied, ct);
        Assert.Equal(1, resolver.Calls);
        Assert.True(dns.QueryCount >= 2);
        Assert.Equal(1, build.Factory.Authorizer.UdpCalls);
        Assert.Equal(0, build.Factory.UdpConnector.Calls);
        Assert.Equal(0, build.Factory.UdpConnector.OpenConnections);
        Assert.Empty(dns.ServerErrors);
        Assert.Equal(ClientHostState.Running, build.Host.Status.State);
    }

    [Theory]
    [InlineData(PolicyActionKind.Direct)]
    [InlineData(PolicyActionKind.Block)]
    [InlineData(PolicyActionKind.Reject)]
    [InlineData(PolicyActionKind.Dns)]
    public async Task Resolved_udp_addresses_are_reevaluated_by_policy_before_any_flow(PolicyActionKind kind)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        await using DomainDnsFixture dns = DomainDnsFixture.Create((query, type) => DomainDns.Answer(query, type));
        var resolver = new CountingDomainResolver(dns.Resolver);
        CompiledPolicySnapshot policy = DomainPolicy.DomainRouteWithIpRule(
            DomainNames.Dual, "203.0.113.0/24", DomainPolicy.Action(kind));
        await using RealExitHostBuild build = await RealExitTestHost.CreateWithPolicyAsync(
            policy,
            ClientHostTestData.CreateOptions(domainResolver: resolver),
            CreateMappedFactory());
        await build.Host.StartAsync(ct);

        await AssertUdpDispatchFailsAsync(
            build.Host, UdpRequest(build, DomainNames.Dual, 53000), EntryFlowFailure.Denied, ct);

        Assert.Equal(1, resolver.Calls);
        Assert.True(dns.QueryCount >= 1);
        AssertNoUdpBusinessFlow(build);
        Assert.Empty(dns.ServerErrors);
        Assert.Equal(ClientHostState.Running, build.Host.Status.State);
    }

    [Theory]
    [InlineData(DomainNames.LoopbackOnly)]
    [InlineData(DomainNames.PrivateOnly)]
    public async Task Protected_udp_domain_answers_fail_closed_without_a_flow(string domain)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        await using DomainDnsFixture dns = DomainDnsFixture.Create((query, type) => DomainDns.Answer(query, type));
        var resolver = new CountingDomainResolver(dns.Resolver);
        await using RealExitHostBuild build = await RealExitTestHost.CreateWithPolicyAsync(
            DomainPolicy.OneAction(PolicyActionDefinition.Route("route-primary")),
            ClientHostTestData.CreateOptions(domainResolver: resolver),
            CreateMappedFactory());
        await build.Host.StartAsync(ct);

        await AssertUdpDispatchFailsAsync(
            build.Host, UdpRequest(build, domain, 53000), EntryFlowFailure.Denied, ct);

        Assert.Equal(1, resolver.Calls);
        Assert.True(dns.QueryCount >= 2);
        AssertNoUdpBusinessFlow(build);
        Assert.Empty(dns.ServerErrors);
    }

    public static TheoryData<string> DomainResolverFailureCases => ["failed", "timedout", "exception", "null", "empty"];

    [Theory]
    [MemberData(nameof(DomainResolverFailureCases))]
    public async Task Domain_udp_resolver_failures_fail_closed_with_typed_errors(string kind)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var resolver = new DelegateDomainResolver((_, _) => kind switch
        {
            "failed" => ValueTask.FromResult(ClientHostDomainResolution.Failed()),
            "timedout" => ValueTask.FromResult(ClientHostDomainResolution.TimedOut()),
            "exception" => ValueTask.FromException<ClientHostDomainResolution>(
                new InvalidOperationException("synthetic-domain-resolver-failure")),
            "null" => ValueTask.FromResult<ClientHostDomainResolution>(null!),
            "empty" => ValueTask.FromResult(ClientHostDomainResolution.Resolved([])),
            _ => throw new ArgumentOutOfRangeException(nameof(kind)),
        });
        await using RealExitHostBuild build = await RealExitTestHost.CreateWithPolicyAsync(
            DomainPolicy.OneAction(PolicyActionDefinition.Route("route-primary")),
            ClientHostTestData.CreateOptions(domainResolver: resolver),
            CreateMappedFactory());
        await build.Host.StartAsync(ct);
        EntryFlowFailure expected = kind switch
        {
            "timedout" => EntryFlowFailure.Timeout,
            "empty" => EntryFlowFailure.Denied,
            _ => EntryFlowFailure.Unavailable,
        };

        await AssertUdpDispatchFailsAsync(
            build.Host, UdpRequest(build, DomainNames.Dual, 53000), expected, ct);

        Assert.Equal(1, resolver.Calls);
        AssertNoUdpBusinessFlow(build);
        Assert.Equal(ClientHostState.Running, build.Host.Status.State);
    }

    [Fact]
    public async Task Hanging_udp_domain_resolution_is_bounded_by_the_flow_establish_timeout()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var resolver = new DelegateDomainResolver(async (_, cancellationToken) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return ClientHostDomainResolution.Failed();
        });
        await using RealExitHostBuild build = await RealExitTestHost.CreateWithPolicyAsync(
            DomainPolicy.OneAction(PolicyActionDefinition.Route("route-primary")),
            ClientHostTestData.CreateOptions(
                domainResolver: resolver, flowEstablishTimeout: TimeSpan.FromMilliseconds(300)),
            CreateMappedFactory());
        await build.Host.StartAsync(ct);
        Stopwatch elapsed = Stopwatch.StartNew();

        await AssertUdpDispatchFailsAsync(
            build.Host, UdpRequest(build, DomainNames.Dual, 53000), EntryFlowFailure.Timeout, ct);

        elapsed.Stop();
        Assert.True(elapsed.Elapsed < TimeSpan.FromSeconds(5), "Resolution was not bounded: " + elapsed.Elapsed);
        Assert.Equal(1, resolver.Calls);
        AssertNoUdpBusinessFlow(build);
        Assert.Equal(ClientHostState.Running, build.Host.Status.State);
    }

    [Fact]
    public async Task Cancelling_a_domain_udp_dispatch_cancels_resolution_without_any_flow()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        var resolver = new DelegateDomainResolver(async (_, cancellationToken) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return ClientHostDomainResolution.Failed();
        });
        await using RealExitHostBuild build = await RealExitTestHost.CreateWithPolicyAsync(
            DomainPolicy.OneAction(PolicyActionDefinition.Route("route-primary")),
            ClientHostTestData.CreateOptions(
                domainResolver: resolver, flowEstablishTimeout: TimeSpan.FromSeconds(30)),
            CreateMappedFactory());
        await build.Host.StartAsync(ct);
        using var cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            async () => { await build.Host.DispatchUdpAsync(UdpRequest(build, DomainNames.Dual, 53000), cancel.Token); });

        Assert.Equal(1, resolver.Calls);
        AssertNoUdpBusinessFlow(build);
        Assert.Equal(ClientHostState.Running, build.Host.Status.State);
    }

    [Theory]
    [InlineData("nxdomain")]
    [InlineData("servfail")]
    [InlineData("wrong-id")]
    public async Task Domain_udp_dns_error_responses_become_unavailable_and_never_connect(string kind)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        await using DomainDnsFixture dns = DomainDnsFixture.Create((query, type) =>
        {
            if (kind == "nxdomain")
                return ValueTask.FromResult<DnsMessage?>(DomainDns.Reply(query, DnsRcode.NameError));
            if (kind == "servfail")
                return ValueTask.FromResult<DnsMessage?>(DomainDns.Reply(query, DnsRcode.ServerFailure));
            DnsMessage wrong = DomainDns.Reply(query, answers: DomainDns.A(query.Questions[0].Name, "203.0.113.10"));
            wrong.Id = (ushort)(query.Id + 1);
            return ValueTask.FromResult<DnsMessage?>(wrong);
        });
        var resolver = new CountingDomainResolver(dns.Resolver);
        await using RealExitHostBuild build = await RealExitTestHost.CreateWithPolicyAsync(
            DomainPolicy.OneAction(PolicyActionDefinition.Route("route-primary")),
            ClientHostTestData.CreateOptions(domainResolver: resolver),
            CreateMappedFactory());
        await build.Host.StartAsync(ct);

        await AssertUdpDispatchFailsAsync(
            build.Host, UdpRequest(build, DomainNames.Dual, 53000), EntryFlowFailure.Unavailable, ct);

        Assert.Equal(1, resolver.Calls);
        Assert.True(dns.QueryCount >= 1);
        AssertNoUdpBusinessFlow(build);
        Assert.Empty(dns.ServerErrors);
        Assert.Empty(build.Factory.ServerErrors);
    }

    [Fact]
    public async Task Real_dns_silence_times_out_udp_domain_resolution_without_a_flow()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken ct = timeout.Token;
        await using DomainDnsFixture dns = DomainDnsFixture.Create(
            (_, _) => ValueTask.FromResult<DnsMessage?>(null));
        var resolver = new CountingDomainResolver(dns.Resolver);
        await using RealExitHostBuild build = await RealExitTestHost.CreateWithPolicyAsync(
            DomainPolicy.OneAction(PolicyActionDefinition.Route("route-primary")),
            ClientHostTestData.CreateOptions(
                domainResolver: resolver, flowEstablishTimeout: TimeSpan.FromMilliseconds(400)),
            CreateMappedFactory());
        await build.Host.StartAsync(ct);

        await AssertUdpDispatchFailsAsync(
            build.Host, UdpRequest(build, DomainNames.Dual, 53000), EntryFlowFailure.Timeout, ct);

        Assert.Equal(1, resolver.Calls);
        Assert.True(dns.QueryCount >= 1);
        AssertNoUdpBusinessFlow(build);
        Assert.Equal(ClientHostState.Running, build.Host.Status.State);
    }

    [Fact]
    public async Task Host_authentication_failure_never_resolves_udp_domain_targets()
    {
        const string domain = "udp-auth.example.test";
        await using DomainDnsFixture dns = DomainDnsFixture.Create(
            (query, type) => AnswerAddresses(query, type, domain, [V4DomainAddress], []));
        var resolver = new CountingDomainResolver(dns.Resolver);
        await using RealExitHostBuild build = await RealExitTestHost.CreateWithPolicyAsync(
            RouteDocumentationPolicy(domain),
            ClientHostTestData.CreateOptions(domainResolver: resolver),
            CreateMappedFactory());
        build.Gate.Failure = new InvalidOperationException("synthetic-auth-gate-detail");

        ClientHostStartException exception = await Assert.ThrowsAsync<ClientHostStartException>(() => build.Host.StartAsync());

        Assert.Equal("client_host.authentication_or_security_fault", exception.Code);
        Assert.DoesNotContain("synthetic-auth-gate-detail", exception.ToString(), StringComparison.Ordinal);
        Assert.Equal(ClientHostState.Faulted, build.Host.Status.State);
        Assert.Equal(0, resolver.Calls);
        Assert.Equal(0, dns.QueryCount);
        AssertNoUdpBusinessFlow(build);
    }
}
