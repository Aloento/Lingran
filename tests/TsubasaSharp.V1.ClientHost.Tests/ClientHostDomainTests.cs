using System.Net;
using System.Net.Sockets;
using TsubasaSharp.V1.Dns;
using TsubasaSharp.V1.Exit;
using TsubasaSharp.V1.Policy;

namespace TsubasaSharp.V1.ClientHost.Tests;

public sealed class ClientHostDomainTests
{
    private static async Task<HostBuild> CreateHostAsync(CompiledPolicySnapshot policy, ClientHostOptions options)
    {
        int port = ClientHostTestData.ReserveLoopbackPort();
        ClientHostPlan plan = ClientHostTestData.LoadPlan(port);
        var resolver = new TestOnlySecretResolver();
        ClientHostSecretResult secretResult = await ClientHostSecretLoader.ResolveAsync(plan, resolver);
        Assert.True(secretResult.IsValid, string.Join(" | ", secretResult.Diagnostics));
        ClientHostSecrets secrets = secretResult.GetSecretsOrThrow();
        var factory = new TestOnlyCarrierFactory();
        var gate = new TestOnlyAuthenticationGate();
        ClientHost host = ClientHost.Create(
            plan,
            policy,
            [new ClientHostExit(ClientHostTestData.NodeId, [factory], gate)],
            secrets,
            options);
        return new HostBuild
        {
            Host = host,
            Factory = factory,
            Gate = gate,
            Resolver = resolver,
            Secrets = secrets,
            Plan = plan,
            Port = port,
        };
    }

    private static async Task AssertSocks5EchoAsync(
        int port, string domain, int destinationPort, CancellationToken cancellationToken)
    {
        (TcpClient client, byte reply) = await ClientHostWireClient.Socks5Async(
            port, domain: domain, destinationPort: destinationPort, cancellationToken: cancellationToken);
        using (client)
        {
            Assert.Equal(0, reply);
            byte[] payload = ClientHostWireClient.CreatePayload(128);
            NetworkStream stream = client.GetStream();
            await stream.WriteAsync(payload, cancellationToken);
            byte[] echo = new byte[payload.Length];
            await ClientHostWireClient.ReadExactlyAsync(stream, echo, cancellationToken);
            Assert.Equal(payload, echo);
        }
    }

    [Fact]
    public async Task Dns_host_domain_targets_use_numeric_ts1_exit_for_socks5_and_http_connect()
    {
        await using DomainDnsFixture dns = DomainDnsFixture.Create((query, type) => DomainDns.Answer(query, type));
        await using HostBuild build = await ClientHostTestData.CreateHostAsync(
            options: ClientHostTestData.CreateOptions(domainResolver: dns.Resolver));
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken cancellationToken = timeout.Token;
        Assert.Equal(0, dns.QueryCount);

        await AssertSocks5EchoAsync(build.Port, DomainNames.Dual, 8443, cancellationToken);

        TcpExitRequest? request = build.Factory.LastExitRequest;
        Assert.NotNull(request);
        Assert.Equal(IPAddress.Parse("203.0.113.10"), request.DestinationAddress);
        Assert.Equal(8443, request.DestinationPort);
        Assert.Equal(1, build.Factory.AcceptedFlowCount);
        Assert.Empty(dns.ServerErrors);
        Assert.True(dns.QueryCount >= 2);
        Assert.Contains(DnsRecordType.A, dns.QueryTypes);
        Assert.Contains(DnsRecordType.AAAA, dns.QueryTypes);
        int queriesAfterSocks = dns.QueryCount;

        (TcpClient httpClient, string header) = await ClientHostWireClient.HttpConnectAsync(
            build.Port, DomainNames.Ipv6Only + ":443", cancellationToken);
        using (httpClient)
        {
            Assert.StartsWith("HTTP/1.1 200 Connection Established\r\n", header);
            byte[] payload = ClientHostWireClient.CreatePayload(96);
            NetworkStream stream = httpClient.GetStream();
            await stream.WriteAsync(payload, cancellationToken);
            byte[] echo = new byte[payload.Length];
            await ClientHostWireClient.ReadExactlyAsync(stream, echo, cancellationToken);
            Assert.Equal(payload, echo);
        }

        request = build.Factory.LastExitRequest;
        Assert.NotNull(request);
        Assert.Equal(IPAddress.Parse("2001:db8::10"), request.DestinationAddress);
        Assert.Equal(443, request.DestinationPort);
        Assert.Equal(2, build.Factory.AcceptedFlowCount);
        Assert.True(dns.QueryCount > queriesAfterSocks);
        Assert.Empty(dns.ServerErrors);
    }

    [Fact]
    public async Task Mixed_answer_skips_loopback_and_uses_the_policy_allowed_ipv6_exit_address()
    {
        await using DomainDnsFixture dns = DomainDnsFixture.Create((query, type) => DomainDns.Answer(query, type));
        await using HostBuild build = await ClientHostTestData.CreateHostAsync(
            options: ClientHostTestData.CreateOptions(domainResolver: dns.Resolver));
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));

        await AssertSocks5EchoAsync(build.Port, DomainNames.Mixed, 443, timeout.Token);

        TcpExitRequest? request = build.Factory.LastExitRequest;
        Assert.NotNull(request);
        Assert.Equal(IPAddress.Parse("2001:db8::42"), request.DestinationAddress);
        Assert.Equal(443, request.DestinationPort);
        Assert.Equal(1, build.Factory.AcceptedFlowCount);
        Assert.Empty(build.Factory.ServerErrors);
        Assert.Equal(2, dns.QueryCount);
        Assert.Empty(dns.ServerErrors);
    }

    [Theory]
    [InlineData(PolicyActionKind.Direct)]
    [InlineData(PolicyActionKind.Block)]
    [InlineData(PolicyActionKind.Reject)]
    [InlineData(PolicyActionKind.Dns)]
    public async Task Pre_resolution_non_route_action_never_resolves_or_connects(PolicyActionKind kind)
    {
        var resolver = new DelegateDomainResolver((_, _) =>
            ValueTask.FromResult(ClientHostDomainResolution.Resolved([IPAddress.Parse("203.0.113.10")])));
        ClientHostOptions options = ClientHostTestData.CreateOptions(domainResolver: resolver);
        await using HostBuild build = await CreateHostAsync(DomainPolicy.OneAction(DomainPolicy.Action(kind)), options);
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));

        (TcpClient client, byte reply) = await ClientHostWireClient.Socks5Async(
            build.Port, domain: DomainNames.Dual, destinationPort: 443, cancellationToken: timeout.Token);
        using (client)
            Assert.Equal(2, reply);

        Assert.Equal(0, resolver.Calls);
        Assert.Equal(0, build.Factory.AcceptedFlowCount);
        Assert.Equal(0, build.Factory.EchoedBytes);
        Assert.Null(build.Factory.LastExitRequest);
    }

    [Theory]
    [InlineData(PolicyActionKind.Direct)]
    [InlineData(PolicyActionKind.Block)]
    [InlineData(PolicyActionKind.Reject)]
    [InlineData(PolicyActionKind.Dns)]
    public async Task Resolved_real_address_is_reevaluated_before_any_ts1_flow(PolicyActionKind kind)
    {
        await using DomainDnsFixture dns = DomainDnsFixture.Create((query, type) => DomainDns.Answer(query, type));
        var resolver = new CountingDomainResolver(dns.Resolver);
        ClientHostOptions options = ClientHostTestData.CreateOptions(domainResolver: resolver);
        CompiledPolicySnapshot policy = DomainPolicy.DomainRouteWithIpRule(
            DomainNames.Dual, "203.0.113.0/24", DomainPolicy.Action(kind));
        await using HostBuild build = await CreateHostAsync(policy, options);
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));

        (TcpClient client, byte reply) = await ClientHostWireClient.Socks5Async(
            build.Port, domain: DomainNames.Dual, destinationPort: 443, cancellationToken: timeout.Token);
        using (client)
            Assert.Equal(2, reply);

        Assert.Equal(1, resolver.Calls);
        Assert.True(dns.QueryCount >= 2);
        Assert.Equal(0, build.Factory.AcceptedFlowCount);
        Assert.Null(build.Factory.LastExitRequest);
        Assert.Empty(dns.ServerErrors);
    }

    [Theory]
    [InlineData(DomainNames.LoopbackOnly)]
    [InlineData(DomainNames.PrivateOnly)]
    public async Task Protected_or_private_only_answers_fail_closed_without_a_ts1_flow(string domain)
    {
        await using DomainDnsFixture dns = DomainDnsFixture.Create((query, type) => DomainDns.Answer(query, type));
        var resolver = new CountingDomainResolver(dns.Resolver);
        await using HostBuild build = await ClientHostTestData.CreateHostAsync(
            options: ClientHostTestData.CreateOptions(domainResolver: resolver));
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));

        (TcpClient client, byte reply) = await ClientHostWireClient.Socks5Async(
            build.Port, domain: domain, destinationPort: 443, cancellationToken: timeout.Token);
        using (client)
            Assert.Equal(2, reply);

        Assert.Equal(1, resolver.Calls);
        Assert.True(dns.QueryCount >= 2);
        Assert.Equal(0, build.Factory.AcceptedFlowCount);
        Assert.Null(build.Factory.LastExitRequest);
        Assert.Empty(dns.ServerErrors);
    }

    [Theory]
    [InlineData("bad name.example.test")]
    [InlineData("bad\\065.example.test")]
    [InlineData(".")]
    [InlineData("a..b.example.test")]
    public async Task Malformed_domains_are_invalid_targets_and_never_reach_the_resolver(string domain)
    {
        var resolver = new DelegateDomainResolver((_, _) =>
            ValueTask.FromResult(ClientHostDomainResolution.Resolved([IPAddress.Parse("203.0.113.10")])));
        await using HostBuild build = await ClientHostTestData.CreateHostAsync(
            options: ClientHostTestData.CreateOptions(domainResolver: resolver));
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));

        (TcpClient client, byte reply) = await ClientHostWireClient.Socks5Async(
            build.Port, domain: domain, destinationPort: 443, cancellationToken: timeout.Token);
        using (client)
            Assert.Equal(8, reply);

        Assert.Equal(0, resolver.Calls);
        Assert.Equal(0, build.Factory.AcceptedFlowCount);
        Assert.Null(build.Factory.LastExitRequest);
    }

    [Fact]
    public async Task Zero_domain_target_port_is_rejected_before_resolution()
    {
        var resolver = new DelegateDomainResolver((_, _) =>
            ValueTask.FromResult(ClientHostDomainResolution.Resolved([IPAddress.Parse("203.0.113.10")])));
        await using HostBuild build = await ClientHostTestData.CreateHostAsync(
            options: ClientHostTestData.CreateOptions(domainResolver: resolver));
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));

        (TcpClient client, byte reply) = await ClientHostWireClient.Socks5Async(
            build.Port, domain: DomainNames.Dual, destinationPort: 0, cancellationToken: timeout.Token);
        using (client)
            Assert.Equal(1, reply); // Entry rejects port zero as invalid before it reaches the client host.

        Assert.Equal(0, resolver.Calls);
        Assert.Equal(0, build.Factory.AcceptedFlowCount);
        Assert.Null(build.Factory.LastExitRequest);
    }

    public static TheoryData<string> ResolverFailureCases => ["failed", "timedout", "exception", "null", "empty"];

    [Theory]
    [MemberData(nameof(ResolverFailureCases))]
    public async Task Resolver_failures_and_empty_answers_fail_closed_without_a_ts1_flow(string kind)
    {
        var resolver = new DelegateDomainResolver((_, _) => kind switch
        {
            "failed" => ValueTask.FromResult(ClientHostDomainResolution.Failed()),
            "timedout" => ValueTask.FromResult(ClientHostDomainResolution.TimedOut()),
            "exception" => ValueTask.FromException<ClientHostDomainResolution>(new InvalidOperationException("synthetic")),
            "null" => ValueTask.FromResult<ClientHostDomainResolution>(null!),
            "empty" => ValueTask.FromResult(ClientHostDomainResolution.Resolved([])),
            _ => throw new ArgumentOutOfRangeException(nameof(kind)),
        });
        await using HostBuild build = await ClientHostTestData.CreateHostAsync(
            options: ClientHostTestData.CreateOptions(domainResolver: resolver));
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));

        (TcpClient client, byte reply) = await ClientHostWireClient.Socks5Async(
            build.Port, domain: DomainNames.Dual, destinationPort: 443, cancellationToken: timeout.Token);
        using (client)
            Assert.Equal(kind switch { "timedout" => 6, "empty" => 2, _ => 3 }, reply);

        Assert.Equal(1, resolver.Calls);
        Assert.Equal(0, build.Factory.AcceptedFlowCount);
        Assert.Null(build.Factory.LastExitRequest);
    }

    [Fact]
    public async Task Hanging_resolver_is_bounded_by_the_flow_establish_timeout()
    {
        var resolver = new DelegateDomainResolver(async (_, cancellationToken) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return ClientHostDomainResolution.Failed();
        });
        await using HostBuild build = await ClientHostTestData.CreateHostAsync(
            options: ClientHostTestData.CreateOptions(flowEstablishTimeout: TimeSpan.FromMilliseconds(300), domainResolver: resolver));
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));

        (TcpClient client, byte reply) = await ClientHostWireClient.Socks5Async(
            build.Port, domain: DomainNames.Dual, destinationPort: 443, cancellationToken: timeout.Token);
        using (client)
            Assert.Equal(6, reply);

        Assert.Equal(1, resolver.Calls);
        Assert.Equal(0, build.Factory.AcceptedFlowCount);
        Assert.Null(build.Factory.LastExitRequest);
    }

    [Theory]
    [InlineData("nxdomain")]
    [InlineData("servfail")]
    [InlineData("wrong-id")]
    public async Task Dns_error_responses_become_unavailable_and_never_connect(string kind)
    {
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
        await using HostBuild build = await ClientHostTestData.CreateHostAsync(
            options: ClientHostTestData.CreateOptions(domainResolver: dns.Resolver));
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));

        (TcpClient client, byte reply) = await ClientHostWireClient.Socks5Async(
            build.Port, domain: DomainNames.Dual, destinationPort: 443, cancellationToken: timeout.Token);
        using (client)
            Assert.Equal(3, reply);

        Assert.True(dns.QueryCount >= 1);
        Assert.Equal(0, build.Factory.AcceptedFlowCount);
        Assert.Null(build.Factory.LastExitRequest);
        Assert.Empty(dns.ServerErrors);
    }

    [Theory]
    [InlineData("bad name.example.test")]
    [InlineData("bad\\065.example.test")]
    [InlineData(".")]
    public async Task Dns_host_adapter_rejects_malformed_names_without_querying_its_upstream(string domain)
    {
        await using DomainDnsFixture dns = DomainDnsFixture.Create((query, type) => DomainDns.Answer(query, type));

        ClientHostDomainResolution result = await dns.Resolver.ResolveAsync(domain);

        Assert.Equal(ClientHostDomainResolutionStatus.Failed, result.Status);
        Assert.Empty(result.Addresses);
        Assert.Equal(0, dns.QueryCount);
    }
}
