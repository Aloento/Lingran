using System.Net;
using System.Text.Json.Nodes;
using TsubasaSharp.V1.Dns;
using TsubasaSharp.V1.Exit;

namespace TsubasaSharp.V1.EndToEnd.Tests;

public sealed partial class CliEndToEndTests
{
    [Tls13PlatformFact]
    public async Task Compiled_cli_relays_numeric_udp_ipv4_ipv6_and_max_datagram_over_real_tls_http2_exit()
    {
        await using CliEndToEndServer server = await CliEndToEndServer.StartAsync();
        using var workspace = new CliEndToEndWorkspace();
        using var timeout = new CancellationTokenSource(NetworkTimeout);
        CancellationToken cancellationToken = timeout.Token;
        const string tokenEnvironmentName = "TSUBASA_V1_CLI_E2E_UDP_TOKEN";

        int proxyPort = ReserveLoopbackPort();
        string configPath = workspace.WriteText("client.json",
            CreateClientConfiguration(proxyPort, server.ServerPort, "environment", tokenEnvironmentName).ToJsonString());
        string trustRootPath = workspace.WriteText("trust.pem", server.TrustRoot.ExportCertificatePem() + Environment.NewLine);
        var childEnvironment = new Dictionary<string, string> { [tokenEnvironmentName] = server.Token };
        await using CliChildProcess child = CliChildProcess.Start(configPath, trustRootPath, environment: childEnvironment);

        int announcedPort = await child.WaitForListeningAsync(NetworkTimeout, cancellationToken);
        Assert.Equal(proxyPort, announcedPort);
        Assert.False(child.HasExited, "The compiled CLI exited after announcing the loopback listener.");

        byte[] ipv4Payload = EndToEndWireClient.CreatePayload(513);
        using (CliSocks5UdpAssociation association = await CliSocks5UdpAssociation.CreateAsync(proxyPort, cancellationToken))
        {
            await association.SendAsync(CliUdpTargets.Ipv4, server.UdpEchoV4.Port, ipv4Payload, cancellationToken);
            CliSocks5UdpReply reply = await association.ReceiveAsync(cancellationToken);
            Assert.Equal(CliUdpTargets.Ipv4, reply.Address);
            Assert.Equal(server.UdpEchoV4.Port, reply.Port);
            Assert.Equal(ipv4Payload, reply.Payload);
            await TestWait.AssertEventuallyAsync(
                () => server.UdpConnector.Calls == 1 && server.UdpAuthorizer.Calls == 1,
                "The compiled CLI UDP flow did not reach the real exit authorizer and connector.",
                cancellationToken: cancellationToken);
            UdpExitRequest firstRequest = Assert.Single(server.UdpConnector.Requests);
            Assert.Equal(CliUdpTargets.Ipv4, firstRequest.DestinationAddress);
            Assert.Equal(server.UdpEchoV4.Port, firstRequest.DestinationPort);
            Assert.Equal(CliUdpTargets.Ipv4, Assert.Single(server.UdpAuthorizer.CallLog).Request.DestinationAddress);
            ObservedUdpExitConnection ipv4Connection = Assert.Single(server.UdpConnector.Connections);
            Assert.False(ipv4Connection.IsDisposed);

            // The SOCKS5 UDP header is 10 bytes, so this is the largest payload accepted by the default UDP datagram limit.
            byte[] boundary = EndToEndWireClient.CreatePayload(65_497);
            await association.SendAsync(CliUdpTargets.Ipv4, server.UdpEchoV4.Port, boundary, cancellationToken);
            CliSocks5UdpReply boundaryReply = await association.ReceiveAsync(cancellationToken);
            Assert.Equal(CliUdpTargets.Ipv4, boundaryReply.Address);
            Assert.Equal(server.UdpEchoV4.Port, boundaryReply.Port);
            Assert.Equal(boundary, boundaryReply.Payload);
            Assert.Equal(1, server.UdpConnector.Calls);
            Assert.Equal(1, server.UdpAuthorizer.Calls);
            await TestWait.AssertEventuallyAsync(
                () => ipv4Connection.SentDatagrams == 2 && server.UdpEchoV4.ReceivedDatagrams == 2,
                "Both IPv4 UDP datagrams did not reach the loopback echo through the configured exit.",
                cancellationToken: cancellationToken);
            Assert.Null(server.UdpEchoV4.UnexpectedError);

            if (server.UdpEchoV6 is not null)
            {
                byte[] ipv6Payload = EndToEndWireClient.CreatePayload(333);
                await association.SendAsync(CliUdpTargets.Ipv6, server.UdpEchoV6.Port, ipv6Payload, cancellationToken);
                CliSocks5UdpReply ipv6Reply = await association.ReceiveAsync(cancellationToken);
                Assert.Equal(CliUdpTargets.Ipv6, ipv6Reply.Address);
                Assert.Equal(server.UdpEchoV6.Port, ipv6Reply.Port);
                Assert.Equal(ipv6Payload, ipv6Reply.Payload);
                await TestWait.AssertEventuallyAsync(
                    () => server.UdpConnector.Calls == 2 && server.UdpAuthorizer.Calls == 2,
                    "The compiled CLI IPv6 UDP flow did not reach the real exit authorizer and connector.",
                    cancellationToken: cancellationToken);
                Assert.Contains(server.UdpConnector.Requests, request =>
                    request.DestinationAddress.Equals(CliUdpTargets.Ipv6) && request.DestinationPort == server.UdpEchoV6.Port);
                Assert.Equal(1, server.UdpEchoV6.ReceivedDatagrams);
                Assert.Null(server.UdpEchoV6.UnexpectedError);
            }

            // Public, but outside the synthetic server allowlist: the client must not manufacture authorization.
            IPAddress serverDenied = IPAddress.Parse("203.0.113.21");
            int connectorCallsBeforeDenial = server.UdpConnector.Calls;
            int authorizerCallsBeforeDenial = server.UdpAuthorizer.Calls;
            await association.SendAsync(serverDenied, server.UdpEchoV4.Port, EndToEndWireClient.CreatePayload(96), cancellationToken);
            Assert.Null(await association.TryReceiveAsync(TimeSpan.FromMilliseconds(800), cancellationToken));
            await TestWait.AssertEventuallyAsync(
                () => server.UdpAuthorizer.Calls == authorizerCallsBeforeDenial + 1,
                "The server-side UDP authorizer did not receive the public but unlisted destination.",
                cancellationToken: cancellationToken);
            Assert.Contains(server.UdpAuthorizer.CallLog, call =>
                call.Request.DestinationAddress.Equals(serverDenied) && call.Request.DestinationPort == server.UdpEchoV4.Port);
            Assert.Equal(connectorCallsBeforeDenial, server.UdpConnector.Calls);

            // A denied flow does not wedge the association for an allowed destination.
            byte[] afterDenial = EndToEndWireClient.CreatePayload(64);
            await association.SendAsync(CliUdpTargets.Ipv4, server.UdpEchoV4.Port, afterDenial, cancellationToken);
            CliSocks5UdpReply afterDenialReply = await association.ReceiveAsync(cancellationToken);
            Assert.Equal(CliUdpTargets.Ipv4, afterDenialReply.Address);
            Assert.Equal(afterDenial, afterDenialReply.Payload);
        }

        await TestWait.AssertEventuallyAsync(
            () => server.UdpConnector.Connections.Count > 0
                && server.UdpConnector.OpenConnections == 0
                && server.UdpConnector.DisposedConnections == server.UdpConnector.Connections.Count,
            "Closing the SOCKS5 UDP association did not dispose every exit UDP flow.",
            cancellationToken: cancellationToken);
        AssertTokenNotLeaked(child, server.Token);
        int exitCode = await child.StopAsync(TimeSpan.FromSeconds(20));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(0, exitCode);
            Assert.Contains("run: stopping", child.StandardOutput);
            Assert.Contains("run: stopped", child.StandardOutput);
        }
        Assert.Contains("exit: edge-a state=Connected carrier=T1TlsHttp2", child.StandardOutput);
        AssertTokenNotLeaked(child, server.Token);
    }

    [Tls13PlatformFact]
    public async Task Compiled_cli_rejects_domain_udp_without_custom_dns_without_direct_fallback()
    {
        await using CliEndToEndServer server = await CliEndToEndServer.StartAsync();
        using var workspace = new CliEndToEndWorkspace();
        using var timeout = new CancellationTokenSource(NetworkTimeout);
        CancellationToken cancellationToken = timeout.Token;
        const string tokenEnvironmentName = "TSUBASA_V1_CLI_E2E_UDP_DNS_OFF_TOKEN";

        int proxyPort = ReserveLoopbackPort();
        string configPath = workspace.WriteText("client.json",
            CreateClientConfiguration(proxyPort, server.ServerPort, "environment", tokenEnvironmentName).ToJsonString());
        string trustRootPath = workspace.WriteText("trust.pem", server.TrustRoot.ExportCertificatePem() + Environment.NewLine);
        var childEnvironment = new Dictionary<string, string> { [tokenEnvironmentName] = server.Token };
        await using CliChildProcess child = CliChildProcess.Start(configPath, trustRootPath, environment: childEnvironment);

        int announcedPort = await child.WaitForListeningAsync(NetworkTimeout, cancellationToken);
        Assert.Equal(proxyPort, announcedPort);

        using (CliSocks5UdpAssociation association = await CliSocks5UdpAssociation.CreateAsync(proxyPort, cancellationToken))
        {
            // No custom DNS resolver is composed. This reserved name must not trigger an OS lookup,
            // a direct echo, or a policy-exit dispatch.
            await association.SendDomainAsync(
                CliEndToEndDnsServer.SocksDomain, server.UdpEchoV4.Port,
                EndToEndWireClient.CreatePayload(193), cancellationToken);
            Assert.Null(await association.TryReceiveAsync(TimeSpan.FromMilliseconds(800), cancellationToken));
            Assert.Equal(0, server.UdpAuthorizer.Calls);
            Assert.Equal(0, server.UdpConnector.Calls);
            Assert.Equal(0, server.UdpEchoV4.ReceivedDatagrams);

            // The same association remains usable for an explicit numeric destination.
            byte[] numericPayload = EndToEndWireClient.CreatePayload(257);
            await association.SendAsync(CliUdpTargets.Ipv4, server.UdpEchoV4.Port, numericPayload, cancellationToken);
            CliSocks5UdpReply numericReply = await association.ReceiveAsync(cancellationToken);
            Assert.Equal(CliUdpTargets.Ipv4, numericReply.Address);
            Assert.Null(numericReply.Domain);
            Assert.Equal(server.UdpEchoV4.Port, numericReply.Port);
            Assert.Equal(numericPayload, numericReply.Payload);
            await TestWait.AssertEventuallyAsync(
                () => server.UdpConnector.Calls == 1 && server.UdpAuthorizer.Calls == 1,
                "A numeric UDP destination did not use the configured exit after domain UDP failed closed.",
                cancellationToken: cancellationToken);
        }

        await TestWait.AssertEventuallyAsync(
            () => server.UdpConnector.Connections.Count == 1
                && server.UdpConnector.OpenConnections == 0
                && server.UdpConnector.DisposedConnections == 1,
            "The numeric UDP exit flow was not disposed when its association closed.",
            cancellationToken: cancellationToken);
        Assert.False(child.HasExited, "The compiled CLI exited after rejecting a domain UDP destination.");
        AssertTokenNotLeaked(child, server.Token);
        int exitCode = await child.StopAsync(TimeSpan.FromSeconds(20));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(0, exitCode);
            Assert.Contains("run: stopping", child.StandardOutput);
            Assert.Contains("run: stopped", child.StandardOutput);
        }
        Assert.Contains("exit: edge-a state=Connected carrier=T1TlsHttp2", child.StandardOutput);
        AssertTokenNotLeaked(child, server.Token);
    }

    [Tls13PlatformFact]
    public async Task Compiled_cli_resolves_domain_udp_with_custom_dns_and_preserves_the_domain_reply_header()
    {
        await using CliEndToEndServer server = await CliEndToEndServer.StartAsync();
        await using var dns = new CliEndToEndDnsServer(CliUdpTargets.Ipv4);
        using var workspace = new CliEndToEndWorkspace();
        using var timeout = new CancellationTokenSource(NetworkTimeout);
        CancellationToken cancellationToken = timeout.Token;
        const string tokenEnvironmentName = "TSUBASA_V1_CLI_E2E_UDP_DOMAIN_TOKEN";

        int proxyPort = ReserveLoopbackPort();
        JsonObject document = CreateClientConfiguration(
            proxyPort, server.ServerPort, "environment", tokenEnvironmentName);
        AddCustomUdpDns(document, dns.Port);
        string configPath = workspace.WriteText("client.json", document.ToJsonString());
        string trustRootPath = workspace.WriteText("trust.pem", server.TrustRoot.ExportCertificatePem() + Environment.NewLine);
        var childEnvironment = new Dictionary<string, string> { [tokenEnvironmentName] = server.Token };
        await using CliChildProcess child = CliChildProcess.Start(configPath, trustRootPath, environment: childEnvironment);

        int announcedPort = await child.WaitForListeningAsync(NetworkTimeout, cancellationToken);
        Assert.Equal(proxyPort, announcedPort);
        Assert.Equal(0, dns.QueryCount);

        using (CliSocks5UdpAssociation association = await CliSocks5UdpAssociation.CreateAsync(proxyPort, cancellationToken))
        {
            byte[] domainPayload = EndToEndWireClient.CreatePayload(389);
            await association.SendDomainAsync(
                CliEndToEndDnsServer.SocksDomain, server.UdpEchoV4.Port, domainPayload, cancellationToken);
            CliSocks5UdpReply reply = await association.ReceiveAsync(cancellationToken);
            Assert.Null(reply.Address);
            Assert.Equal(CliEndToEndDnsServer.SocksDomain, reply.Domain);
            Assert.Equal(server.UdpEchoV4.Port, reply.Port);
            Assert.Equal(domainPayload, reply.Payload);
            await TestWait.AssertEventuallyAsync(
                () => dns.QueryCount >= 2 && server.UdpConnector.Calls == 1
                    && server.UdpAuthorizer.Calls == 1 && server.UdpConnector.Connections.Count == 1,
                "The domain UDP flow did not resolve through custom DNS and reach the real exit.",
                cancellationToken: cancellationToken);
            Assert.Contains(DnsRecordType.A, dns.QueryTypes);
            Assert.Contains(DnsRecordType.AAAA, dns.QueryTypes);
            Assert.Empty(dns.ServerErrors);
            UdpExitRequest domainRequest = Assert.Single(server.UdpConnector.Requests);
            Assert.Equal(CliUdpTargets.Ipv4, domainRequest.DestinationAddress);
            Assert.Equal(server.UdpEchoV4.Port, domainRequest.DestinationPort);
            Assert.Equal(CliUdpTargets.Ipv4, Assert.Single(server.UdpAuthorizer.CallLog).Request.DestinationAddress);
            Assert.Equal(1, server.UdpEchoV4.ReceivedDatagrams);

            // With custom DNS present, a numeric datagram still takes the numeric path without a query.
            int queriesAfterDomain = dns.QueryCount;
            byte[] numericPayload = EndToEndWireClient.CreatePayload(257);
            await association.SendAsync(CliUdpTargets.Ipv4, server.UdpEchoV4.Port, numericPayload, cancellationToken);
            CliSocks5UdpReply numericReply = await association.ReceiveAsync(cancellationToken);
            Assert.Equal(CliUdpTargets.Ipv4, numericReply.Address);
            Assert.Null(numericReply.Domain);
            Assert.Equal(server.UdpEchoV4.Port, numericReply.Port);
            Assert.Equal(numericPayload, numericReply.Payload);
            Assert.Equal(queriesAfterDomain, dns.QueryCount);
            await TestWait.AssertEventuallyAsync(
                () => server.UdpConnector.Calls == 2 && server.UdpAuthorizer.Calls == 2
                    && server.UdpConnector.Connections.Count == 2 && server.UdpEchoV4.ReceivedDatagrams == 2,
                "The numeric UDP flow did not share the association with the domain flow.",
                cancellationToken: cancellationToken);
            Assert.Null(server.UdpEchoV4.UnexpectedError);
        }

        await TestWait.AssertEventuallyAsync(
            () => server.UdpConnector.Connections.Count == 2
                && server.UdpConnector.OpenConnections == 0
                && server.UdpConnector.DisposedConnections == 2,
            "Closing the SOCKS5 UDP association did not dispose both the domain and numeric exit flows.",
            cancellationToken: cancellationToken);
        Assert.False(child.HasExited, "The compiled CLI exited after handling a domain UDP flow.");
        AssertTokenNotLeaked(child, server.Token);
        int exitCode = await child.StopAsync(TimeSpan.FromSeconds(20));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(0, exitCode);
            Assert.Contains("run: stopping", child.StandardOutput);
            Assert.Contains("run: stopped", child.StandardOutput);
        }
        Assert.Contains("exit: edge-a state=Connected carrier=T1TlsHttp2", child.StandardOutput);
        AssertTokenNotLeaked(child, server.Token);
    }

    [Tls13PlatformFact]
    public async Task Compiled_cli_blocks_domain_udp_answered_with_loopback_before_exit_authorization()
    {
        await AssertProtectedDomainUdpAnswerIsBlockedAsync(
            IPAddress.Loopback, "TSUBASA_V1_CLI_E2E_UDP_LOOPBACK_DNS_TOKEN");
    }

    [Tls13PlatformFact]
    public async Task Compiled_cli_blocks_domain_udp_answered_with_private_address_before_exit_authorization()
    {
        await AssertProtectedDomainUdpAnswerIsBlockedAsync(
            IPAddress.Parse("10.0.0.7"), "TSUBASA_V1_CLI_E2E_UDP_PRIVATE_DNS_TOKEN");
    }

    private static async Task AssertProtectedDomainUdpAnswerIsBlockedAsync(
        IPAddress answer, string tokenEnvironmentName)
    {
        await using CliEndToEndServer server = await CliEndToEndServer.StartAsync();
        await using var dns = new CliEndToEndDnsServer(answer);
        using var workspace = new CliEndToEndWorkspace();
        using var timeout = new CancellationTokenSource(NetworkTimeout);
        CancellationToken cancellationToken = timeout.Token;

        int proxyPort = ReserveLoopbackPort();
        JsonObject document = CreateClientConfiguration(
            proxyPort, server.ServerPort, "environment", tokenEnvironmentName);
        AddCustomUdpDns(document, dns.Port);
        string configPath = workspace.WriteText("client.json", document.ToJsonString());
        string trustRootPath = workspace.WriteText("trust.pem", server.TrustRoot.ExportCertificatePem() + Environment.NewLine);
        var childEnvironment = new Dictionary<string, string> { [tokenEnvironmentName] = server.Token };
        await using CliChildProcess child = CliChildProcess.Start(configPath, trustRootPath, environment: childEnvironment);
        int announcedPort = await child.WaitForListeningAsync(NetworkTimeout, cancellationToken);
        Assert.Equal(proxyPort, announcedPort);

        using (CliSocks5UdpAssociation association = await CliSocks5UdpAssociation.CreateAsync(proxyPort, cancellationToken))
        {
            await association.SendDomainAsync(
                CliEndToEndDnsServer.SocksDomain, server.UdpEchoV4.Port,
                EndToEndWireClient.CreatePayload(211), cancellationToken);
            await TestWait.AssertEventuallyAsync(
                () => dns.QueryCount >= 2,
                "The protected domain UDP target was not resolved through the configured custom DNS server.",
                cancellationToken: cancellationToken);
            Assert.Contains(DnsRecordType.A, dns.QueryTypes);
            Assert.Contains(DnsRecordType.AAAA, dns.QueryTypes);
            Assert.Null(await association.TryReceiveAsync(TimeSpan.FromMilliseconds(800), cancellationToken));

            // The DNS answer is re-evaluated by the real policy. A protected answer must not reach
            // the exit authorizer, connector, echo, or any direct fallback.
            Assert.Equal(0, server.UdpAuthorizer.Calls);
            Assert.Equal(0, server.UdpConnector.Calls);
            Assert.Equal(0, server.UdpEchoV4.ReceivedDatagrams);
            Assert.False(child.HasExited, "The compiled CLI exited after rejecting a protected DNS answer for UDP.");

            // The association and its other destinations remain usable after the denial.
            byte[] allowedPayload = EndToEndWireClient.CreatePayload(277);
            await association.SendAsync(CliUdpTargets.Ipv4, server.UdpEchoV4.Port, allowedPayload, cancellationToken);
            CliSocks5UdpReply reply = await association.ReceiveAsync(cancellationToken);
            Assert.Equal(CliUdpTargets.Ipv4, reply.Address);
            Assert.Null(reply.Domain);
            Assert.Equal(allowedPayload, reply.Payload);
            await TestWait.AssertEventuallyAsync(
                () => server.UdpConnector.Calls == 1 && server.UdpAuthorizer.Calls == 1
                    && server.UdpConnector.Connections.Count == 1 && server.UdpEchoV4.ReceivedDatagrams == 1,
                "A public numeric UDP destination did not reach the exit after the protected DNS answer was rejected.",
                cancellationToken: cancellationToken);
            Assert.DoesNotContain(server.UdpAuthorizer.CallLog, call => call.Request.DestinationAddress.Equals(answer));
            Assert.Empty(dns.ServerErrors);
        }

        await TestWait.AssertEventuallyAsync(
            () => server.UdpConnector.Connections.Count == 1
                && server.UdpConnector.OpenConnections == 0
                && server.UdpConnector.DisposedConnections == 1,
            "The allowed UDP flow was not cleaned up when its association closed.",
            cancellationToken: cancellationToken);
        AssertTokenNotLeaked(child, server.Token);
        int exitCode = await child.StopAsync(TimeSpan.FromSeconds(20));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(0, exitCode);
            Assert.Contains("run: stopping", child.StandardOutput);
            Assert.Contains("run: stopped", child.StandardOutput);
        }
        Assert.Contains("exit: edge-a state=Connected carrier=T1TlsHttp2", child.StandardOutput);
        AssertTokenNotLeaked(child, server.Token);
    }
}
