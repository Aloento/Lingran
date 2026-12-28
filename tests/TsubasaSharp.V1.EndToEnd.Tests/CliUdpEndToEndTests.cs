using System.Net;
using System.Text.Json.Nodes;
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
    public async Task Compiled_cli_rejects_domain_udp_without_dns_query_even_when_custom_dns_is_configured()
    {
        await using CliEndToEndServer server = await CliEndToEndServer.StartAsync();
        await using var dns = new CliEndToEndDnsServer(TcpExitEndToEndHost.RoutedDestination);
        using var workspace = new CliEndToEndWorkspace();
        using var timeout = new CancellationTokenSource(NetworkTimeout);
        CancellationToken cancellationToken = timeout.Token;
        const string tokenEnvironmentName = "TSUBASA_V1_CLI_E2E_UDP_DNS_TOKEN";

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
            await association.SendDomainAsync(
                CliEndToEndDnsServer.SocksDomain, server.UdpEchoV4.Port,
                EndToEndWireClient.CreatePayload(193), cancellationToken);
            Assert.Null(await association.TryReceiveAsync(TimeSpan.FromMilliseconds(800), cancellationToken));
            Assert.Equal(0, dns.QueryCount);
            Assert.Equal(0, server.UdpAuthorizer.Calls);
            Assert.Equal(0, server.UdpConnector.Calls);
            Assert.Equal(0, server.UdpEchoV4.ReceivedDatagrams);

            byte[] numericPayload = EndToEndWireClient.CreatePayload(257);
            await association.SendAsync(CliUdpTargets.Ipv4, server.UdpEchoV4.Port, numericPayload, cancellationToken);
            CliSocks5UdpReply numericReply = await association.ReceiveAsync(cancellationToken);
            Assert.Equal(CliUdpTargets.Ipv4, numericReply.Address);
            Assert.Equal(server.UdpEchoV4.Port, numericReply.Port);
            Assert.Equal(numericPayload, numericReply.Payload);
            await TestWait.AssertEventuallyAsync(
                () => server.UdpConnector.Calls == 1 && server.UdpAuthorizer.Calls == 1,
                "A numeric UDP destination did not use the configured exit while custom DNS was present.",
                cancellationToken: cancellationToken);
            Assert.Equal(0, dns.QueryCount);
        }

        await TestWait.AssertEventuallyAsync(
            () => server.UdpConnector.Connections.Count == 1 && server.UdpConnector.OpenConnections == 0,
            "The numeric UDP exit flow was not disposed when its association closed.",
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
    public async Task Compiled_cli_fail_closes_protected_udp_destinations_without_bypass_or_authorization()
    {
        await using CliEndToEndServer server = await CliEndToEndServer.StartAsync();
        using var workspace = new CliEndToEndWorkspace();
        using var timeout = new CancellationTokenSource(NetworkTimeout);
        CancellationToken cancellationToken = timeout.Token;
        const string tokenEnvironmentName = "TSUBASA_V1_CLI_E2E_UDP_PROTECTED_TOKEN";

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
            // These loopback echoes would answer immediately if the protected destination were sent directly.
            await association.SendAsync(IPAddress.Loopback, server.UdpEchoV4.Port,
                EndToEndWireClient.CreatePayload(129), cancellationToken);
            Assert.Null(await association.TryReceiveAsync(TimeSpan.FromMilliseconds(800), cancellationToken));
            if (server.UdpEchoV6 is not null)
            {
                await association.SendAsync(IPAddress.IPv6Loopback, server.UdpEchoV6.Port,
                    EndToEndWireClient.CreatePayload(77), cancellationToken);
                Assert.Null(await association.TryReceiveAsync(TimeSpan.FromMilliseconds(800), cancellationToken));
            }
            Assert.Equal(0, server.UdpAuthorizer.Calls);
            Assert.Equal(0, server.UdpConnector.Calls);
            Assert.Equal(0, server.UdpEchoV4.ReceivedDatagrams);
            Assert.True(server.UdpEchoV6 is null || server.UdpEchoV6.ReceivedDatagrams == 0);

            // The same association still works for a public numeric destination permitted by policy.
            byte[] allowedPayload = EndToEndWireClient.CreatePayload(211);
            await association.SendAsync(CliUdpTargets.Ipv4, server.UdpEchoV4.Port, allowedPayload, cancellationToken);
            CliSocks5UdpReply reply = await association.ReceiveAsync(cancellationToken);
            Assert.Equal(CliUdpTargets.Ipv4, reply.Address);
            Assert.Equal(allowedPayload, reply.Payload);
            await TestWait.AssertEventuallyAsync(
                () => server.UdpConnector.Calls == 1 && server.UdpAuthorizer.Calls == 1,
                "The allowed numeric UDP destination did not reach the exit after the protected destinations were rejected.",
                cancellationToken: cancellationToken);
        }

        await TestWait.AssertEventuallyAsync(
            () => server.UdpConnector.Connections.Count == 1 && server.UdpConnector.OpenConnections == 0,
            "The allowed UDP flow was not cleaned up when its association closed.",
            cancellationToken: cancellationToken);
        Assert.False(child.HasExited, "The compiled CLI crashed after a protected UDP destination was rejected.");
        Assert.Contains("exit: edge-a state=Connected carrier=T1TlsHttp2", child.StandardOutput);
        int exitCode = await child.StopAsync(TimeSpan.FromSeconds(20));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(0, exitCode);
            Assert.Contains("run: stopping", child.StandardOutput);
            Assert.Contains("run: stopped", child.StandardOutput);
        }
        AssertTokenNotLeaked(child, server.Token);
    }
}
