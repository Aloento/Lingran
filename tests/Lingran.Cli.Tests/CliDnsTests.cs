using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Lingran.ClientHost;
using Lingran.ClientHost.Tests;
using Lingran.Config;
using Lingran.Dns;
using Lingran.Exit;

namespace Lingran.Cli.Tests;

public sealed class CliDnsTests
{
    [Fact]
    public async Task Check_config_accepts_custom_udp_dns_without_starting_a_listener_or_queries()
    {
        await using var dnsServer = new LoopbackUdpDnsServer((_, _) => ValueTask.FromResult<DnsMessage?>(null));
        using var directory = new CliTempDirectory();
        int port = ClientHostTestData.ReserveLoopbackPort();
        string path = directory.WriteConfig(CliTestConfig.WithLoopbackUdpDns(CliTestConfig.SingleNode(port: port), dnsServer.Port));

        CliHarnessResult check = await CliHarness.RunAsync(["check-config", "--config", path]);

        Assert.Equal(0, check.ExitCode);
        Assert.Equal("", check.StandardError);
        Assert.Contains("check-config: accepted", check.StandardOutput);
        Assert.Contains("carrier: StreamCore → FastTCP raw → TLS-TCP fallback", check.StandardOutput);
        Assert.Contains("dns: custom in-process", check.StandardOutput);
        Assert.Equal(0, dnsServer.QueryCount);
        ClientHostTestData.AssertLoopbackPortAvailable(port);
    }

    [Fact]
    public async Task Check_secrets_composes_streamcore_with_custom_dns_without_starting_a_listener_or_queries()
    {
        await using var dnsServer = new LoopbackUdpDnsServer((_, _) => ValueTask.FromResult<DnsMessage?>(null));
        using var directory = new CliTempDirectory();
        int port = ClientHostTestData.ReserveLoopbackPort();
        string token = ClientHostTestData.CreateSyntheticToken();
        using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, token);
        string path = directory.WriteConfig(CliTestConfig.WithLoopbackUdpDns(CliTestConfig.SingleNode(port: port), dnsServer.Port));
        string trustRoot = CliNativeTestSupport.WriteTrustRoot(directory);

        CliHarnessResult secrets = await CliHarness.RunAsync(
            ["check-config", "--config", path, "--check-secrets", "--trust-root", trustRoot]);

        Assert.Equal(0, secrets.ExitCode);
        Assert.Contains("warning: cli.fasttcp_raw_skipped", secrets.StandardError, StringComparison.Ordinal);
        Assert.Contains("StreamCore/TLS-TCP", secrets.StandardError, StringComparison.Ordinal);
        Assert.Contains("dns: custom in-process", secrets.StandardOutput);
        Assert.Contains("carrier: StreamCore → FastTCP raw → TLS-TCP fallback", secrets.StandardOutput);
        Assert.Contains("secrets: resolved", secrets.StandardOutput);
        Assert.Contains("composition: accepted", secrets.StandardOutput);
        Assert.DoesNotContain(token, secrets.AllOutput);
        Assert.Equal(0, dnsServer.QueryCount);
        Assert.Empty(dnsServer.ServerErrors);
        ClientHostTestData.AssertLoopbackPortAvailable(port);
    }

    [Fact]
    public void Loader_keeps_custom_dns_but_numeric_and_system_dns_have_no_custom_runtime()
    {
        CliConfigLoadResult numeric = CliConfigLoader.Parse(System.Text.Encoding.UTF8.GetBytes(CliTestConfig.SingleNode().ToJsonString()));
        Assert.True(numeric.IsValid);
        Assert.False(numeric.Config!.HasCustomDns);
        Assert.Equal(DnsMode.System, numeric.Config.Dns.Mode);

        JsonObject system = CliTestConfig.SingleNode();
        system["dns"] = new JsonObject { ["mode"] = "system" };
        CliConfigLoadResult systemResult = CliConfigLoader.Parse(System.Text.Encoding.UTF8.GetBytes(system.ToJsonString()));
        Assert.True(systemResult.IsValid);
        Assert.False(systemResult.Config!.HasCustomDns);

        JsonObject custom = CliTestConfig.WithLoopbackUdpDns(CliTestConfig.SingleNode(), 53);
        CliConfigLoadResult customResult = CliConfigLoader.Parse(System.Text.Encoding.UTF8.GetBytes(custom.ToJsonString()));
        Assert.True(customResult.IsValid);
        Assert.True(customResult.Config!.HasCustomDns);
        Assert.Equal("loopback-dns", customResult.Config.Dns.DefaultPool);
        Assert.Single(customResult.Config.Dns.Pools);
    }

    [Fact]
    public async Task Fake_ip_is_rejected_typed_before_secrets_or_listening()
    {
        await using var dnsServer = new LoopbackUdpDnsServer((_, _) => ValueTask.FromResult<DnsMessage?>(null));
        using var directory = new CliTempDirectory();
        int port = ClientHostTestData.ReserveLoopbackPort();
        using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, null);
        string path = directory.WriteConfig(
            CliTestConfig.WithLoopbackUdpDns(CliTestConfig.SingleNode(port: port), dnsServer.Port, fakeIp: true));

        CliHarnessResult check = await CliHarness.RunAsync(["check-config", "--config", path, "--check-secrets"]);

        Assert.Equal(1, check.ExitCode);
        Assert.Equal("", check.StandardOutput);
        Assert.Contains("error: cli.dns_fakeip_unsupported [$.dns.fakeIp]", check.StandardError);
        Assert.Contains("check-config: rejected", check.StandardError);
        Assert.DoesNotContain("cli.secret_", check.StandardError);

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        CliHarnessResult run = await CliHarness.RunAsync(["run", "--config", path], timeout.Token);

        Assert.Equal(1, run.ExitCode);
        Assert.Equal("", run.StandardOutput);
        Assert.Contains("error: cli.dns_fakeip_unsupported [$.dns.fakeIp]", run.StandardError);
        Assert.Contains("run: rejected", run.StandardError);
        Assert.DoesNotContain("run: starting", run.AllOutput);
        Assert.DoesNotContain("cli.secret_", run.StandardError);
        Assert.Equal(0, dnsServer.QueryCount);
        ClientHostTestData.AssertLoopbackPortAvailable(port);
    }

    [Theory]
    [InlineData("[{ \"type\": \"doh\", \"url\": \"https://dns.example.test/dns-query\" }]")]
    [InlineData("[{ \"type\": \"dot\", \"host\": \"dns.example.test\", \"port\": 853 }]")]
    public async Task Encrypted_dns_without_an_explicit_dns_trust_root_is_rejected_before_secrets(string upstreams)
    {
        using var directory = new CliTempDirectory();
        using var environment = new CliEnvironmentScope(CliTestConfig.EnvironmentNameA, null);
        using X509Certificate2 certificate = CreateCertificate("cli-dns-required");
        string carrierRoot = directory.WriteText("carrier-root.pem", certificate.ExportCertificatePem());
        string path = directory.WriteConfig(CliTestConfig.WithCustomDnsUpstreams(CliTestConfig.SingleNode(), upstreams));

        CliHarnessResult check = await CliHarness.RunAsync(["check-config", "--config", path, "--check-secrets"]);

        Assert.Equal(1, check.ExitCode);
        Assert.Equal("", check.StandardOutput);
        Assert.Contains("error: cli.dns_trust_root_required [$.dns.pools[0].upstreams[0]]", check.StandardError);
        Assert.Contains("check-config: rejected", check.StandardError);
        Assert.DoesNotContain("cli.secret_", check.StandardError);
        Assert.DoesNotContain("dns.example.test", check.AllOutput);

        CliHarnessResult run = await CliHarness.RunAsync(["run", "--config", path]);

        Assert.Equal(1, run.ExitCode);
        Assert.Equal("", run.StandardOutput);
        Assert.Contains("error: cli.dns_trust_root_required [$.dns.pools[0].upstreams[0]]", run.StandardError);
        Assert.Contains("run: rejected", run.StandardError);
        Assert.DoesNotContain("run: starting", run.AllOutput);
        Assert.DoesNotContain("dns.example.test", run.AllOutput);

        // The carrier's TLS trust root has a different role and never satisfies the DNS role.
        CliHarnessResult carrierOnly = await CliHarness.RunAsync([
            "check-config", "--config", path, "--trust-root", carrierRoot,
        ]);
        Assert.Equal(1, carrierOnly.ExitCode);
        Assert.Contains("error: cli.dns_trust_root_required [$.dns.pools[0].upstreams[0]]", carrierOnly.StandardError);
        Assert.DoesNotContain("dns.example.test", carrierOnly.AllOutput);
    }

    [Theory]
    [InlineData("[{ \"type\": \"doh\", \"url\": \"https://dns.example.test/dns-query\" }]")]
    [InlineData("[{ \"type\": \"dot\", \"host\": \"dns.example.test\", \"port\": 853 }]")]
    public async Task Hostname_encrypted_dns_fails_typed_without_bootstrap_configuration(string upstreams)
    {
        using var directory = new CliTempDirectory();
        using X509Certificate2 certificate = CreateCertificate("cli-dns-bootstrap");
        string dnsRoot = directory.WriteText("dns-root.pem", certificate.ExportCertificatePem());
        string path = directory.WriteConfig(CliTestConfig.WithCustomDnsUpstreams(CliTestConfig.SingleNode(), upstreams));

        CliHarnessResult check = await CliHarness.RunAsync([
            "check-config", "--config", path, "--dns-trust-root", dnsRoot,
        ]);

        Assert.Equal(1, check.ExitCode);
        Assert.Equal("", check.StandardOutput);
        Assert.Contains("error: cli.dns_host_rejected [$.dns]", check.StandardError);
        Assert.Contains("bootstrap_required", check.StandardError);
        Assert.Contains("check-config: rejected", check.StandardError);
        Assert.DoesNotContain("dns.example.test", check.AllOutput);
        Assert.DoesNotContain(dnsRoot, check.AllOutput);
    }

    [Theory]
    [InlineData("[{ \"type\": \"doh\", \"url\": \"https://192.0.2.53/dns-query\" }]")]
    [InlineData("[{ \"type\": \"dot\", \"host\": \"192.0.2.53\", \"port\": 853 }]")]
    public async Task Ip_literal_encrypted_dns_is_accepted_with_an_explicit_dns_trust_root(string upstreams)
    {
        using var directory = new CliTempDirectory();
        using X509Certificate2 certificate = CreateCertificate("cli-dns-literal");
        string dnsRoot = directory.WriteText("dns-root.pem", certificate.ExportCertificatePem());
        string path = directory.WriteConfig(CliTestConfig.WithCustomDnsUpstreams(CliTestConfig.SingleNode(), upstreams));

        CliHarnessResult check = await CliHarness.RunAsync([
            "check-config", "--config", path, "--dns-trust-root", dnsRoot,
        ]);

        Assert.Equal(0, check.ExitCode);
        Assert.Equal("", check.StandardError);
        Assert.Contains("check-config: accepted", check.StandardOutput);
        Assert.Contains("dns: custom in-process", check.StandardOutput);
        Assert.DoesNotContain(dnsRoot, check.AllOutput);
    }

    [Fact]
    public async Task Dns_trust_root_is_strict_and_only_valid_with_custom_dns()
    {
        await using var dnsServer = new LoopbackUdpDnsServer((_, _) => ValueTask.FromResult<DnsMessage?>(null));
        using var directory = new CliTempDirectory();
        using X509Certificate2 certificate = CreateCertificate("cli-dns-option");
        string validRoot = directory.WriteText("dns-root.pem", certificate.ExportCertificatePem());
        string numericPath = directory.WriteText("numeric.json",
            CliTestConfig.SingleNode(port: ClientHostTestData.ReserveLoopbackPort()).ToJsonString());
        string customPath = directory.WriteText("custom.json",
            CliTestConfig.WithLoopbackUdpDns(CliTestConfig.SingleNode(port: ClientHostTestData.ReserveLoopbackPort()), dnsServer.Port).ToJsonString());

        CliHarnessResult unexpected = await CliHarness.RunAsync([
            "check-config", "--config", numericPath, "--dns-trust-root", validRoot,
        ]);
        Assert.Equal(1, unexpected.ExitCode);
        Assert.Equal("", unexpected.StandardOutput);
        Assert.Contains("error: cli.dns_trust_root_unexpected [$]", unexpected.StandardError);
        Assert.DoesNotContain(validRoot, unexpected.AllOutput);

        string invalidRoot = directory.WriteText("invalid-dns-root.pem", "not a certificate");
        CliHarnessResult invalid = await CliHarness.RunAsync([
            "check-config", "--config", customPath, "--dns-trust-root", invalidRoot,
        ]);
        Assert.Equal(1, invalid.ExitCode);
        Assert.Equal("", invalid.StandardOutput);
        Assert.Contains("error: cli.dns_trust_root_invalid [$]", invalid.StandardError);
        Assert.Contains("check-config: rejected", invalid.StandardError);
        Assert.DoesNotContain(invalidRoot, invalid.AllOutput);

        string missingRoot = Path.Combine(directory.Root, "missing-dns-root.pem");
        CliHarnessResult missing = await CliHarness.RunAsync([
            "check-config", "--config", customPath, "--dns-trust-root", missingRoot,
        ]);
        Assert.Equal(1, missing.ExitCode);
        Assert.Equal("", missing.StandardOutput);
        Assert.Contains("error: cli.dns_trust_root_unreadable [$]", missing.StandardError);
        Assert.DoesNotContain(missingRoot, missing.AllOutput);

        CliHarnessResult accepted = await CliHarness.RunAsync([
            "check-config", "--config", customPath, "--dns-trust-root", validRoot,
        ]);
        Assert.Equal(0, accepted.ExitCode);
        Assert.Equal("", accepted.StandardError);
        Assert.Contains("dns: custom in-process", accepted.StandardOutput);
        Assert.Equal(0, dnsServer.QueryCount);

        CliHarnessResult duplicate = await CliHarness.RunAsync([
            "check-config", "--config", customPath, "--dns-trust-root", validRoot, "--dns-trust-root", validRoot,
        ]);
        Assert.Equal(2, duplicate.ExitCode);
        Assert.Contains("--dns-trust-root may be specified only once.", duplicate.StandardError);

        CliHarnessResult noValue = await CliHarness.RunAsync([
            "check-config", "--config", customPath, "--dns-trust-root",
        ]);
        Assert.Equal(2, noValue.ExitCode);
        Assert.Contains("--dns-trust-root requires a non-empty PEM file path.", noValue.StandardError);

        CliHarnessResult help = await CliHarness.RunAsync(["help"]);
        Assert.Equal(0, help.ExitCode);
        Assert.Contains("--dns-trust-root <file>", help.StandardOutput);
        Assert.Contains("platform trust store is never", help.StandardOutput);
    }

    [Fact]
    public async Task Custom_dns_with_an_unwired_capability_is_rejected_before_dns_runtime_creation()
    {
        await using var dnsServer = new LoopbackUdpDnsServer((_, _) => ValueTask.FromResult<DnsMessage?>(null));
        using var directory = new CliTempDirectory();
        int port = ClientHostTestData.ReserveLoopbackPort();
        JsonObject document = CliTestConfig.WithUnwiredFeatures(
            CliTestConfig.WithLoopbackUdpDns(CliTestConfig.SingleNode(port: port), dnsServer.Port));
        string path = directory.WriteConfig(document);

        CliHarnessResult check = await CliHarness.RunAsync(["check-config", "--config", path]);
        Assert.Equal(1, check.ExitCode);
        Assert.Equal("", check.StandardOutput);
        Assert.Contains("error: client_host.unsupported_capability [$.lanShare.enabled]", check.StandardError);
        Assert.DoesNotContain("cli.dns_", check.StandardError);
        Assert.DoesNotContain("dns: custom in-process", check.AllOutput);
        Assert.Equal(0, dnsServer.QueryCount);
        ClientHostTestData.AssertLoopbackPortAvailable(port);
    }

    [Fact]
    public async Task Cli_owned_dns_host_serves_socks5_and_http_connect_domains_through_the_connector_seam()
    {
        await using var dnsServer = new LoopbackUdpDnsServer((query, _) =>
            query.Questions.Count == 0 ? ValueTask.FromResult<DnsMessage?>(null) : DomainDns.Answer(query, query.Questions[0].Type));
        (CliDnsRuntime? created, CliDiagnostic? diagnostic) = CliDnsRuntime.Create(LoopbackDnsConfig(dnsServer.Port), null);
        Assert.NotNull(created);
        Assert.Null(diagnostic);
        CliDnsRuntime runtime = created!;
        try
        {
            await using HostBuild build = await ClientHostTestData.CreateHostAsync(
                options: ClientHostTestData.CreateOptions(domainResolver: runtime.Resolver));
            await build.Host.StartAsync();
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            CancellationToken cancellationToken = timeout.Token;
            Assert.Equal(0, dnsServer.QueryCount);

            (TcpClient socksClient, byte socksReply) = await ClientHostWireClient.Socks5Async(
                build.Port, domain: DomainNames.Dual, destinationPort: 8443, cancellationToken: cancellationToken);
            using (socksClient)
            {
                Assert.Equal(0, socksReply);
                byte[] payload = ClientHostWireClient.CreatePayload(128);
                NetworkStream stream = socksClient.GetStream();
                await stream.WriteAsync(payload, cancellationToken);
                byte[] echo = new byte[payload.Length];
                await ClientHostWireClient.ReadExactlyAsync(stream, echo, cancellationToken);
                Assert.Equal(payload, echo);
            }

            TcpExitRequest? request = build.Factory.LastExitRequest;
            Assert.NotNull(request);
            Assert.Equal(IPAddress.Parse("203.0.113.10"), request.DestinationAddress);
            Assert.Equal(8443, request.DestinationPort);
            Assert.Equal(1, build.Factory.AcceptedFlowCount);
            Assert.True(dnsServer.QueryCount >= 2);
            Assert.Contains(DnsRecordType.A, dnsServer.QueryTypes);
            Assert.Contains(DnsRecordType.AAAA, dnsServer.QueryTypes);
            Assert.Empty(dnsServer.ServerErrors);
            int queriesAfterSocks = dnsServer.QueryCount;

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
            Assert.True(dnsServer.QueryCount > queriesAfterSocks);
            Assert.Empty(dnsServer.ServerErrors);
        }
        finally
        {
            await runtime.DisposeAsync();
            await runtime.DisposeAsync();
        }

        ClientHostDomainResolution afterDispose = await runtime.Resolver.ResolveAsync(DomainNames.Dual);
        Assert.Equal(ClientHostDomainResolutionStatus.Failed, afterDispose.Status);
        Assert.Empty(afterDispose.Addresses);
    }

    [Fact]
    public async Task Without_custom_dns_domain_targets_are_denied_while_numeric_targets_still_work()
    {
        await using HostBuild build = await ClientHostTestData.CreateHostAsync();
        await build.Host.StartAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        CancellationToken cancellationToken = timeout.Token;

        (TcpClient denied, byte socksReply) = await ClientHostWireClient.Socks5Async(
            build.Port, domain: DomainNames.Dual, destinationPort: 443, cancellationToken: cancellationToken);
        using (denied)
            Assert.Equal(2, socksReply);

        (TcpClient deniedHttp, string deniedHeader) = await ClientHostWireClient.HttpConnectAsync(
            build.Port, DomainNames.Dual + ":443", cancellationToken);
        using (deniedHttp)
            Assert.StartsWith("HTTP/1.1 403 Forbidden\r\n", deniedHeader);

        Assert.Equal(0, build.Factory.AcceptedFlowCount);
        Assert.Null(build.Factory.LastExitRequest);

        (TcpClient numeric, byte numericReply) = await ClientHostWireClient.Socks5Async(
            build.Port, address: IPAddress.Parse("203.0.113.10"), destinationPort: 8443, cancellationToken: cancellationToken);
        using (numeric)
        {
            Assert.Equal(0, numericReply);
            byte[] payload = ClientHostWireClient.CreatePayload(64);
            NetworkStream stream = numeric.GetStream();
            await stream.WriteAsync(payload, cancellationToken);
            byte[] echo = new byte[payload.Length];
            await ClientHostWireClient.ReadExactlyAsync(stream, echo, cancellationToken);
            Assert.Equal(payload, echo);
        }

        Assert.Equal(1, build.Factory.AcceptedFlowCount);
        Assert.Equal(IPAddress.Parse("203.0.113.10"), build.Factory.LastExitRequest!.DestinationAddress);
        Assert.Equal(8443, build.Factory.LastExitRequest!.DestinationPort);
    }

    private static DnsConfig LoopbackDnsConfig(int port) => new()
    {
        Mode = DnsMode.Custom,
        Pools =
        [
            new DnsPoolConfig
            {
                Id = "cli-dns-test",
                Upstreams =
                [
                    new DnsUpstreamConfig
                    {
                        Type = DnsUpstreamKind.Udp,
                        Address = IPAddress.Loopback.ToString(),
                        Port = port,
                    },
                ],
            },
        ],
        DefaultPool = "cli-dns-test",
    };

    private static X509Certificate2 CreateCertificate(string commonName)
    {
        using RSA rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=" + commonName, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddDays(7));
    }
}
