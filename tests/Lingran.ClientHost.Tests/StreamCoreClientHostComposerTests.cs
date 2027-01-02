using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Lingran.ClientHost;
using Lingran.StreamCore.Client;
using Lingran.StreamCore.Security;

namespace Lingran.ClientHost.Tests;

public sealed class StreamCoreClientHostComposerTests
{
    private static X509Certificate2 CreateTrustRoot()
    {
        using RSA rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=streamcore-client-test-root", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddDays(7));
    }

    private static async Task<(ClientHostPlan Plan, ClientHostSecrets Secrets, TestOnlySecretResolver Resolver)> LoadAsync()
    {
        ClientHostPlan plan = ClientHostTestData.LoadPlan(ClientHostTestData.ReserveLoopbackPort());
        var resolver = new TestOnlySecretResolver();
        ClientHostSecretResult result = await ClientHostSecretLoader.ResolveAsync(plan, resolver);
        Assert.True(result.IsValid, string.Join(" | ", result.Diagnostics));
        return (plan, result.GetSecretsOrThrow(), resolver);
    }

    private static ClientHostPlan ReplaceNodes(ClientHostPlan plan, params ClientHostNode[] nodes) =>
        new(plan.LocalProxyEndPoint, nodes, plan.Pools, plan.DefaultPoolId, plan.RuleSetIds);

    [Fact]
    public void Client_options_udp_socket_buffers_have_bounded_defaults_and_validate_overrides()
    {
        using X509Certificate2 root = CreateTrustRoot();
        var defaults = new StreamCoreClientOptions { TrustRoots = [root] };
        defaults.Validate();
        Assert.Equal(4 << 20, defaults.SocketReceiveBufferBytes);
        Assert.Equal(4 << 20, defaults.SocketSendBufferBytes);
        var osDefault = new StreamCoreClientOptions { TrustRoots = [root], SocketReceiveBufferBytes = 0, SocketSendBufferBytes = 0 };
        osDefault.Validate();
        var custom = new StreamCoreClientOptions { TrustRoots = [root], SocketReceiveBufferBytes = 1 << 20, SocketSendBufferBytes = 2 << 20 };
        custom.Validate();
        Assert.Equal(1 << 20, custom.SocketReceiveBufferBytes);
        Assert.Equal(2 << 20, custom.SocketSendBufferBytes);
        Assert.Throws<ArgumentOutOfRangeException>(() => new StreamCoreClientOptions { TrustRoots = [root], SocketReceiveBufferBytes = -1 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new StreamCoreClientOptions { TrustRoots = [root], SocketReceiveBufferBytes = (1 << 30) + 1 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new StreamCoreClientOptions { TrustRoots = [root], SocketSendBufferBytes = -1 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new StreamCoreClientOptions { TrustRoots = [root], SocketSendBufferBytes = (1 << 30) + 1 }.Validate());
    }

    [Fact]
    public void Relay_socket_buffer_option_is_optional_and_bounded()
    {
        var defaults = new ClientHostOptions();
        defaults.Validate();
        Assert.Equal(0, defaults.RelaySocketBufferBytes);
        Assert.Equal(0, defaults.RelayReceiveSocketBufferBytes);
        Assert.Equal(0, defaults.RelayReceiveSocketBufferSteadyBytes);
        Assert.Equal(0, defaults.RelayReceiveSocketBufferRampMilliseconds);
        Assert.Equal(0, defaults.RelayReceiveSocketBufferRampAfterBytes);
        new ClientHostOptions { RelaySocketBufferBytes = 128 << 10 }.Validate();
        new ClientHostOptions { RelayReceiveSocketBufferBytes = 32 << 10 }.Validate();
        new ClientHostOptions { RelayReceiveSocketBufferBytes = 32 << 10, RelayReceiveSocketBufferSteadyBytes = 128 << 10, RelayReceiveSocketBufferRampMilliseconds = 1000 }.Validate();
        new ClientHostOptions { RelayReceiveSocketBufferBytes = 32 << 10, RelayReceiveSocketBufferSteadyBytes = 128 << 10, RelayReceiveSocketBufferRampAfterBytes = 8 << 20 }.Validate();
        Assert.Throws<ArgumentOutOfRangeException>(() => new ClientHostOptions { RelaySocketBufferBytes = 1024 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ClientHostOptions { RelaySocketBufferBytes = (16 << 20) + 1 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ClientHostOptions { RelayReceiveSocketBufferBytes = 1024 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ClientHostOptions { RelayReceiveSocketBufferBytes = (16 << 20) + 1 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ClientHostOptions { RelayReceiveSocketBufferSteadyBytes = 4095, RelayReceiveSocketBufferRampMilliseconds = 100 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ClientHostOptions { RelayReceiveSocketBufferRampMilliseconds = 60_001 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ClientHostOptions { RelayReceiveSocketBufferRampAfterBytes = 4095 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ClientHostOptions { RelayReceiveSocketBufferRampAfterBytes = (256 << 20) + 1 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ClientHostOptions { RelayReceiveSocketBufferSteadyBytes = 128 << 10 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ClientHostOptions { RelayReceiveSocketBufferBytes = 64 << 10, RelayReceiveSocketBufferSteadyBytes = 32 << 10, RelayReceiveSocketBufferRampMilliseconds = 100 }.Validate());
    }

    [Fact]
    public async Task Composer_binds_streamcore_exit_and_same_credential_seam_per_node_without_network_io()
    {
        using X509Certificate2 root = CreateTrustRoot();
        (ClientHostPlan plan, ClientHostSecrets secrets, TestOnlySecretResolver resolver) = await LoadAsync();
        try
        {
            var options = new StreamCoreClientOptions { TrustRoots = [root] };
            IReadOnlyList<StreamCoreNodeBinding> bindings = StreamCoreClientHostComposer.Bind(plan, secrets, options);
            StreamCoreNodeBinding binding = Assert.Single(bindings);
            Assert.Equal(ClientHostTestData.NodeId, binding.NodeId);
            Assert.Equal(plan.Nodes[0].Endpoint, binding.Endpoint);
            Assert.Equal(plan.Nodes[0].ServerName ?? binding.Endpoint.DnsSafeHost, binding.ServerName);
            Assert.Equal(ClientCarrierKind.StreamCore, binding.Session.CarrierKind);
            Assert.Equal(ClientHostTestData.NodeId, binding.Session.NodeId);
            Assert.Equal(ClientHostTestData.NodeId, binding.Exit.NodeId);
            Assert.Same(binding.Session, binding.Exit.DirectTcpExit);
            Assert.NotEqual(ClientRuntimeState.Connected, binding.Session.State);
            Assert.Equal(1, resolver.Calls);

            IReadOnlyList<ClientHostExit> exits = StreamCoreClientHostComposer.BindExits(plan, secrets, options);
            StreamCoreExitSession second = Assert.IsType<StreamCoreExitSession>(Assert.Single(exits).DirectTcpExit);
            Assert.Equal(binding.Session.NodeId, second.NodeId);
            Assert.Equal(binding.Session.ServerName, second.ServerName);
            Assert.NotSame(binding.Session, second);
        }
        finally
        {
            secrets.Dispose();
        }
    }

    [Fact]
    public async Task Composer_create_host_builds_real_client_host_with_streamcore_exits_and_disposes_cleanly()
    {
        using X509Certificate2 root = CreateTrustRoot();
        (ClientHostPlan plan, ClientHostSecrets secrets, _) = await LoadAsync();
        var options = new StreamCoreClientOptions { TrustRoots = [root] };
        ClientHost host = StreamCoreClientHostComposer.CreateHost(
            plan, ClientHostTestData.CompilePolicy(TestPolicyKind.RouteAll), secrets, options,
            ClientHostTestData.CreateOptions(), out IReadOnlyList<StreamCoreNodeBinding> bindings);
        try
        {
            Assert.Single(bindings);
            Assert.Equal(plan.Nodes.Count, host.Status.Exits.Count);
            Assert.Equal(ClientCarrierKind.StreamCore, host.Status.Exits[0].CurrentCarrier);
        }
        finally
        {
            await host.DisposeAsync();
            secrets.Dispose();
        }
    }

    [Fact]
    public async Task Composer_rejects_missing_trust_roots_before_any_credential_use()
    {
        (ClientHostPlan plan, ClientHostSecrets secrets, TestOnlySecretResolver resolver) = await LoadAsync();
        try
        {
            StreamCoreClientHostBindingException missing = Assert.Throws<StreamCoreClientHostBindingException>(
                () => StreamCoreClientHostComposer.Bind(plan, secrets, new StreamCoreClientOptions()));
            Assert.Equal(StreamCoreClientHostErrorCodes.TrustRootsInvalid, missing.Code);
            Assert.Equal(1, resolver.Calls);

            using X509Certificate2 root = CreateTrustRoot();
            StreamCoreClientHostBindingException tooMany = Assert.Throws<StreamCoreClientHostBindingException>(
                () => StreamCoreClientHostComposer.Bind(plan, secrets, new StreamCoreClientOptions { TrustRoots = Enumerable.Repeat(root, 65).ToArray() }));
            Assert.Equal(StreamCoreClientHostErrorCodes.TrustRootsInvalid, tooMany.Code);
        }
        finally
        {
            secrets.Dispose();
        }
    }

    [Theory]
    [InlineData("http://edge-a.example.com:8443/ts1", null, "streamcore.endpoint_not_https")]
    [InlineData("https://user@edge-a.example.com:8443/ts1", null, "streamcore.endpoint_userinfo_forbidden")]
    [InlineData("https://edge-a.example.com:8443/ts1?x=1", null, "streamcore.endpoint_query_forbidden")]
    [InlineData("https://edge-a.example.com:8443/ts1#frag", null, "streamcore.endpoint_fragment_forbidden")]
    [InlineData("https://edge-a.example.com:8443/ts1", "bad name", "streamcore.server_name_invalid")]
    [InlineData("https://edge-a.example.com:8443/ts1", "bad\u0001name", "streamcore.server_name_invalid")]
    public async Task Composer_rejects_invalid_endpoint_and_server_name(string endpoint, string? serverName, string expectedCode)
    {
        using X509Certificate2 root = CreateTrustRoot();
        (ClientHostPlan loaded, ClientHostSecrets secrets, _) = await LoadAsync();
        try
        {
            ClientHostPlan plan = ReplaceNodes(loaded, new ClientHostNode(
                ClientHostTestData.NodeId, "Edge A", new Uri(endpoint), serverName, loaded.Nodes[0].Credential));
            StreamCoreClientHostBindingException exception = Assert.Throws<StreamCoreClientHostBindingException>(
                () => StreamCoreClientHostComposer.Bind(plan, secrets, new StreamCoreClientOptions { TrustRoots = [root] }));
            Assert.Equal(expectedCode, exception.Code);
        }
        finally
        {
            secrets.Dispose();
        }
    }

    [Fact]
    public async Task Composer_reports_non_trust_root_option_errors_as_options_invalid_with_original_message()
    {
        using X509Certificate2 root = CreateTrustRoot();
        (ClientHostPlan plan, ClientHostSecrets secrets, _) = await LoadAsync();
        try
        {
            StreamCoreClientHostBindingException handshake = Assert.Throws<StreamCoreClientHostBindingException>(
                () => StreamCoreClientHostComposer.Bind(plan, secrets, new StreamCoreClientOptions
                {
                    TrustRoots = [root],
                    HandshakeTimeout = TimeSpan.Zero,
                }));
            Assert.Equal(StreamCoreClientHostErrorCodes.OptionsInvalid, handshake.Code);
            Assert.NotEqual(StreamCoreClientHostErrorCodes.TrustRootsInvalid, handshake.Code);
            Assert.Contains("HandshakeTimeout", handshake.Message, StringComparison.Ordinal);

            StreamCoreClientHostBindingException admission = Assert.Throws<StreamCoreClientHostBindingException>(
                () => StreamCoreClientHostComposer.Bind(plan, secrets, new StreamCoreClientOptions
                {
                    TrustRoots = [root],
                    AdmissionTimeout = TimeSpan.FromMinutes(6),
                }));
            Assert.Equal(StreamCoreClientHostErrorCodes.OptionsInvalid, admission.Code);
            Assert.Contains("AdmissionTimeout", admission.Message, StringComparison.Ordinal);

            StreamCoreClientHostBindingException clock = Assert.Throws<StreamCoreClientHostBindingException>(
                () => StreamCoreClientHostComposer.Bind(plan, secrets, new StreamCoreClientOptions
                {
                    TrustRoots = [root],
                    TimeProvider = null!,
                }));
            Assert.Equal(StreamCoreClientHostErrorCodes.OptionsInvalid, clock.Code);
            Assert.Contains("TimeProvider", clock.Message, StringComparison.Ordinal);
        }
        finally
        {
            secrets.Dispose();
        }
    }

    // OpenTcpExitAsync stops trying further addresses as soon as IsSecurityFailure returns true, so
    // ControlAuthenticationFailed (post-TS1Q REPORT nonce failure) must be classified as a security failure.
    [Theory]
    [InlineData(StreamCoreTlsFailureKind.AlpnMismatch)]
    [InlineData(StreamCoreTlsFailureKind.CertificateUntrusted)]
    [InlineData(StreamCoreTlsFailureKind.CertificateInvalid)]
    [InlineData(StreamCoreTlsFailureKind.HostnameMismatch)]
    [InlineData(StreamCoreTlsFailureKind.Tls13Unavailable)]
    [InlineData(StreamCoreTlsFailureKind.TlsHandshakeFailed)]
    [InlineData(StreamCoreTlsFailureKind.AdmissionMissingToken)]
    [InlineData(StreamCoreTlsFailureKind.AdmissionOversized)]
    [InlineData(StreamCoreTlsFailureKind.AdmissionTruncated)]
    [InlineData(StreamCoreTlsFailureKind.AdmissionMalformed)]
    [InlineData(StreamCoreTlsFailureKind.AdmissionRejected)]
    [InlineData(StreamCoreTlsFailureKind.ControlAuthenticationFailed)]
    public void StreamCore_security_failures_including_control_authentication_are_not_retried_on_another_address(StreamCoreTlsFailureKind kind)
        => Assert.True(StreamCoreExitSession.IsSecurityFailure(kind));

    [Theory]
    [InlineData(StreamCoreTlsFailureKind.StreamCoreError)]
    [InlineData(StreamCoreTlsFailureKind.Timeout)]
    [InlineData(StreamCoreTlsFailureKind.Disposed)]
    public void StreamCore_non_security_failures_remain_retryable(StreamCoreTlsFailureKind kind)
        => Assert.False(StreamCoreExitSession.IsSecurityFailure(kind));

    [Fact]
    public async Task Composer_rejects_duplicate_nodes_and_missing_or_disposed_credentials()
    {
        using X509Certificate2 root = CreateTrustRoot();
        (ClientHostPlan loaded, ClientHostSecrets secrets, _) = await LoadAsync();
        var options = new StreamCoreClientOptions { TrustRoots = [root] };
        try
        {
            ClientHostNode node = loaded.Nodes[0];
            ClientHostPlan duplicates = ReplaceNodes(loaded, node, node);
            StreamCoreClientHostBindingException duplicate = Assert.Throws<StreamCoreClientHostBindingException>(
                () => StreamCoreClientHostComposer.Bind(duplicates, secrets, options));
            Assert.Equal(StreamCoreClientHostErrorCodes.DuplicateNodeId, duplicate.Code);

            ClientHostPlan unknown = ReplaceNodes(loaded, new ClientHostNode(
                "edge-unknown", "Unknown", node.Endpoint, node.ServerName, node.Credential));
            StreamCoreClientHostBindingException missing = Assert.Throws<StreamCoreClientHostBindingException>(
                () => StreamCoreClientHostComposer.Bind(unknown, secrets, options));
            Assert.Equal(StreamCoreClientHostErrorCodes.CredentialMissing, missing.Code);
        }
        finally
        {
            secrets.Dispose();
        }

        (ClientHostPlan secondPlan, ClientHostSecrets secondSecrets, _) = await LoadAsync();
        secondSecrets.Dispose();
        StreamCoreClientHostBindingException disposed = Assert.Throws<StreamCoreClientHostBindingException>(
            () => StreamCoreClientHostComposer.Bind(secondPlan, secondSecrets, options));
        Assert.Equal(StreamCoreClientHostErrorCodes.CredentialMissing, disposed.Code);
    }

    [Fact]
    public async Task StreamCore_exit_session_resolves_ip_literal_endpoint_on_start_without_tls_until_a_flow_opens()
    {
        using X509Certificate2 root = CreateTrustRoot();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        int port = ClientHostTestData.ReserveLoopbackPort();
        ClientHostPlan loaded = ClientHostTestData.LoadPlan(port);
        var plan = ReplaceNodes(loaded, new ClientHostNode(
            ClientHostTestData.NodeId, "Edge A", new Uri($"https://127.0.0.1:{port}/ts1"), null, loaded.Nodes[0].Credential));
        var resolver = new TestOnlySecretResolver();
        ClientHostSecretResult resolved = await ClientHostSecretLoader.ResolveAsync(plan, resolver, timeout.Token);
        Assert.True(resolved.IsValid);
        ClientHostSecrets secrets = resolved.GetSecretsOrThrow();
        try
        {
            StreamCoreNodeBinding binding = Assert.Single(StreamCoreClientHostComposer.Bind(
                plan, secrets, new StreamCoreClientOptions { TrustRoots = [root] }));
            Assert.Equal("127.0.0.1", binding.ServerName);
            await binding.Session.StartAsync(timeout.Token);
            Assert.Equal(ClientRuntimeState.Connected, binding.Session.State);
            Assert.Equal(new IPEndPoint(IPAddress.Loopback, port), binding.Session.ConnectedRemoteEndPoint);
            await binding.Session.CloseAsync();
            Assert.Equal(ClientRuntimeState.Closed, binding.Session.State);
        }
        finally
        {
            secrets.Dispose();
        }
    }
}
