using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using TsubasaSharp.Auth;
using TsubasaSharp.ClientHost;
using TsubasaSharp.Nodes;
using TsubasaSharp.Policy;
using TsubasaSharp.Session;
using TsubasaSharp.TS1;

namespace TsubasaSharp.MsQuic.Hosting.Tests;

public sealed class MsQuicHostingValidationTests
{
    [Fact]
    public void Runtime_gate_accepts_only_exact_2_6_5_without_schannel()
    {
        MsQuicHostRuntime.RuntimeEvaluation accepted = MsQuicHostRuntime.Evaluate(true, "2.6.5", false, null);
        Assert.True(accepted.Supported);
        Assert.Null(accepted.Code);
        Assert.Null(accepted.Message);

        MsQuicHostRuntime.RuntimeEvaluation old = MsQuicHostRuntime.Evaluate(true, "2.5.12", false, null);
        Assert.False(old.Supported);
        Assert.Equal(MsQuicHostRuntime.UnsupportedCode, old.Code);
        Assert.Contains("2.6.5", old.Message, StringComparison.Ordinal);

        MsQuicHostRuntime.RuntimeEvaluation schannel = MsQuicHostRuntime.Evaluate(true, "2.6.5", true, null);
        Assert.False(schannel.Supported);
        Assert.Equal(MsQuicHostRuntime.UnsupportedCode, schannel.Code);
        Assert.Contains("Schannel", schannel.Message, StringComparison.Ordinal);

        MsQuicHostRuntime.RuntimeEvaluation unavailable = MsQuicHostRuntime.Evaluate(false, "2.6.5", false, "synthetic-not-supported");
        Assert.False(unavailable.Supported);
        Assert.Equal(MsQuicHostRuntime.UnsupportedCode, unavailable.Code);
        Assert.Contains("synthetic-not-supported", unavailable.Message, StringComparison.Ordinal);

        Assert.False(MsQuicHostRuntime.Evaluate(true, null, false, null).Supported);
    }

    [Fact]
    public async Task Bind_binds_one_owned_factory_and_gate_per_node_and_redacts_credentials()
    {
        using SyntheticCertFixture fixture = SyntheticCertFixture.Create();
        string token = MsQuicHostTestData.SyntheticToken();
        var node = MsQuicHostTestData.Node(MsQuicHostTestData.NodeA, new Uri("https://127.0.0.1:4433/ts1"), "edge.invalid");
        ClientHostPlan plan = MsQuicHostTestData.Plan(node);
        using ClientHostSecrets secrets = await MsQuicHostTestData.ResolveSecretsAsync(plan, token);
        var options = new MsQuicClientHostOptions
        {
            TrustRoots = [fixture.Root],
            MaxPacketSize = 1200,
            HandshakeTimeout = TimeSpan.FromSeconds(3),
            IdleTimeout = TimeSpan.FromSeconds(30),
        };

        IReadOnlyList<MsQuicNodeBinding> bindings = MsQuicClientHostComposer.Bind(plan, secrets, options);

        MsQuicNodeBinding binding = Assert.Single(bindings);
        Assert.Equal(node.Id, binding.NodeId);
        Assert.Equal(node.Endpoint, binding.Endpoint);
        Assert.Equal("edge.invalid", binding.ServerName);
        Assert.Equal(Ts1CarrierKind.QuicNative, binding.CarrierFactory.Kind);
        Assert.Same(binding.CarrierFactory, Assert.Single(binding.Exit.CarrierFactories));
        Assert.Same(binding.AuthenticationGate, binding.Exit.AuthenticationGate);
        Assert.True(await binding.CarrierFactory.IsHealthyAsync());
        await binding.AuthenticationGate.AuthorizeAsync(MsQuicHostTestData.AuthenticationContext());
        var wrongCarrier = new Ts1AuthenticationContext(Ts1CarrierKind.T1TlsHttp2, 1, 1);
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await binding.AuthenticationGate.AuthorizeAsync(wrongCarrier));
        Assert.DoesNotContain(token, binding.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(token, binding.AuthenticationGate.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(token, options.ToString(), StringComparison.Ordinal);

        Assert.True(secrets.TryGetCredential(node.Id, out Ts1Credential? credential));
        credential!.Dispose();
        MsQuicHostBindingException disposed = await Assert.ThrowsAsync<MsQuicHostBindingException>(
            async () => await binding.AuthenticationGate.AuthorizeAsync(MsQuicHostTestData.AuthenticationContext()));
        Assert.Equal(MsQuicHostBindingErrorCodes.CredentialDisposed, disposed.Code);
    }

    [Fact]
    public async Task Bind_and_BindExits_preserve_node_order_and_create_separate_objects()
    {
        using SyntheticCertFixture fixture = SyntheticCertFixture.Create();
        var nodeA = MsQuicHostTestData.Node(MsQuicHostTestData.NodeA, new Uri("https://127.0.0.1:4433/"), "edge-a.invalid");
        var nodeB = MsQuicHostTestData.Node(MsQuicHostTestData.NodeB, new Uri("https://127.0.0.1:4434/"), "edge-b.invalid");
        ClientHostPlan plan = MsQuicHostTestData.Plan(nodeB, nodeA);
        using ClientHostSecrets secrets = await MsQuicHostTestData.ResolveSecretsAsync(plan, MsQuicHostTestData.SyntheticToken(1), MsQuicHostTestData.SyntheticToken(2));
        var options = new MsQuicClientHostOptions { TrustRoots = [fixture.Root] };

        IReadOnlyList<MsQuicNodeBinding> bindings = MsQuicClientHostComposer.Bind(plan, secrets, options);
        IReadOnlyList<ClientHostExit> exits = MsQuicClientHostComposer.BindExits(plan, secrets, options);

        Assert.Equal([MsQuicHostTestData.NodeB, MsQuicHostTestData.NodeA], bindings.Select(static b => b.NodeId));
        Assert.Equal([MsQuicHostTestData.NodeB, MsQuicHostTestData.NodeA], exits.Select(static e => e.NodeId));
        Assert.NotSame(bindings[0].CarrierFactory, bindings[1].CarrierFactory);
        Assert.NotSame(bindings[0].AuthenticationGate, bindings[1].AuthenticationGate);
        Assert.NotSame(bindings[0].Exit, exits[0]);
        Assert.NotSame(bindings[1].Exit, exits[1]);
        Assert.IsType<MsQuicCarrierFactory>(Assert.Single(exits[0].CarrierFactories));
        Assert.IsType<MsQuicAuthenticationGate>(exits[0].AuthenticationGate);
    }

    [Theory]
    [InlineData("TrustRootsEmpty")]
    [InlineData("TrustRootsNullEntry")]
    public async Task Bind_requires_caller_supplied_trust_roots(string caseName)
    {
        using SyntheticCertFixture fixture = SyntheticCertFixture.Create();
        var node = MsQuicHostTestData.Node(MsQuicHostTestData.NodeA, new Uri("https://edge.invalid:443/"), "edge.invalid");
        ClientHostPlan plan = MsQuicHostTestData.Plan(node);
        using ClientHostSecrets secrets = await MsQuicHostTestData.ResolveSecretsAsync(plan, MsQuicHostTestData.SyntheticToken());
        MsQuicClientHostOptions options = caseName == "TrustRootsEmpty"
            ? new MsQuicClientHostOptions()
            : new MsQuicClientHostOptions { TrustRoots = [null!] };

        MsQuicHostBindingException ex = Assert.Throws<MsQuicHostBindingException>(
            () => MsQuicClientHostComposer.Bind(plan, secrets, options));
        Assert.Equal(MsQuicHostBindingErrorCodes.TrustRootsInvalid, ex.Code);
    }

    [Theory]
    [InlineData("http://edge.invalid:443/", MsQuicHostBindingErrorCodes.EndpointNotHttps)]
    [InlineData("https://user:pass@edge.invalid:443/", MsQuicHostBindingErrorCodes.EndpointUserInfoForbidden)]
    [InlineData("https://edge.invalid:443/?synthetic=1", MsQuicHostBindingErrorCodes.EndpointQueryForbidden)]
    [InlineData("https://edge.invalid:443/#synthetic", MsQuicHostBindingErrorCodes.EndpointFragmentForbidden)]
    public async Task Bind_rejects_plaintext_userinfo_query_and_fragment_endpoints(string endpoint, string expectedCode)
    {
        using SyntheticCertFixture fixture = SyntheticCertFixture.Create();
        var node = MsQuicHostTestData.Node(MsQuicHostTestData.NodeA, new Uri(endpoint), "edge.invalid");
        ClientHostPlan plan = MsQuicHostTestData.Plan(node);
        using ClientHostSecrets secrets = await MsQuicHostTestData.ResolveSecretsAsync(plan, MsQuicHostTestData.SyntheticToken());
        var options = new MsQuicClientHostOptions { TrustRoots = [fixture.Root] };

        MsQuicHostBindingException ex = Assert.Throws<MsQuicHostBindingException>(
            () => MsQuicClientHostComposer.Bind(plan, secrets, options));
        Assert.Equal(expectedCode, ex.Code);
    }

    [Fact]
    public async Task Bind_rejects_a_relative_endpoint()
    {
        using SyntheticCertFixture fixture = SyntheticCertFixture.Create();
        var node = new ClientHostNode(MsQuicHostTestData.NodeA, "Synthetic direct node", new Uri("/relative", UriKind.Relative), "edge.invalid", MsQuicHostTestData.Reference(MsQuicHostTestData.NodeA));
        ClientHostPlan plan = MsQuicHostTestData.Plan(node);
        using ClientHostSecrets secrets = await MsQuicHostTestData.ResolveSecretsAsync(plan, MsQuicHostTestData.SyntheticToken());
        var options = new MsQuicClientHostOptions { TrustRoots = [fixture.Root] };

        MsQuicHostBindingException ex = Assert.Throws<MsQuicHostBindingException>(
            () => MsQuicClientHostComposer.Bind(plan, secrets, options));
        Assert.Equal(MsQuicHostBindingErrorCodes.EndpointInvalid, ex.Code);
    }

    [Theory]
    [InlineData("bad name")]
    [InlineData("bad\tname")]
    public async Task Bind_rejects_invalid_explicit_server_names(string serverName)
    {
        using SyntheticCertFixture fixture = SyntheticCertFixture.Create();
        var node = MsQuicHostTestData.Node(MsQuicHostTestData.NodeA, new Uri("https://127.0.0.1:4433/"), serverName);
        ClientHostPlan plan = MsQuicHostTestData.Plan(node);
        using ClientHostSecrets secrets = await MsQuicHostTestData.ResolveSecretsAsync(plan, MsQuicHostTestData.SyntheticToken());
        var options = new MsQuicClientHostOptions { TrustRoots = [fixture.Root] };

        MsQuicHostBindingException ex = Assert.Throws<MsQuicHostBindingException>(
            () => MsQuicClientHostComposer.Bind(plan, secrets, options));
        Assert.Equal(MsQuicHostBindingErrorCodes.ServerNameInvalid, ex.Code);
    }

    [Fact]
    public async Task Bind_rejects_duplicate_node_ids()
    {
        using SyntheticCertFixture fixture = SyntheticCertFixture.Create();
        var node = MsQuicHostTestData.Node(MsQuicHostTestData.NodeA, new Uri("https://127.0.0.1:4433/"), "edge.invalid");
        ClientHostPlan plan = MsQuicHostTestData.Plan(node, node);
        using ClientHostSecrets secrets = MsQuicHostTestData.CreateSecrets((node.Id, MsQuicHostTestData.SyntheticToken(), null));
        var options = new MsQuicClientHostOptions { TrustRoots = [fixture.Root] };

        MsQuicHostBindingException ex = Assert.Throws<MsQuicHostBindingException>(
            () => MsQuicClientHostComposer.Bind(plan, secrets, options));
        Assert.Equal(MsQuicHostBindingErrorCodes.DuplicateNodeId, ex.Code);
    }

    [Fact]
    public async Task Bind_rejects_missing_disposed_expired_and_extra_credentials()
    {
        using SyntheticCertFixture fixture = SyntheticCertFixture.Create();
        var node = MsQuicHostTestData.Node(MsQuicHostTestData.NodeA, new Uri("https://127.0.0.1:4433/"), "edge.invalid");
        ClientHostPlan plan = MsQuicHostTestData.Plan(node);
        var options = new MsQuicClientHostOptions { TrustRoots = [fixture.Root] };
        string token = MsQuicHostTestData.SyntheticToken();

        using ClientHostSecrets missing = MsQuicHostTestData.CreateSecrets(("unrelated", token, null));
        Assert.Equal(MsQuicHostBindingErrorCodes.CredentialMissing,
            Assert.Throws<MsQuicHostBindingException>(() => MsQuicClientHostComposer.Bind(plan, missing, options)).Code);

        ClientHostSecrets disposedSecrets = MsQuicHostTestData.CreateSecrets((node.Id, token, null));
        Assert.True(disposedSecrets.TryGetCredential(node.Id, out Ts1Credential? disposedCredential));
        disposedCredential!.Dispose();
        Assert.Equal(MsQuicHostBindingErrorCodes.CredentialDisposed,
            Assert.Throws<MsQuicHostBindingException>(() => MsQuicClientHostComposer.Bind(plan, disposedSecrets, options)).Code);
        disposedSecrets.Dispose();

        using ClientHostSecrets expired = MsQuicHostTestData.CreateSecrets((node.Id, token, DateTimeOffset.UtcNow.AddDays(-1)));
        Assert.Equal(MsQuicHostBindingErrorCodes.CredentialExpired,
            Assert.Throws<MsQuicHostBindingException>(() => MsQuicClientHostComposer.Bind(plan, expired, options)).Code);

        using ClientHostSecrets extra = MsQuicHostTestData.CreateSecrets((node.Id, token, null), ("unrelated", MsQuicHostTestData.SyntheticToken(2), null));
        Assert.Equal(MsQuicHostBindingErrorCodes.SecretCountMismatch,
            Assert.Throws<MsQuicHostBindingException>(() => MsQuicClientHostComposer.Bind(plan, extra, options)).Code);
    }

    [Fact]
    public async Task Bind_validates_size_timeout_and_clock_options()
    {
        using SyntheticCertFixture fixture = SyntheticCertFixture.Create();
        var node = MsQuicHostTestData.Node(MsQuicHostTestData.NodeA, new Uri("https://127.0.0.1:4433/"), "edge.invalid");
        ClientHostPlan plan = MsQuicHostTestData.Plan(node);
        using ClientHostSecrets secrets = await MsQuicHostTestData.ResolveSecretsAsync(plan, MsQuicHostTestData.SyntheticToken());

        Assert.Throws<ArgumentOutOfRangeException>(() => MsQuicClientHostComposer.Bind(plan, secrets,
            new MsQuicClientHostOptions { TrustRoots = [fixture.Root], MaxPacketSize = 63 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => MsQuicClientHostComposer.Bind(plan, secrets,
            new MsQuicClientHostOptions { TrustRoots = [fixture.Root], MaxPacketSize = 65536 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => MsQuicClientHostComposer.Bind(plan, secrets,
            new MsQuicClientHostOptions { TrustRoots = [fixture.Root], HandshakeTimeout = TimeSpan.Zero }));
        Assert.Throws<ArgumentOutOfRangeException>(() => MsQuicClientHostComposer.Bind(plan, secrets,
            new MsQuicClientHostOptions { TrustRoots = [fixture.Root], IdleTimeout = TimeSpan.Zero }));
        Assert.Throws<ArgumentOutOfRangeException>(() => MsQuicClientHostComposer.Bind(plan, secrets,
            new MsQuicClientHostOptions { TrustRoots = [fixture.Root], HandshakeTimeout = TimeSpan.FromDays(31) }));
        Assert.Throws<ArgumentOutOfRangeException>(() => MsQuicClientHostComposer.Bind(plan, secrets,
            new MsQuicClientHostOptions { TrustRoots = [fixture.Root], IdleTimeout = TimeSpan.FromDays(31) }));
        Assert.Throws<ArgumentException>(() => MsQuicClientHostComposer.Bind(plan, secrets,
            new MsQuicClientHostOptions { TrustRoots = [fixture.Root], TimeProvider = null! }));
    }

    [Fact]
    public void WithQuicNative_forces_only_the_direct_carrier_and_copies_host_options()
    {
        ClientHostOptions effective = MsQuicClientHostComposer.WithQuicNative(null);
        Assert.Equal(ClientCarrierKind.NativeQuic, effective.RuntimeOptions!.PreferredCarrier);

        ClientHostOptions source = MsQuicHostTestData.ClientHostOptions();
        Assert.Null(source.RuntimeOptions!.PreferredCarrier);
        ClientHostOptions copied = MsQuicClientHostComposer.WithQuicNative(source);
        Assert.NotSame(source, copied);
        Assert.Equal(ClientCarrierKind.NativeQuic, copied.RuntimeOptions!.PreferredCarrier);
        Assert.Null(source.RuntimeOptions.PreferredCarrier);
        Assert.Same(source.PolicyContext, copied.PolicyContext);
        Assert.Equal(source.MaxConnections, copied.MaxConnections);
        Assert.Equal(source.RelayBufferSize, copied.RelayBufferSize);
        Assert.Same(source.LegacyRuntimeOptions!.SessionOptions, copied.LegacyRuntimeOptions!.SessionOptions);

        var other = new ClientHostOptions { RuntimeOptions = new ClientRuntimeOptions { PreferredCarrier = ClientCarrierKind.TlsHttp2 } };
        ArgumentException ex = Assert.Throws<ArgumentException>(() => MsQuicClientHostComposer.WithQuicNative(other));
        Assert.Contains("TlsHttp2", ex.Message, StringComparison.Ordinal);
        Assert.Throws<ArgumentException>(() => MsQuicClientHostComposer.WithQuicNative(new ClientHostOptions { RuntimeOptions = null! }));
    }

    [Fact]
    public async Task CreateHost_rejects_a_non_native_preference_before_looking_at_the_native_runtime()
    {
        using SyntheticCertFixture fixture = SyntheticCertFixture.Create();
        var node = MsQuicHostTestData.Node(MsQuicHostTestData.NodeA, new Uri("https://127.0.0.1:4433/"), "edge.invalid");
        ClientHostPlan plan = MsQuicHostTestData.Plan(node);
        using ClientHostSecrets secrets = await MsQuicHostTestData.ResolveSecretsAsync(plan, MsQuicHostTestData.SyntheticToken());
        var options = new MsQuicClientHostOptions { TrustRoots = [fixture.Root] };
        var hostOptions = new ClientHostOptions { RuntimeOptions = new ClientRuntimeOptions { PreferredCarrier = ClientCarrierKind.TlsHttp2 } };
        CompiledPolicySnapshot policy = MsQuicHostTestData.CompilePolicy();

        Assert.Throws<ArgumentException>(() => MsQuicClientHostComposer.CreateHost(plan, policy, secrets, options, hostOptions));
    }

    [Fact]
    public void Server_options_validate_required_components_bounds_and_certificate()
    {
        using SyntheticCertFixture fixture = SyntheticCertFixture.Create();
        var authenticator = new BearerTokenService(new InMemoryBearerTokenStore());
        MsQuicSessionHandler handler = static (_, _) => ValueTask.CompletedTask;
        var valid = new MsQuicServerOptions
        {
            Authenticator = authenticator,
            Handler = handler,
            ServerCertificate = fixture.Leaf,
        };
        Assert.Null(Record.Exception(valid.Validate));
        Assert.Null(Record.Exception(() => new MsQuicServerOptions { Authenticator = authenticator, Handler = handler }.Validate(false)));

        ArgumentException missingCert = Assert.Throws<ArgumentException>(() => new MsQuicServerOptions { Authenticator = authenticator, Handler = handler }.Validate());
        Assert.Equal("ServerCertificate", missingCert.ParamName);
        Assert.Throws<ArgumentException>(() => new MsQuicServerOptions { Handler = handler, ServerCertificate = fixture.Leaf }.Validate());
        Assert.Throws<ArgumentException>(() => new MsQuicServerOptions { Authenticator = authenticator, ServerCertificate = fixture.Leaf }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new MsQuicServerOptions { Authenticator = authenticator, Handler = handler, ServerCertificate = fixture.Leaf, MaxPacketSize = 63 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new MsQuicServerOptions { Authenticator = authenticator, Handler = handler, ServerCertificate = fixture.Leaf, MaxPacketSize = 65536 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new MsQuicServerOptions { Authenticator = authenticator, Handler = handler, ServerCertificate = fixture.Leaf, MaxConcurrentSessions = 0 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new MsQuicServerOptions { Authenticator = authenticator, Handler = handler, ServerCertificate = fixture.Leaf, MaxConcurrentSessions = 1025 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new MsQuicServerOptions { Authenticator = authenticator, Handler = handler, ServerCertificate = fixture.Leaf, AuthenticationTimeout = TimeSpan.Zero }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new MsQuicServerOptions { Authenticator = authenticator, Handler = handler, ServerCertificate = fixture.Leaf, IdleTimeout = TimeSpan.Zero }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new MsQuicServerOptions { Authenticator = authenticator, Handler = handler, ServerCertificate = fixture.Leaf, AuthenticationTimeout = TimeSpan.FromDays(31) }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new MsQuicServerOptions { Authenticator = authenticator, Handler = handler, ServerCertificate = fixture.Leaf, IdleTimeout = TimeSpan.FromDays(31) }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new MsQuicServerOptions { Authenticator = authenticator, Handler = handler, ServerCertificate = fixture.Leaf, ShutdownTimeout = TimeSpan.Zero }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new MsQuicServerOptions { Authenticator = authenticator, Handler = handler, ServerCertificate = fixture.Leaf, ShutdownTimeout = TimeSpan.FromDays(31) }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new MsQuicServerOptions { Authenticator = authenticator, Handler = handler, ServerCertificate = fixture.Leaf, TickIntervalMs = 0 }.Validate());
        Assert.Throws<ArgumentException>(() => new MsQuicServerOptions { Authenticator = authenticator, Handler = handler, ServerCertificate = fixture.Leaf, SessionOptions = null! }.Validate());
    }

    [Fact]
    public void Server_connection_stream_dispose_budget_leaves_room_for_connection_close()
    {
        using SyntheticCertFixture fixture = SyntheticCertFixture.Create();
        var options = new MsQuicServerOptions
        {
            Authenticator = new BearerTokenService(new InMemoryBearerTokenStore()),
            Handler = static (_, _) => ValueTask.CompletedTask,
            ServerCertificate = fixture.Leaf,
            ShutdownTimeout = TimeSpan.FromSeconds(8),
        };

        var connectionOptions = MsQuicSessionServer.CreateConnectionOptions(options);

        Assert.True(connectionOptions.StreamDisposeTimeout > TimeSpan.Zero);
        Assert.True(connectionOptions.StreamDisposeTimeout < options.ShutdownTimeout,
            "A stream dispose wait must not consume the whole server shutdown budget before connection close can escalate.");
        Assert.Equal(options.ShutdownTimeout.Ticks / 4, connectionOptions.StreamDisposeTimeout.Ticks);
    }

    [Fact]
    public async Task Datagram_options_are_explicit_and_bounded_for_both_hosts()
    {
        Assert.False(new MsQuicClientHostOptions().EnableUnreliableDatagrams);
        Assert.False(new MsQuicServerOptions().EnableUnreliableDatagrams);
        Assert.Null(Record.Exception(() => new MsQuicDatagramOptions().Validate()));
        Assert.Throws<ArgumentOutOfRangeException>(() => new MsQuicDatagramOptions { SendWindowBytes = 63 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new MsQuicDatagramOptions { SendWindowBytes = 16 * 1024 * 1024 + 1 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new MsQuicDatagramOptions { MaxOutstandingSends = 0 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new MsQuicDatagramOptions { MaxOutstandingSends = 4097 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new MsQuicDatagramOptions { ReceiveQueueCapacity = 0 }.Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => new MsQuicDatagramOptions { ReceiveQueueCapacity = 1025 }.Validate());

        using SyntheticCertFixture fixture = SyntheticCertFixture.Create();
        var authenticator = new BearerTokenService(new InMemoryBearerTokenStore());
        MsQuicSessionHandler handler = static (_, _) => ValueTask.CompletedTask;
        var validServer = new MsQuicServerOptions
        {
            Authenticator = authenticator,
            Handler = handler,
            ServerCertificate = fixture.Leaf,
            EnableUnreliableDatagrams = true,
            DatagramOptions = new MsQuicDatagramOptions { SendWindowBytes = 1200 },
            MaxPacketSize = 1200,
        };
        Assert.Null(Record.Exception(validServer.Validate));
        Assert.Throws<ArgumentOutOfRangeException>(() => new MsQuicServerOptions
        {
            Authenticator = authenticator,
            Handler = handler,
            ServerCertificate = fixture.Leaf,
            MaxPacketSize = 1201,
            EnableUnreliableDatagrams = true,
            DatagramOptions = new MsQuicDatagramOptions { SendWindowBytes = 1200 },
        }.Validate());
        Assert.Throws<ArgumentException>(() => new MsQuicServerOptions
        {
            Authenticator = authenticator,
            Handler = handler,
            ServerCertificate = fixture.Leaf,
            DatagramOptions = null!,
        }.Validate());

        var node = MsQuicHostTestData.Node(MsQuicHostTestData.NodeA, new Uri("https://127.0.0.1:4433/"), "edge.invalid");
        ClientHostPlan plan = MsQuicHostTestData.Plan(node);
        using ClientHostSecrets secrets = await MsQuicHostTestData.ResolveSecretsAsync(plan, MsQuicHostTestData.SyntheticToken());
        var invalidClient = new MsQuicClientHostOptions
        {
            TrustRoots = [fixture.Root],
            MaxPacketSize = 1201,
            EnableUnreliableDatagrams = true,
            DatagramOptions = new MsQuicDatagramOptions { SendWindowBytes = 1200 },
        };
        Assert.Throws<ArgumentOutOfRangeException>(() => MsQuicClientHostComposer.Bind(plan, secrets, invalidClient));
        Assert.Throws<ArgumentOutOfRangeException>(() => MsQuicClientHostComposer.Bind(plan, secrets,
            new MsQuicClientHostOptions { TrustRoots = [fixture.Root], DatagramOptions = new MsQuicDatagramOptions { MaxOutstandingSends = 0 } }));
        Assert.Throws<ArgumentException>(() => MsQuicClientHostComposer.Bind(plan, secrets,
            new MsQuicClientHostOptions { TrustRoots = [fixture.Root], DatagramOptions = null! }));
    }

    [Fact]
    public void Strict_validator_accepts_only_the_rooted_hostname_chain()
    {
        using SyntheticCertFixture fixture = SyntheticCertFixture.Create();
        var validator = new MsQuicStrictCertificateValidator([fixture.Root], fixture.Hostname, TimeProvider.System);

        Assert.True(validator.Validate(fixture.Leaf, SslPolicyErrors.None, presented: null, fixture.Hostname));
        Assert.False(validator.Validate(fixture.Leaf, SslPolicyErrors.None, presented: null, "wrong.invalid"));
        Assert.False(validator.Validate(fixture.Leaf, SslPolicyErrors.RemoteCertificateNameMismatch, presented: null, fixture.Hostname));
        Assert.False(validator.Validate(null, SslPolicyErrors.None, presented: null, fixture.Hostname));
    }
}
