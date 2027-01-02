using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Lingran.Config;
using Lingran.FastTcp.Raw;
using Lingran.StreamCore.Client;
using Lingran.ClientHost;
using Lingran.Entry;
using Lingran.Exit;
using Lingran.FastTcp.Appearance;

namespace Lingran.ClientHost.Tests;

public sealed class ClientHostFastTcpBootstrapTests
{
    private static readonly IPEndPoint ServerEndPoint = new(IPAddress.Parse("10.77.0.2"), 18443);
    private static readonly IPAddress ClientAddress = IPAddress.Parse("10.77.0.1");

    [Fact]
    public async Task AcquireAsync_UsesHttpsBearerEndpoint_AndReturnsPublicProfileWithToken()
    {
        var handler = new StubBootstrapHttpHandler();
        string token = CreateToken();
        handler.Token = token;
        ClientHostFastTcpBootstrapOptions options = CreateBootstrapOptions(handler);

        ClientHostFastTcpBootstrapContext context = await ClientHostFastTcpBootstrap.AcquireAsync(options);

        Assert.Equal(1, handler.RequestCount);
        Assert.Equal(HttpMethod.Post, handler.LastMethod);
        Assert.Equal(new Uri("https://cover.example/api/fasttcp/bootstrap"), handler.LastUri);
        Assert.Equal("Bearer bearer-test-secret", handler.LastAuthorization);
        Assert.Equal(token, context.Lease.Token);
        Assert.Equal(18443, context.Lease.TargetPort);
        Assert.Equal(token, context.AppearanceOptions.BootstrapToken);
        Assert.False(context.AppearanceOptions.SendSynAdmissionToken);
        Assert.True(context.AppearanceOptions.EnableTlsRecordLook);
        Assert.Equal(options.LocalAddress, context.AppearanceOptions.LocalAddress);
        Assert.Equal(ServerEndPoint, context.AppearanceOptions.ServerEndPoint);
        Assert.Equal(options.AdmissionKey, context.AppearanceOptions.AdmissionKey);
        Assert.Equal(FakeTcpTlsRecordLook.StandardMtuBytes, context.AppearanceOptions.MtuBytes);
    }

    [Fact]
    public async Task AcquireAsync_RejectsInvalidOptionsAndHttpFailures()
    {
        foreach (ClientHostFastTcpBootstrapOptions invalid in new[]
        {
            CreateBootstrapOptions(new StubBootstrapHttpHandler(), o => o.CoverBaseUri = new Uri("http://cover.example/")),
            CreateBootstrapOptions(new StubBootstrapHttpHandler(), o => o.BearerToken = " "),
            CreateBootstrapOptions(new StubBootstrapHttpHandler(), o => o.TargetPort = 0),
            CreateBootstrapOptions(new StubBootstrapHttpHandler(), o => o.AdmissionKey = new byte[15]),
            CreateBootstrapOptions(new StubBootstrapHttpHandler(), o => o.ServerEndPoint = new IPEndPoint(IPAddress.IPv6Loopback, 18443)),
            CreateBootstrapOptions(new StubBootstrapHttpHandler(), o => o.BootstrapPath = "relative"),
        })
        {
            await Assert.ThrowsAnyAsync<ArgumentException>(async () => await ClientHostFastTcpBootstrap.AcquireAsync(invalid));
        }

        var failing = new StubBootstrapHttpHandler { StatusCode = HttpStatusCode.Unauthorized };
        await Assert.ThrowsAsync<FakeTcpBootstrapHttpException>(async () =>
            await ClientHostFastTcpBootstrap.AcquireAsync(CreateBootstrapOptions(failing)));
        Assert.Equal(1, failing.RequestCount);
    }

    [Fact]
    public async Task StartAsync_AcquiresTokenConfiguresCarrierBeforeStartingIt()
    {
        var handler = new StubBootstrapHttpHandler();
        string token = handler.Token = CreateToken();
        var carrier = new BootstrapTestCarrier();
        var setup = CreateHost(carrier, CreateOptionsWithBootstrap(CreateBootstrapOptions(handler)));
        await using ClientHost host = setup.Host;

        await host.StartAsync();

        Assert.Equal(ClientHostState.Running, host.Status.State);
        Assert.Equal(["configure", "start"], carrier.Events);
        Assert.Equal(1, carrier.ConfigureCalls);
        Assert.Equal(1, carrier.StartCalls);
        Assert.NotNull(carrier.Context);
        Assert.Equal(token, carrier.Context!.AppearanceOptions.BootstrapToken);
        Assert.Equal(token, carrier.Context.Lease.Token);
        Assert.Equal(1, handler.RequestCount);
    }

    [Fact]
    public async Task StartAsync_BootstrapFetchFailureDoesNotConfigureOrStartCarrier()
    {
        var handler = new StubBootstrapHttpHandler { StatusCode = HttpStatusCode.Forbidden };
        var carrier = new BootstrapTestCarrier();
        var setup = CreateHost(carrier, CreateOptionsWithBootstrap(CreateBootstrapOptions(handler)));
        await using ClientHost host = setup.Host;

        ClientHostStartException exception = await Assert.ThrowsAsync<ClientHostStartException>(() => host.StartAsync());

        Assert.Equal("client_host.fasttcp_bootstrap_failed", exception.Code);
        Assert.Equal(ClientHostState.Faulted, host.Status.State);
        Assert.Empty(carrier.Events);
        Assert.Equal(0, carrier.StartCalls);
        Assert.Equal(1, handler.RequestCount);
    }

    [Fact]
    public async Task StartAsync_NonCarrierExitFailsBeforeFetchingTokenOrStartingExit()
    {
        var handler = new StubBootstrapHttpHandler();
        var exit = new TestOnlyDirectExit();
        var setup = CreateHost(exit, CreateOptionsWithBootstrap(CreateBootstrapOptions(handler)));
        await using ClientHost host = setup.Host;

        ClientHostStartException exception = await Assert.ThrowsAsync<ClientHostStartException>(() => host.StartAsync());

        Assert.Equal("client_host.fasttcp_carrier_unsupported", exception.Code);
        Assert.Equal(0, handler.RequestCount);
        Assert.Equal(0, exit.StartCalls);
        await exit.DisposeAsync();
    }

    [Fact]
    public async Task StartAsync_CarrierConfigureFailureStopsBeforeStartingExit()
    {
        var handler = new StubBootstrapHttpHandler();
        var carrier = new BootstrapTestCarrier { ThrowOnConfigure = true };
        var setup = CreateHost(carrier, CreateOptionsWithBootstrap(CreateBootstrapOptions(handler)));
        await using ClientHost host = setup.Host;

        ClientHostStartException exception = await Assert.ThrowsAsync<ClientHostStartException>(() => host.StartAsync());

        Assert.Equal("client_host.fasttcp_carrier_configure_failed", exception.Code);
        Assert.Equal(["configure"], carrier.Events);
        Assert.Equal(0, carrier.StartCalls);
        Assert.Equal(ClientHostState.Faulted, host.Status.State);
    }

    [Fact]
    public async Task StartAsync_CancellationDuringBootstrapFetch_PropagatesAndDoesNotStartCarrier()
    {
        var handler = new StubBootstrapHttpHandler
        {
            Started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously),
            Gate = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously),
        };
        var carrier = new BootstrapTestCarrier();
        var setup = CreateHost(carrier, CreateOptionsWithBootstrap(CreateBootstrapOptions(handler)));
        await using ClientHost host = setup.Host;
        using var cts = new CancellationTokenSource();

        Task start = host.StartAsync(cts.Token);
        await handler.Started!.Task.WaitAsync(TimeSpan.FromSeconds(5));
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => start);
        Assert.Empty(carrier.Events);
        Assert.Equal(0, carrier.StartCalls);
    }

    [Fact]
    public async Task AcquireAsync_RejectsTrustRootsWithInjectedHandlerAndInvalidRootLists()
    {
        using RSA rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=bootstrap-test-root", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using X509Certificate2 root = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        foreach (ClientHostFastTcpBootstrapOptions invalid in new[]
        {
            CreateBootstrapOptions(new StubBootstrapHttpHandler(), o => o.TrustRoots = [root]),
            CreateBootstrapOptions(new StubBootstrapHttpHandler(), o => o.TrustRoots = [null!]),
            CreateBootstrapOptions(new StubBootstrapHttpHandler(), o => o.TrustRoots = Enumerable.Repeat(root, 65).ToArray()),
        })
        {
            await Assert.ThrowsAnyAsync<ArgumentException>(async () => await ClientHostFastTcpBootstrap.AcquireAsync(invalid));
        }
    }

    [Fact]
    public async Task Bind_RawComposerCarriesTrustRootsIntoBootstrapOptions()
    {
        int port = ClientHostTestData.ReserveLoopbackPort();
        ClientHostPlan plan = ClientHostTestData.LoadPlan(port);
        var resolver = new TestOnlySecretResolver();
        ClientHostSecretResult secretResult = await ClientHostSecretLoader.ResolveAsync(plan, resolver);
        Assert.True(secretResult.IsValid, string.Join(" | ", secretResult.Diagnostics));
        ClientHostSecrets secrets = secretResult.GetSecretsOrThrow();
        using RSA rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=bootstrap-test-root", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using X509Certificate2 root = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        var raw = new ClientFastTcpRawConfig
        {
            CoverBaseUri = new Uri("https://cover.example/"),
            LocalAddress = "10.77.0.1",
            ServerAddress = "10.77.0.2",
            LinuxTunInterface = "t2tun",
            WinDivertDllPath = "C:/tmp/operator-windivert",
            WinDivertFilter = "tcp",
            AdmissionKeyEnv = "LINGRAN_FB_RAW_KEY",
            ProtocolProfile = FastTcpRawProtocolProfile.LossyWan,
        };
        FastTcpRawNodeBinding binding = FastTcpRawClientHostComposer.Bind(plan, secrets, [root], raw, RandomNumberGenerator.GetBytes(32));
        try
        {
            Assert.Same(root, Assert.Single(binding.Bootstrap.TrustRoots));
            Assert.Equal("https://cover.example/", binding.Bootstrap.CoverBaseUri.ToString());
            Assert.Equal(8443, binding.Bootstrap.TargetPort);
        }
        finally
        {
            await binding.Session.DisposeAsync();
        }
    }

    private static string CreateToken() =>
        Convert.ToBase64String(Enumerable.Range(1, 32).Select(static i => (byte)i).ToArray()).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static ClientHostFastTcpBootstrapOptions CreateBootstrapOptions(
        StubBootstrapHttpHandler handler, Action<ClientHostFastTcpBootstrapBuilder>? configure = null)
    {
        var builder = new ClientHostFastTcpBootstrapBuilder(handler);
        configure?.Invoke(builder);
        return builder.Build();
    }

    private static ClientHostOptions CreateOptionsWithBootstrap(ClientHostFastTcpBootstrapOptions bootstrap)
    {
        ClientHostOptions defaults = ClientHostTestData.CreateOptions();
        return new ClientHostOptions
        {
            PolicyContext = defaults.PolicyContext,
            DomainResolver = defaults.DomainResolver,
            FlowEstablishTimeout = defaults.FlowEstablishTimeout,
            RelayPollInterval = defaults.RelayPollInterval,
            RelayBufferSize = defaults.RelayBufferSize,
            MaxConnections = defaults.MaxConnections,
            MaxConnectionsPerSource = defaults.MaxConnectionsPerSource,
            HandshakeTimeout = defaults.HandshakeTimeout,
            FastTcpBootstrap = bootstrap,
        };
    }

    private static HostSetup CreateHost(IClientHostDirectTcpExit exit, ClientHostOptions options)
    {
        int port = ClientHostTestData.ReserveLoopbackPort();
        ClientHostPlan plan = ClientHostTestData.LoadPlan(port);
        var resolver = new TestOnlySecretResolver();
        ClientHostSecretResult secretResult = ClientHostSecretLoader.ResolveAsync(plan, resolver).GetAwaiter().GetResult();
        Assert.True(secretResult.IsValid, string.Join(" | ", secretResult.Diagnostics));
        ClientHostSecrets secrets = secretResult.GetSecretsOrThrow();
        ClientHost host = ClientHost.Create(plan, ClientHostTestData.CompilePolicy(TestPolicyKind.RouteAll),
            [new ClientHostExit(ClientHostTestData.NodeId, exit)], secrets, options);
        return new HostSetup(host);
    }

    private sealed record HostSetup(ClientHost Host);

    // Small mutable builder keeps option mutation in tests readable while production options stay init-only.
    private sealed class ClientHostFastTcpBootstrapBuilder
    {
        private readonly StubBootstrapHttpHandler _handler;
        private Uri _coverBaseUri = new("https://cover.example/");
        private string _bearerToken = "bearer-test-secret";
        private int _targetPort = 18443;
        private string _bootstrapPath = FakeTcpBootstrapHttpClient.DefaultPath;
        private IPAddress _localAddress = ClientAddress;
        private IPEndPoint _serverEndPoint = new(IPAddress.Parse("10.77.0.2"), 18443);
        private byte[] _admissionKey = Enumerable.Repeat((byte)0x5a, 32).ToArray();
        private IReadOnlyList<X509Certificate2> _trustRoots = [];

        public ClientHostFastTcpBootstrapBuilder(StubBootstrapHttpHandler handler) => _handler = handler;
        public Uri CoverBaseUri { set => _coverBaseUri = value; }
        public string BearerToken { set => _bearerToken = value; }
        public int TargetPort { set => _targetPort = value; }
        public string BootstrapPath { set => _bootstrapPath = value; }
        public IPEndPoint ServerEndPoint { set => _serverEndPoint = value; }
        public byte[] AdmissionKey { set => _admissionKey = value; }
        public IReadOnlyList<X509Certificate2> TrustRoots { set => _trustRoots = value; }
        public ClientHostFastTcpBootstrapOptions Build() => new()
        {
            CoverBaseUri = _coverBaseUri,
            BearerToken = _bearerToken,
            TargetPort = _targetPort,
            BootstrapPath = _bootstrapPath,
            HttpHandler = _handler,
            LocalAddress = _localAddress,
            ServerEndPoint = _serverEndPoint,
            AdmissionKey = _admissionKey,
            TrustRoots = _trustRoots,
        };
    }
}

internal sealed class StubBootstrapHttpHandler : HttpMessageHandler
{
    private int _requestCount;
    public int RequestCount => Volatile.Read(ref _requestCount);
    public HttpStatusCode StatusCode { get; set; } = HttpStatusCode.OK;
    public string Token { get; set; } = new('A', 43);
    public int TargetPort { get; set; } = 18443;
    public HttpMethod? LastMethod { get; private set; }
    public Uri? LastUri { get; private set; }
    public string? LastAuthorization { get; private set; }
    public TaskCompletionSource? Started { get; set; }
    public TaskCompletionSource<HttpResponseMessage>? Gate { get; set; }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _requestCount);
        LastMethod = request.Method;
        LastUri = request.RequestUri;
        LastAuthorization = request.Headers.Authorization?.ToString();
        Started?.TrySetResult();
        if (Gate is not null) return await Gate.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        var response = new HttpResponseMessage(StatusCode);
        if (StatusCode == HttpStatusCode.OK)
        {
            string json = "{\"token\":\"" + Token + "\",\"expiresAt\":\"2027-01-02T01:00:00Z\",\"targetPort\":" + TargetPort + "}";
            response.Content = new StringContent(json, Encoding.UTF8, "application/json");
        }
        return response;
    }
}

internal sealed class BootstrapTestCarrier : IClientHostFastTcpCarrier
{
    public string NodeId => ClientHostTestData.NodeId;
    public ClientCarrierKind CarrierKind => ClientCarrierKind.QuicStream;
    public ClientRuntimeState State { get; private set; }
    public int ConfigureCalls { get; private set; }
    public int StartCalls { get; private set; }
    public ClientHostFastTcpBootstrapContext? Context { get; private set; }
    public bool ThrowOnConfigure { get; init; }
    public List<string> Events { get; } = [];

    public ValueTask ConfigureFastTcpAsync(ClientHostFastTcpBootstrapContext context, CancellationToken cancellationToken = default)
    {
        Events.Add("configure");
        ConfigureCalls++;
        if (ThrowOnConfigure) throw new InvalidOperationException("carrier rejected bootstrap configuration");
        Context = context;
        return ValueTask.CompletedTask;
    }

    public ValueTask StartAsync(CancellationToken cancellationToken = default)
    {
        Events.Add("start");
        StartCalls++;
        State = ClientRuntimeState.Connected;
        return ValueTask.CompletedTask;
    }

    public ValueTask<IEntryTcpFlow> OpenTcpExitAsync(TcpExitRequest request, CancellationToken cancellationToken = default) =>
        throw new NotSupportedException();

    public ValueTask CloseAsync()
    {
        State = ClientRuntimeState.Idle;
        return ValueTask.CompletedTask;
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}
