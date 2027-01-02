using System.Net;
using Lingran.ClientHost;
using Lingran.Entry;
using Lingran.Exit;

namespace Lingran.ClientHost.Tests;

public sealed class ThreeTierBootstrapLeaseTests
{
    private class LeaseTierExit : IClientHostDirectTcpExit, IClientHostDirectExitEndpoint
    {
        public LeaseTierExit(string nodeId, ClientCarrierKind kind, ClientRuntimeState startState)
        { NodeId = nodeId; CarrierKind = kind; StartState = startState; }
        private ClientRuntimeState _state = ClientRuntimeState.Idle;
        public string NodeId { get; }
        public ClientCarrierKind CarrierKind { get; }
        public ClientRuntimeState StartState { get; set; }
        public ClientRuntimeState State { get => _state; set => _state = value; }
        public IPEndPoint? ConnectedRemoteEndPoint => new(IPAddress.Parse("10.77.0.2"), 18443);
        public int StartCount;
        public ValueTask StartAsync(CancellationToken cancellationToken = default)
        { StartCount++; State = StartState; return ValueTask.CompletedTask; }
        public ValueTask<IEntryTcpFlow> OpenTcpExitAsync(TcpExitRequest request, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();
        public ValueTask CloseAsync() { State = ClientRuntimeState.Closed; return ValueTask.CompletedTask; }
        public ValueTask DisposeAsync() { State = ClientRuntimeState.Closed; return ValueTask.CompletedTask; }
    }

    private sealed class LeaseRawExit : LeaseTierExit, IClientHostFastTcpCarrier
    {
        public LeaseRawExit(string nodeId, ClientRuntimeState startState)
            : base(nodeId, ClientCarrierKind.FastTcpRaw, startState) { }
        public List<ClientHostFastTcpBootstrapContext> Configured { get; } = [];
        public ValueTask ConfigureFastTcpAsync(ClientHostFastTcpBootstrapContext context, CancellationToken cancellationToken = default)
        {
            if (StartCount > 0) throw new InvalidOperationException("bootstrap context must precede StartAsync");
            Configured.Add(context);
            return ValueTask.CompletedTask;
        }
    }

    private static async Task WaitUntilAsync(Func<bool> condition, string what)
    {
        DateTime deadline = DateTime.UtcNow.AddSeconds(8);
        while (!condition())
        {
            if (DateTime.UtcNow >= deadline) Assert.Fail("Timed out waiting for " + what);
            await Task.Delay(10);
        }
    }

    [Fact]
    public async Task Retired_raw_tier_restart_reacquires_a_fresh_bootstrap_lease_before_starting_the_new_session()
    {
        const string nodeId = "lease-node";
        var handler = new StubBootstrapHttpHandler { Token = new string('A', 43), TargetPort = 18443 };
        var bootstrap = new ClientHostFastTcpBootstrapOptions
        {
            CoverBaseUri = new Uri("https://cover.example/"),
            BearerToken = "bearer-test-secret",
            TargetPort = 18443,
            HttpHandler = handler,
            LocalAddress = IPAddress.Parse("10.77.0.1"),
            ServerEndPoint = new IPEndPoint(IPAddress.Parse("10.77.0.2"), 18443),
            AdmissionKey = Enumerable.Repeat((byte)0x5a, 32).ToArray(),
        };
        var primary = new LeaseTierExit(nodeId, ClientCarrierKind.StreamCore, ClientRuntimeState.Unavailable);
        var firstRaw = new LeaseRawExit(nodeId, ClientRuntimeState.Connected);
        LeaseRawExit? secondRaw = null;
        int rawCreated = 0;
        var tlsTcp = new LeaseTierExit(nodeId, ClientCarrierKind.TlsTcp, ClientRuntimeState.Connected);
        var options = new ClientHostCompositeExitOptions
        {
            MaintenanceInterval = TimeSpan.FromMilliseconds(10),
            InitialProbeDelay = TimeSpan.FromMilliseconds(200),
            ProbeBackoffMultiplier = 1.0,
            MaxProbeDelay = TimeSpan.FromMilliseconds(400),
            AttemptTimeout = TimeSpan.FromSeconds(2),
            InitialCarrierKindHint = ClientCarrierKind.StreamCore,
        };
        await using var composite = new ClientHostCompositeExit(nodeId,
            [() => primary,
             () => { rawCreated++; return rawCreated == 1 ? firstRaw : (secondRaw = new LeaseRawExit(nodeId, ClientRuntimeState.Connected)); },
             () => tlsTcp], options);
        // This mirrors ClientHost.StartAsync: one bootstrap fetch, then the composite receives the context.
        ClientHostFastTcpBootstrapContext initial = await ClientHostFastTcpBootstrap.AcquireAsync(bootstrap, CancellationToken.None);
        await composite.ConfigureFastTcpAsync(initial);
        Assert.Equal(1, handler.RequestCount);
        await composite.StartAsync();
        Assert.Equal(ClientCarrierKind.FastTcpRaw, composite.CarrierKind);
        Assert.Single(firstRaw.Configured);
        Assert.Equal(new string('A', 43), firstRaw.Configured[0].AppearanceOptions.BootstrapToken);

        // The raw tier dies. Failover first uses TLS-TCP, then the supervisor retries the better raw tier with a
        // brand-new exit session that must not reuse the consumed initial one-time token from `initial`.
        handler.Token = new string('B', 43);
        firstRaw.State = ClientRuntimeState.Unavailable;
        await WaitUntilAsync(() => composite.CarrierKind == ClientCarrierKind.TlsTcp && composite.GetSnapshot().ActiveTier == 2,
            "TLS-TCP fallback after raw tier loss");
        await WaitUntilAsync(() => secondRaw is not null && composite.CarrierKind == ClientCarrierKind.FastTcpRaw && composite.GetSnapshot().ActiveTier == 1,
            "fresh raw session recovery");
        Assert.Equal(2, handler.RequestCount);
        Assert.Equal(2, rawCreated);
        Assert.Equal(1, tlsTcp.StartCount);
        Assert.Single(secondRaw!.Configured);
        ClientHostFastTcpBootstrapContext refreshed = secondRaw.Configured[0];
        Assert.NotSame(initial, refreshed);
        Assert.Equal(new string('B', 43), refreshed.AppearanceOptions.BootstrapToken);
        Assert.Equal(new string('B', 43), refreshed.Lease.Token);
        Assert.Equal(18443, refreshed.Lease.TargetPort);
        Assert.Equal(1, secondRaw.StartCount);
    }
}
