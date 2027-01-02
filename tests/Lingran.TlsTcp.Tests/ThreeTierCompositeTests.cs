using System.Net;
using Lingran.ClientHost;
using Lingran.Entry;
using Lingran.Exit;
using InternalClientHost = Lingran.ClientHost.ClientHost;

namespace Lingran.TlsTcp.Tests;

/// <summary>Raw FastTCP tier double that records the bootstrap context hand-off ordering.</summary>
internal sealed class FakeFastTcpCarrierExit : IClientHostDirectTcpExit, IClientHostDirectExitEndpoint, IClientHostFastTcpCarrier
{
    private readonly FakeCarrierExit _inner;
    public FakeFastTcpCarrierExit(string nodeId, ClientRuntimeState startState = ClientRuntimeState.Connected)
    {
        _inner = new FakeCarrierExit(nodeId, ClientCarrierKind.FastTcpRaw, udpEnabled: false, startState);
    }
    public int ConfigureCount; public bool ConfiguredBeforeStart; public ClientHostFastTcpBootstrapContext? LastContext;
    public string NodeId => _inner.NodeId;
    public ClientCarrierKind CarrierKind => _inner.CarrierKind;
    public ClientRuntimeState State { get => _inner.State; set => _inner.State = value; }
    public ClientRuntimeState StartState { get => _inner.StartState; set => _inner.StartState = value; }
    public IPEndPoint? ConnectedRemoteEndPoint => _inner.ConnectedRemoteEndPoint;
    public int StartCount => _inner.StartCount; public int OpenCount => _inner.OpenCount; public int UdpOpenCount => _inner.UdpOpenCount; public int DisposeCount => _inner.DisposeCount;
    public ValueTask ConfigureFastTcpAsync(ClientHostFastTcpBootstrapContext context, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (_inner.StartCount > 0) throw new InvalidOperationException("fasttcp context configured after start");
        ConfigureCount++; LastContext = context;
        return ValueTask.CompletedTask;
    }
    public ValueTask StartAsync(CancellationToken cancellationToken = default)
    {
        ConfiguredBeforeStart = ConfigureCount > 0;
        return _inner.StartAsync(cancellationToken);
    }
    public ValueTask<IEntryTcpFlow> OpenTcpExitAsync(TcpExitRequest request, CancellationToken cancellationToken = default)
        => _inner.OpenTcpExitAsync(request, cancellationToken);
    public ValueTask CloseAsync() => _inner.CloseAsync();
    public ValueTask DisposeAsync() => _inner.DisposeAsync();
}

public sealed class ThreeTierCompositeTests
{
    private static readonly ClientHostFastTcpBootstrapContext BootstrapContext = new(null!, null!);

    private static ClientHostCompositeExitOptions Options() => new()
    {
        MaintenanceInterval = TimeSpan.FromMilliseconds(10),
        InitialProbeDelay = TimeSpan.FromMilliseconds(300),
        ProbeBackoffMultiplier = 1.0,
        MaxProbeDelay = TimeSpan.FromMilliseconds(600),
        AttemptTimeout = TimeSpan.FromSeconds(2),
        InitialCarrierKindHint = ClientCarrierKind.StreamCore,
    };

    private static async Task WaitUntilAsync(Func<bool> condition, string what)
    {
        DateTime deadline = DateTime.UtcNow.AddSeconds(6);
        while (!condition())
        {
            if (DateTime.UtcNow >= deadline) Assert.Fail("Timed out waiting for " + what);
            await Task.Delay(10);
        }
    }

    [Fact]
    public async Task Primary_connected_never_creates_or_configures_raw_secondary_or_tls_tcp_and_exposes_three_tiers()
    {
        int rawCreated = 0, tlsTcpCreated = 0;
        var primary = new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.StreamCore, udpEnabled: true);
        var raw = new FakeFastTcpCarrierExit(TlsTcpTestData.NodeId);
        var tlsTcp = new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.TlsTcp);
        await using var composite = new ClientHostCompositeExit(TlsTcpTestData.NodeId,
            [() => primary, () => { rawCreated++; return raw; }, () => { tlsTcpCreated++; return tlsTcp; }], Options());
        await composite.ConfigureFastTcpAsync(BootstrapContext);
        await composite.StartAsync();
        Assert.Equal(ClientRuntimeState.Connected, composite.State);
        Assert.Equal(ClientCarrierKind.StreamCore, composite.CarrierKind);
        Assert.Equal(3, composite.TierCount);
        Assert.True(composite.IsUdpEnabled);
        Assert.Equal(0, rawCreated); Assert.Equal(0, tlsTcpCreated); Assert.Equal(0, raw.ConfigureCount); Assert.Equal(0, raw.StartCount);
        ClientHostCompositeSnapshot snapshot = composite.GetSnapshot();
        Assert.Equal(3, snapshot.TierCount); Assert.Equal(0, snapshot.ActiveTier);
        Assert.Equal(ClientRuntimeState.Connected, snapshot.TierStates[0]);
        Assert.Null(snapshot.TierStates[1]); Assert.Null(snapshot.TierStates[2]);
        Assert.Equal(3, snapshot.TierAttemptCounts.Count);
        IEntryTcpFlow flow = await composite.OpenTcpExitAsync(EntryRequest());
        Assert.Equal(1, primary.OpenCount); Assert.Equal(0, raw.OpenCount); Assert.Equal(0, tlsTcp.OpenCount);
        await flow.DisposeAsync();
    }

    [Fact]
    public async Task Primary_unavailable_uses_raw_secondary_with_bootstrap_context_delivered_before_start_and_never_starts_tls_tcp()
    {
        int rawCreated = 0, tlsTcpCreated = 0;
        var primary = new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.StreamCore, udpEnabled: true, ClientRuntimeState.Unavailable);
        var raw = new FakeFastTcpCarrierExit(TlsTcpTestData.NodeId);
        var tlsTcp = new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.TlsTcp, udpEnabled: false);
        await using var composite = new ClientHostCompositeExit(TlsTcpTestData.NodeId,
            [() => primary, () => { rawCreated++; return raw; }, () => { tlsTcpCreated++; return tlsTcp; }], Options());
        await composite.ConfigureFastTcpAsync(BootstrapContext);
        await composite.StartAsync();
        Assert.Equal(ClientRuntimeState.Connected, composite.State);
        Assert.Equal(ClientCarrierKind.FastTcpRaw, composite.CarrierKind);
        Assert.Equal(1, rawCreated); Assert.Equal(0, tlsTcpCreated);
        Assert.Equal(1, raw.ConfigureCount); Assert.Equal(1, raw.StartCount); Assert.True(raw.ConfiguredBeforeStart);
        Assert.Same(BootstrapContext, raw.LastContext);
        Assert.Equal(1, composite.GetSnapshot().ActiveTier);
        Assert.False(composite.IsUdpEnabled);
        IEntryTcpFlow flow = await composite.OpenTcpExitAsync(EntryRequest());
        Assert.Equal(0, primary.OpenCount); Assert.Equal(1, raw.OpenCount); Assert.Equal(0, tlsTcp.OpenCount);
        Assert.Equal(0, raw.UdpOpenCount);
        await Assert.ThrowsAsync<EntryFlowDispatchException>(async () => await composite.OpenUdpExitAsync(UdpRequest()));
        Assert.Equal(0, raw.UdpOpenCount); Assert.Equal(0, tlsTcpCreated);
        await flow.DisposeAsync();
    }

    [Fact]
    public async Task All_three_tiers_unavailable_fails_closed_without_direct_or_udp_path_then_recovers_through_tls_tcp()
    {
        var primary = new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.StreamCore, udpEnabled: true, ClientRuntimeState.Unavailable);
        var raw = new FakeFastTcpCarrierExit(TlsTcpTestData.NodeId, ClientRuntimeState.Unavailable);
        var tlsTcp = new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.TlsTcp, udpEnabled: false, startState: ClientRuntimeState.Unavailable);
        await using var composite = new ClientHostCompositeExit(TlsTcpTestData.NodeId,
            [() => primary, () => raw, () => tlsTcp], Options());
        await composite.ConfigureFastTcpAsync(BootstrapContext);
        await composite.StartAsync();
        Assert.Equal(ClientRuntimeState.Unavailable, composite.State);
        Assert.Equal(-1, composite.GetSnapshot().ActiveTier);
        Assert.Equal(3, composite.GetSnapshot().TierStates.Count);
        // Failed starts are retired immediately, so their tier slot has no live exit; none is connected.
        Assert.All(composite.GetSnapshot().TierStates, state => Assert.Null(state));
        Assert.False(composite.IsUdpEnabled);
        EntryFlowDispatchException open = await Assert.ThrowsAsync<EntryFlowDispatchException>(async () => await composite.OpenTcpExitAsync(EntryRequest()));
        Assert.Equal(EntryFlowFailure.Unavailable, open.Failure);
        Assert.Equal(0, primary.OpenCount + raw.OpenCount + tlsTcp.OpenCount);
        Assert.Throws<EntryFlowDispatchException>(() => composite.OpenUdpExitAsync(UdpRequest()).AsTask().GetAwaiter().GetResult());
        Assert.Equal(0, primary.UdpOpenCount + raw.UdpOpenCount + tlsTcp.UdpOpenCount);
        tlsTcp.StartState = ClientRuntimeState.Connected;
        await WaitUntilAsync(() => composite.State == ClientRuntimeState.Connected && composite.CarrierKind == ClientCarrierKind.TlsTcp,
            "TLS-TCP recovery after every tier was unavailable");
        Assert.Equal(2, composite.GetSnapshot().ActiveTier);
        Assert.True(composite.GetSnapshot().TierAttemptCounts[2] >= 1);
        Assert.False(composite.IsUdpEnabled);
        IEntryTcpFlow flow = await composite.OpenTcpExitAsync(EntryRequest());
        Assert.Equal(1, tlsTcp.OpenCount); Assert.Equal(0, raw.OpenCount); Assert.Equal(0, primary.OpenCount);
        await Assert.ThrowsAsync<EntryFlowDispatchException>(async () => await composite.OpenUdpExitAsync(UdpRequest()));
        Assert.Equal(0, tlsTcp.UdpOpenCount);
        await flow.DisposeAsync();
    }

    [Fact]
    public async Task Failover_walks_primary_to_raw_to_tls_tcp_for_new_flows_only_and_raw_recovery_redelivers_context_without_touching_old_flows()
    {
        int rawCreated = 0, tlsTcpCreated = 0;
        var primary = new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.StreamCore);
        var firstRaw = new FakeFastTcpCarrierExit(TlsTcpTestData.NodeId);
        FakeFastTcpCarrierExit? secondRaw = null;
        var tlsTcp = new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.TlsTcp);
        var events = new List<string>();
        ClientHostCompositeExitOptions options = new()
        {
            MaintenanceInterval = TimeSpan.FromMilliseconds(10),
            InitialProbeDelay = TimeSpan.FromMilliseconds(300),
            ProbeBackoffMultiplier = 1.0,
            MaxProbeDelay = TimeSpan.FromMilliseconds(600),
            AttemptTimeout = TimeSpan.FromSeconds(2),
            InitialCarrierKindHint = ClientCarrierKind.StreamCore,
            Observer = e => { lock (events) events.Add(e.Kind + ":" + e.ReasonCode); },
        };
        await using var composite = new ClientHostCompositeExit(TlsTcpTestData.NodeId,
            [() => primary,
             () => { rawCreated++; return rawCreated == 1 ? firstRaw : (secondRaw = new FakeFastTcpCarrierExit(TlsTcpTestData.NodeId)); },
             () => { tlsTcpCreated++; return tlsTcp; }], options);
        await composite.ConfigureFastTcpAsync(BootstrapContext);
        await composite.StartAsync();
        var primaryFlow = (FakeEchoFlow)await composite.OpenTcpExitAsync(EntryRequest());
        Assert.Equal(1, primary.OpenCount); Assert.Equal(0, rawCreated); Assert.Equal(0, tlsTcpCreated);

        primary.State = ClientRuntimeState.Unavailable;
        primary.StartState = ClientRuntimeState.Unavailable; // the lost primary never becomes healthy again in this scenario
        await WaitUntilAsync(() => composite.GetSnapshot().ActiveTier == 1 && composite.CarrierKind == ClientCarrierKind.FastTcpRaw,
            "raw secondary activation after primary loss");
        var rawFlow = (FakeEchoFlow)await composite.OpenTcpExitAsync(EntryRequest());
        Assert.Equal(1, firstRaw.OpenCount); Assert.Equal(0, tlsTcpCreated);
        Assert.Equal(1, primary.OpenCount); // the lost primary is never replayed for the new flow
        Assert.Equal(0, primaryFlow.Disposed);

        firstRaw.State = ClientRuntimeState.Unavailable;
        await WaitUntilAsync(() => composite.GetSnapshot().ActiveTier == 2 && composite.CarrierKind == ClientCarrierKind.TlsTcp,
            "TLS-TCP fallback activation after raw loss");
        var tlsTcpFlow = (FakeEchoFlow)await composite.OpenTcpExitAsync(EntryRequest());
        Assert.Equal(1, firstRaw.OpenCount); Assert.Equal(1, tlsTcp.OpenCount); Assert.Equal(1, tlsTcpCreated);
        Assert.Equal(0, primaryFlow.Disposed); Assert.Equal(0, rawFlow.Disposed);

        // Recovery probes prefer the raw middle tier over staying on TLS-TCP, and the retired raw tier is rebuilt
        // as a fresh session that receives the bootstrap context again before starting.
        await WaitUntilAsync(() => secondRaw is not null && composite.GetSnapshot().ActiveTier == 1 && composite.CarrierKind == ClientCarrierKind.FastTcpRaw,
            "raw secondary recovery while TLS-TCP stays untouched");
        Assert.Equal(2, rawCreated); Assert.Equal(1, tlsTcpCreated);
        Assert.Equal(1, secondRaw!.ConfigureCount); Assert.True(secondRaw.ConfiguredBeforeStart);
        Assert.Same(BootstrapContext, secondRaw.LastContext);
        var recoveredFlow = (FakeEchoFlow)await composite.OpenTcpExitAsync(EntryRequest());
        Assert.Equal(1, secondRaw.OpenCount); Assert.Equal(1, firstRaw.OpenCount); Assert.Equal(1, tlsTcp.OpenCount);
        Assert.Equal(0, primaryFlow.Disposed); Assert.Equal(0, rawFlow.Disposed); Assert.Equal(0, tlsTcpFlow.Disposed);
        lock (events)
        {
            // State-loss failover is driven by the supervisor tick (primary_lost/secondary_lost); the
            // explicit failover event is reserved for failures observed inside OpenTcpExitAsync.
            Assert.Contains("primary_lost:primary_lost", events);
            Assert.Contains("secondary_lost:secondary_lost", events);
            Assert.Contains("switch_to_secondary:secondary_recovered", events);
            Assert.Contains("primary_connected:primary_ready", events);
        }
        await recoveredFlow.DisposeAsync(); await tlsTcpFlow.DisposeAsync(); await rawFlow.DisposeAsync(); await primaryFlow.DisposeAsync();
    }

    [Fact]
    public async Task Two_tier_constructor_keeps_tier_count_two_and_ordered_fallback_semantics()
    {
        var primary = new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.StreamCore, udpEnabled: false, startState: ClientRuntimeState.Unavailable);
        var fallback = new FakeCarrierExit(TlsTcpTestData.NodeId, ClientCarrierKind.TlsTcp);
        await using var composite = new ClientHostCompositeExit(TlsTcpTestData.NodeId, () => primary, () => fallback, Options());
        await composite.StartAsync();
        Assert.Equal(2, composite.TierCount);
        Assert.Equal(2, composite.GetSnapshot().TierCount);
        Assert.Equal(1, composite.GetSnapshot().ActiveTier);
        Assert.Equal(ClientCarrierKind.TlsTcp, composite.CarrierKind);
        Assert.Equal(ClientRuntimeState.Connected, composite.State);
    }

    private static TcpExitRequest EntryRequest() => new(IPAddress.Loopback, 8080);
    private static UdpExitRequest UdpRequest() => new(IPAddress.Loopback, 5353);
}
