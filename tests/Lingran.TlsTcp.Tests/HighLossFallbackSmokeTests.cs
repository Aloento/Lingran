using System.Net;
using System.Text.Json;
using Lingran.ClientHost;
using Lingran.Entry;
using Lingran.Exit;

namespace Lingran.TlsTcp.Tests;

/// <summary>
/// Smoke evidence for the explicit three-tier composition under a modeled loss-of-service collapse.
/// This test exercises the state-only switching path (the default, and also what happens when a carrier
/// reports loss of service before any quality threshold is reached): it injects State=Unavailable at the
/// modeled collapse point, which is a carrier-level failure injection, not real WAN shaping. The opt-in
/// measured quality-trigger path (quicStream.qualityFallback) is covered by ClientHost.Tests
/// ClientHostQualityFallbackCompositeTests with synthetic telemetry; no real packets are shaped here.
/// It verifies UDP -> FastTCP raw -> T1 -> fail-closed ordering, new-flow-only selection and that already
/// opened flows are never migrated or disposed by a tier switch.
/// </summary>
public sealed class HighLossFallbackSmokeTests
{
    private sealed record Step(string Name, string Action, string ActiveTier, string Carrier, string State, string OpenedFlow, int DisposedFlowCount, string OpenResult);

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
    public async Task QualityThresholdFallback_RecordsUdpToFastTcpToT1ToFailClosedWithoutFlowMigration()
    {
        string nodeId = T1TestData.NodeId;
        var primary = new FakeCarrierExit(nodeId, ClientCarrierKind.StreamCore, udpEnabled: true);
        var raw = new FakeFastTcpCarrierExit(nodeId);
        var t1 = new FakeCarrierExit(nodeId, ClientCarrierKind.TlsTcp, udpEnabled: false);
        var events = new List<ClientHostCompositeEvent>();
        var steps = new List<Step>();
        var openedFlows = new List<FakeEchoFlow>();
        ClientHostCompositeExitOptions options = new()
        {
            MaintenanceInterval = TimeSpan.FromMilliseconds(10),
            InitialProbeDelay = TimeSpan.FromSeconds(30),
            ProbeBackoffMultiplier = 1.0,
            MaxProbeDelay = TimeSpan.FromSeconds(60),
            AttemptTimeout = TimeSpan.FromSeconds(2),
            InitialCarrierKindHint = ClientCarrierKind.StreamCore,
            Observer = e => { lock (events) events.Add(e); },
        };
        await using var composite = new ClientHostCompositeExit(nodeId, [() => primary, () => raw, () => t1], options);
        await composite.ConfigureFastTcpAsync(new ClientHostFastTcpBootstrapContext(null!, null!));
        await composite.StartAsync();
        CancellationToken token = CancellationToken.None;

        async Task<FakeEchoFlow> OpenAsync()
        {
            var flow = (FakeEchoFlow)await composite.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080), token);
            openedFlows.Add(flow);
            return flow;
        }

        void Record(string name, string action, string opened, string openResult) => steps.Add(new Step(
            name, action, composite.GetSnapshot().ActiveTier.ToString(), composite.CarrierKind.ToString(), composite.State.ToString(),
            opened, openedFlows.Sum(f => f.Disposed), openResult));

        Assert.Equal(0, composite.GetSnapshot().ActiveTier);
        Assert.True(composite.IsUdpEnabled);
        FakeEchoFlow primaryFlow = await OpenAsync();
        Record("initial_udp", "initial StreamCoreV1 carrier active", "primary", "ok");

        // Model a UDP loss of service: the stream carrier reports Unavailable exactly as it does when its
        // transport/session is lost. Measured loss/goodput thresholds are an explicit opt-in quality policy
        // (quicStream.qualityFallback); this injection covers the state-driven path without that opt-in.
        primary.State = ClientRuntimeState.Unavailable;
        primary.StartState = ClientRuntimeState.Unavailable;
        await WaitUntilAsync(() => composite.GetSnapshot().ActiveTier == 1, "FastTCP raw secondary after UDP quality collapse");
        FakeEchoFlow rawFlow = await OpenAsync();
        Assert.Equal(0, primaryFlow.Disposed);
        Assert.Throws<EntryFlowDispatchException>(() => composite.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Loopback, 5353), token).AsTask().GetAwaiter().GetResult());
        Record("udp_threshold_to_fasttcp", "inject carrier State=Unavailable at UDP quality threshold; new flow selects FastTCP raw", "raw", "ok; UDP open rejected");

        raw.State = ClientRuntimeState.Unavailable;
        raw.StartState = ClientRuntimeState.Unavailable;
        await WaitUntilAsync(() => composite.GetSnapshot().ActiveTier == 2, "T1 fallback after FastTCP loss");
        FakeEchoFlow t1Flow = await OpenAsync();
        Assert.Equal(0, primaryFlow.Disposed);
        Assert.Equal(0, rawFlow.Disposed);
        Assert.Throws<EntryFlowDispatchException>(() => composite.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Loopback, 5353), token).AsTask().GetAwaiter().GetResult());
        Record("fasttcp_fail_to_t1", "inject FastTCP raw carrier State=Unavailable; new flow selects T1/TLS-TCP", "fallback", "ok; UDP open rejected");

        t1.State = ClientRuntimeState.Unavailable;
        t1.StartState = ClientRuntimeState.Unavailable;
        await WaitUntilAsync(() => composite.State != ClientRuntimeState.Connected && composite.GetSnapshot().ActiveTier == -1, "all-tiers-down fail-closed state");
        EntryFlowDispatchException failClosed = await Assert.ThrowsAsync<EntryFlowDispatchException>(async () => await composite.OpenTcpExitAsync(new TcpExitRequest(IPAddress.Loopback, 8080), token));
        Assert.Equal(EntryFlowFailure.Unavailable, failClosed.Failure);
        Assert.Throws<EntryFlowDispatchException>(() => composite.OpenUdpExitAsync(new UdpExitRequest(IPAddress.Loopback, 5353), token).AsTask().GetAwaiter().GetResult());
        Assert.Equal(0, primaryFlow.Disposed);
        Assert.Equal(0, rawFlow.Disposed);
        Assert.Equal(0, t1Flow.Disposed);
        Record("all_fail_closed", "inject T1 State=Unavailable; every carrier down; TCP and UDP opens must fail closed without DIRECT", "none", "EntryFlowDispatchException Unavailable");

        Assert.Equal(1, primary.OpenCount);
        Assert.Equal(1, raw.OpenCount);
        Assert.Equal(1, t1.OpenCount);
        Assert.False(composite.IsUdpEnabled);
        string? outPath = Environment.GetEnvironmentVariable("LINGRAN_HIGH_LOSS_FALLBACK_OUT");
        if (!string.IsNullOrWhiteSpace(outPath))
        {
            string fullPath = Path.GetFullPath(outPath);
            string? directory = Path.GetDirectoryName(fullPath);
            if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
            object report = new
            {
                kind = "lingran-highloss-fallback-smoke",
                version = 1,
                timestampUtc = DateTimeOffset.UtcNow.ToString("O"),
                synthetic = true,
                boundary = "Composite behavior smoke only. Carrier State=Unavailable is injected at a modeled loss-of-service collapse; no real network shaping or carrier loss measurement is performed here. The opt-in measured quality path is covered by synthetic-telemetry tests in ClientHost.Tests.",
                productFinding = "ClientHostCompositeExit keeps the default state-only switching (StreamCoreV1 -> T1, or the explicit StreamCoreV1 -> FastTCP raw -> T1 three-tier) unless quicStream.qualityFallback is configured. With that opt-in block, real StreamCore runtime loss/delivery/goodput EWMA telemetry is monitored per window with consecutive-window hysteresis, cooldown and trial backoff; sustained degradation moves only new flows to the next healthy lower tier and fails closed when none is healthy. Without the opt-in, a Connected high-loss StreamCore keeps receiving new flows until its own session fails.",
                configuration = new
                {
                    tiers = new[] { "StreamCoreV1 UDP", "FastTCP raw", "T1/TLS-TCP" }, 
                    establishedFlowsMigrated = false,
                    directPath = false,
                    udpDuringFallback = "rejected fail-closed",
                    qualityFallbackOptIn = "quicStream.qualityFallback (absent in this state-only smoke)",
                },
                steps,
                events = events.ToArray(),
                finalSnapshot = composite.GetSnapshot(),
                finalOpenCounts = new { primary = primary.OpenCount, raw = raw.OpenCount, t1 = t1.OpenCount },
                openFlowsStillUndisposed = openedFlows.Count,
            };
            File.WriteAllText(fullPath, JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true }));
        }
        await primaryFlow.DisposeAsync();
        await rawFlow.DisposeAsync();
        await t1Flow.DisposeAsync();
    }
}
