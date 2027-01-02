using Lingran.TunnelCore;

namespace Lingran.TlsTcp.Tests;

public sealed class TlsTcpFlowWindowOverrideTests
{
    private static Func<string, string?> Env(params (string Key, string Value)[] pairs)
    {
        var env = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (var (key, value) in pairs) env[key] = value;
        return key => env.GetValueOrDefault(key);
    }

    [Fact]
    public void Flow_window_override_parses_bounds_and_falls_back_to_configured()
    {
        const int configured = 4 * 1024 * 1024;
        Assert.Equal(configured, TlsTcpFlowTuning.FlowReceiveWindowBytes(configured, static _ => null, false, out bool none));
        Assert.False(none);
        Assert.Equal(32 * 1024 * 1024, TlsTcpFlowTuning.FlowReceiveWindowBytes(configured, Env((TlsTcpFlowTuning.FlowWindowVariable, "33554432")), false, out bool big));
        Assert.True(big);
        Assert.Equal(4096, TlsTcpFlowTuning.FlowReceiveWindowBytes(configured, Env((TlsTcpFlowTuning.FlowWindowVariable, "4096")), false, out bool small));
        Assert.True(small);
        foreach (string invalid in new[] { "0", "2048", "33554433", "abc", "-1", "16777216.5" })
        {
            Assert.Equal(configured, TlsTcpFlowTuning.FlowReceiveWindowBytes(configured, Env((TlsTcpFlowTuning.FlowWindowVariable, invalid)), false, out bool overridden));
            Assert.False(overridden);
        }
    }

    [Fact]
    public void Max_concurrent_flows_override_parses_bounds_and_falls_back()
    {
        Assert.Equal(64, TlsTcpFlowTuning.MaxConcurrentFlows(64, static _ => null, false, out bool none));
        Assert.False(none);
        Assert.Equal(8, TlsTcpFlowTuning.MaxConcurrentFlows(64, Env((TlsTcpFlowTuning.MaxConcurrentFlowsVariable, "8")), false, out bool set));
        Assert.True(set);
        foreach (string invalid in new[] { "0", "1025", "abc", "-4" })
        {
            Assert.Equal(64, TlsTcpFlowTuning.MaxConcurrentFlows(64, Env((TlsTcpFlowTuning.MaxConcurrentFlowsVariable, invalid)), false, out bool overridden));
            Assert.False(overridden);
        }
    }

    [Fact]
    public void Receive_window_budget_rejects_unsafe_combinations()
    {
        TlsTcpFlowTuning.ValidateReceiveWindowBudget(4 * 1024 * 1024, 64);
        TlsTcpFlowTuning.ValidateReceiveWindowBudget(16 * 1024 * 1024, 16);
        TlsTcpFlowTuning.ValidateReceiveWindowBudget(32 * 1024 * 1024, 8);
        Assert.Throws<ArgumentOutOfRangeException>(() => TlsTcpFlowTuning.ValidateReceiveWindowBudget(32 * 1024 * 1024, 9));
        Assert.Throws<ArgumentOutOfRangeException>(() => TlsTcpFlowTuning.ValidateReceiveWindowBudget(32 * 1024 * 1024, 64));
        Assert.Throws<ArgumentOutOfRangeException>(() => TlsTcpFlowTuning.ValidateReceiveWindowBudget(16 * 1024 * 1024, 17));

        TlsTcpFlowTuning.ValidateServerReceiveWindowBudget(32 * 1024 * 1024, 8, 4, 8);
        Assert.Throws<ArgumentOutOfRangeException>(() => TlsTcpFlowTuning.ValidateServerReceiveWindowBudget(32 * 1024 * 1024, 16, 4, 16));
        // Global flow cap 8 makes 1 session x 9 per-connection flows safe (effective flows = min(8, 9) = 8).
        TlsTcpFlowTuning.ValidateServerReceiveWindowBudget(32 * 1024 * 1024, 8, 1, 9);
        Assert.Throws<ArgumentOutOfRangeException>(() => TlsTcpFlowTuning.ValidateServerReceiveWindowBudget(32 * 1024 * 1024, 16, 1, 9));
    }

    [Fact]
    public void Tunnel_protocol_and_mux_options_accept_32MiB_but_not_more()
    {
        Assert.Equal(32 * 1024 * 1024, TunnelProtocol.MaxFlowWindowBytes);
        Assert.Equal(TunnelProtocol.MaxFlowWindowBytes, TlsTcpProtocol.MaxFlowWindowBytes);
        new TunnelFlowMuxOptions { FlowReceiveWindowBytes = 32 * 1024 * 1024, MaxConcurrentFlows = 8 }.Validate();
        Assert.Throws<ArgumentOutOfRangeException>(() => new TunnelFlowMuxOptions { FlowReceiveWindowBytes = 32 * 1024 * 1024 + 1, MaxConcurrentFlows = 8 }.Validate());
    }

    [Fact]
    public void Auto_high_selects_24MiB_window_and_eight_flow_caps_while_low_and_off_are_unchanged()
    {
        const int defaultWindow = 4 * 1024 * 1024;
        const int defaultFlows = 64;
        const int autoWindow = 24 * 1024 * 1024;
        var high = Env((TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "500"));

        Assert.Equal(autoWindow, TlsTcpFlowTuning.FlowReceiveWindowBytes(defaultWindow, high, false, out bool windowOverridden));
        Assert.True(windowOverridden);
        Assert.Equal(8, TlsTcpFlowTuning.MaxConcurrentFlows(defaultFlows, high, false, out bool flowsOverridden));
        Assert.True(flowsOverridden);
        Assert.Equal(8, TlsTcpFlowTuning.ServerMaxConcurrentFlows(defaultFlows, high, false, out bool serverCapped));
        Assert.True(serverCapped);
        // Lower configured limits are respected; the auto tier never raises them.
        Assert.Equal(4, TlsTcpFlowTuning.MaxConcurrentFlows(4, high, false, out bool lowerClient));
        Assert.False(lowerClient);
        Assert.Equal(4, TlsTcpFlowTuning.ServerMaxConcurrentFlows(4, high, false, out bool lowerServer));
        Assert.False(lowerServer);

        var low = Env((TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "100"));
        Assert.Equal(defaultWindow, TlsTcpFlowTuning.FlowReceiveWindowBytes(defaultWindow, low, false, out bool lowWindowOverridden));
        Assert.False(lowWindowOverridden);
        Assert.Equal(defaultFlows, TlsTcpFlowTuning.MaxConcurrentFlows(defaultFlows, low, false, out bool lowFlowsOverridden));
        Assert.False(lowFlowsOverridden);
        Assert.Equal(defaultFlows, TlsTcpFlowTuning.ServerMaxConcurrentFlows(defaultFlows, low, false, out bool lowServerCapped));
        Assert.False(lowServerCapped);

        var off = Env((TunnelLinkTuningPolicy.AutoVariable, "0"), (TunnelLinkTuningPolicy.ProbeVariable, "500"));
        Assert.Equal(defaultWindow, TlsTcpFlowTuning.FlowReceiveWindowBytes(defaultWindow, off, false, out _));
        Assert.Equal(defaultFlows, TlsTcpFlowTuning.MaxConcurrentFlows(defaultFlows, off, false, out _));
        Assert.Equal(defaultFlows, TlsTcpFlowTuning.ServerMaxConcurrentFlows(defaultFlows, off, false, out _));

        // Auto mode is on by default; a valid high probe selects the high-bandwidth windows, while a missing
        // probe keeps the single-carrier/default tuning.
        var defaultAuto = Env((TunnelLinkTuningPolicy.ProbeVariable, "500"));
        Assert.Equal(autoWindow, TlsTcpFlowTuning.FlowReceiveWindowBytes(defaultWindow, defaultAuto, false, out bool defaultWindowOverridden));
        Assert.True(defaultWindowOverridden);
        Assert.Equal(8, TlsTcpFlowTuning.MaxConcurrentFlows(defaultFlows, defaultAuto, false, out bool defaultFlowsOverridden));
        Assert.True(defaultFlowsOverridden);
        var noProbe = Env();
        Assert.Equal(defaultWindow, TlsTcpFlowTuning.FlowReceiveWindowBytes(defaultWindow, noProbe, false, out _));
        Assert.Equal(defaultFlows, TlsTcpFlowTuning.MaxConcurrentFlows(defaultFlows, noProbe, false, out _));

        // Explicit manual flow-window / flow-limit overrides win over the auto tier.
        var manual = Env(
            (TunnelLinkTuningPolicy.AutoVariable, "1"),
            (TunnelLinkTuningPolicy.ProbeVariable, "500"),
            (TlsTcpFlowTuning.FlowWindowVariable, "16777216"),
            (TlsTcpFlowTuning.MaxConcurrentFlowsVariable, "4"));
        Assert.Equal(16 * 1024 * 1024, TlsTcpFlowTuning.FlowReceiveWindowBytes(defaultWindow, manual, false, out bool manualWindow));
        Assert.True(manualWindow);
        Assert.Equal(4, TlsTcpFlowTuning.MaxConcurrentFlows(defaultFlows, manual, false, out bool manualFlows));
        Assert.True(manualFlows);
    }

    [Fact]
    public void Auto_high_24MiB_window_eight_flows_fits_budget_and_conflicting_limits_are_rejected()
    {
        const int autoWindow = 24 * 1024 * 1024;
        var high = Env((TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "500"));
        int window = TlsTcpFlowTuning.FlowReceiveWindowBytes(4 * 1024 * 1024, high, false, out bool windowOverridden);
        int maxFlows = TlsTcpFlowTuning.MaxConcurrentFlows(64, high, false, out bool flowsOverridden);
        int serverMaxFlows = TlsTcpFlowTuning.ServerMaxConcurrentFlows(64, high, false, out bool serverCapped);
        int serverPerConnection = TlsTcpFlowTuning.ServerMaxConcurrentFlows(64, high, false, out _);
        Assert.True(windowOverridden && flowsOverridden && serverCapped);
        Assert.Equal(autoWindow, window);
        Assert.Equal(8, maxFlows);
        Assert.Equal(8, serverMaxFlows);
        Assert.Equal(192L * 1024 * 1024, (long)window * maxFlows);
        TlsTcpFlowTuning.ValidateReceiveWindowBudget(window, maxFlows);
        TlsTcpFlowTuning.ValidateServerReceiveWindowBudget(window, serverMaxFlows, 4, serverPerConnection);

        // Uncapped 16-flow or 11-flow combinations with the 24 MiB window exceed the 256 MiB budget.
        Assert.Throws<ArgumentOutOfRangeException>(() => TlsTcpFlowTuning.ValidateReceiveWindowBudget(autoWindow, 11));
        Assert.Throws<ArgumentOutOfRangeException>(() => TlsTcpFlowTuning.ValidateServerReceiveWindowBudget(autoWindow, 16, 4, 16));

        // A conflicting manual client flow-limit override wins, then fails client budget validation instead of being silently clamped.
        var conflict = Env(
            (TunnelLinkTuningPolicy.AutoVariable, "1"),
            (TunnelLinkTuningPolicy.ProbeVariable, "500"),
            (TlsTcpFlowTuning.MaxConcurrentFlowsVariable, "16"));
        int conflictWindow = TlsTcpFlowTuning.FlowReceiveWindowBytes(4 * 1024 * 1024, conflict, false, out bool conflictWindowOverridden);
        int conflictFlows = TlsTcpFlowTuning.MaxConcurrentFlows(64, conflict, false, out bool conflictFlowsOverridden);
        Assert.True(conflictWindowOverridden && conflictFlowsOverridden);
        Assert.Equal(autoWindow, conflictWindow);
        Assert.Equal(16, conflictFlows);
        Assert.Throws<ArgumentOutOfRangeException>(() => TlsTcpFlowTuning.ValidateReceiveWindowBudget(conflictWindow, conflictFlows));
    }

    [Fact]
    public void Auto_high_32MiB_window_override_caps_flows_at_eight_and_fits_the_256MiB_budget()
    {
        var c6 = Env(
            (TunnelLinkTuningPolicy.AutoVariable, "1"),
            (TunnelLinkTuningPolicy.ProbeVariable, "1000"),
            (TunnelLinkTuningPolicy.HbWindowVariable, "33554432"));
        int window = TlsTcpFlowTuning.FlowReceiveWindowBytes(4 * 1024 * 1024, c6, false, out bool windowOverridden);
        int maxFlows = TlsTcpFlowTuning.MaxConcurrentFlows(64, c6, false, out bool flowsOverridden);
        int serverMaxFlows = TlsTcpFlowTuning.ServerMaxConcurrentFlows(64, c6, false, out bool serverCapped);
        int serverPerConnection = TlsTcpFlowTuning.ServerMaxConcurrentFlows(64, c6, false, out _);
        Assert.True(windowOverridden && flowsOverridden && serverCapped);
        Assert.Equal(32 * 1024 * 1024, window);
        Assert.Equal(8, maxFlows);
        Assert.Equal(8, serverMaxFlows);
        Assert.Equal(8, serverPerConnection);
        Assert.Equal(256L * 1024 * 1024, (long)window * maxFlows);
        TlsTcpFlowTuning.ValidateReceiveWindowBudget(window, maxFlows);
        TlsTcpFlowTuning.ValidateServerReceiveWindowBudget(window, serverMaxFlows, 4, serverPerConnection);

        // One flow beyond the eight-flow cap no longer fits with a 32 MiB window.
        Assert.Throws<ArgumentOutOfRangeException>(() => TlsTcpFlowTuning.ValidateReceiveWindowBudget(window, 9));
        Assert.Throws<ArgumentOutOfRangeException>(() => TlsTcpFlowTuning.ValidateServerReceiveWindowBudget(window, 16, 4, 16));
    }
}
