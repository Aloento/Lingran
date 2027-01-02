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
}
