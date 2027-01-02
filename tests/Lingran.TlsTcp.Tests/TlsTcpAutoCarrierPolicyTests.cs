using Lingran.TunnelCore;

namespace Lingran.TlsTcp.Tests;

public sealed class TlsTcpAutoCarrierPolicyTests
{
    private static Func<string, string?> Env(params (string Key, string Value)[] pairs)
    {
        var env = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (var (key, value) in pairs) env[key] = value;
        return key => env.GetValueOrDefault(key);
    }

    [Fact]
    public void Manual_carriers_take_precedence_and_default_remains_one()
    {
        Assert.Equal(1, TlsTcpCarrierTuning.Carriers(Env()));
        Assert.Equal(2, TlsTcpCarrierTuning.Carriers(Env((TlsTcpCarrierTuning.CarriersVariable, "2"), (TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "500"))));
        Assert.Equal(1, TlsTcpCarrierTuning.Carriers(Env((TlsTcpCarrierTuning.CarriersVariable, "abc"), (TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "500"))));
    }

    [Fact]
    public void Auto_policy_selects_high_bandwidth_carriers_from_initial_probe_only()
    {
        Assert.Equal(4, TlsTcpCarrierTuning.Carriers(Env((TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "500"))));
        Assert.Equal(3, TlsTcpCarrierTuning.Carriers(Env((TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "500"), (TunnelLinkTuningPolicy.HbCarriersVariable, "3"))));
        Assert.Equal(1, TlsTcpCarrierTuning.Carriers(Env((TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "100"))));
        Assert.Equal(1, TlsTcpCarrierTuning.Carriers(Env((TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "299.9"))));
        Assert.Equal(4, TlsTcpCarrierTuning.Carriers(Env((TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "300"))));
        Assert.Equal(4, TlsTcpCarrierTuning.Carriers(Env((TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "500"), (TunnelLinkTuningPolicy.HbCarriersVariable, "4"))));
        Assert.Equal(6, TlsTcpCarrierTuning.Carriers(Env((TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "500"), (TunnelLinkTuningPolicy.HbCarriersVariable, "6"))));
        Assert.Equal(4, TlsTcpCarrierTuning.Carriers(Env((TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "500"), (TunnelLinkTuningPolicy.HbCarriersVariable, "7"))));
        Assert.Equal(1, TlsTcpCarrierTuning.Carriers(Env((TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "100"), (TunnelLinkTuningPolicy.HbCarriersVariable, "6"))));
        Assert.Equal(1, TlsTcpCarrierTuning.Carriers(Env((TunnelLinkTuningPolicy.AutoVariable, "1"))));
        Assert.Equal(1, TlsTcpCarrierTuning.Carriers(Env((TunnelLinkTuningPolicy.AutoVariable, "0"), (TunnelLinkTuningPolicy.ProbeVariable, "500"))));
        // Auto tuning is on by default; explicit false/off values remain opt-outs.
        Assert.Equal(4, TlsTcpCarrierTuning.Carriers(Env((TunnelLinkTuningPolicy.ProbeVariable, "500"))));
        Assert.Equal(1, TlsTcpCarrierTuning.Carriers(Env((TunnelLinkTuningPolicy.ProbeVariable, "100"))));
        Assert.Equal(1, TlsTcpCarrierTuning.Carriers(Env()));
        Assert.Equal(1, TlsTcpCarrierTuning.Carriers(Env((TunnelLinkTuningPolicy.AutoVariable, "false"), (TunnelLinkTuningPolicy.ProbeVariable, "500"))));
        Assert.Equal(1, TlsTcpCarrierTuning.Carriers(Env((TunnelLinkTuningPolicy.AutoVariable, "off"), (TunnelLinkTuningPolicy.ProbeVariable, "500"))));
    }
}
