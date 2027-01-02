using Lingran.TunnelCore;

namespace Lingran.TunnelCore.Tests;

public sealed class TunnelLinkTuningPolicyTests
{
    private static Func<string, string?> Env(params (string Key, string Value)[] pairs)
    {
        var env = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (var (key, value) in pairs) env[key] = value;
        return key => env.GetValueOrDefault(key);
    }

    [Fact]
    public void Auto_disabled_keeps_existing_default_and_manual_tuning()
    {
        Assert.Null(TunnelLinkTuningPolicy.Decide(Env()));
        Assert.Equal(TunnelEffectiveWindowMode.Off, TunnelEffectiveWindowTuning.FromEnvironment(Env()).Mode);

        Assert.Null(TunnelLinkTuningPolicy.Decide(Env((TunnelLinkTuningPolicy.AutoVariable, "0"), (TunnelLinkTuningPolicy.ProbeVariable, "500"))));
        Assert.Equal(TunnelEffectiveWindowMode.Off, TunnelEffectiveWindowTuning.FromEnvironment(Env((TunnelLinkTuningPolicy.AutoVariable, "0"), (TunnelLinkTuningPolicy.ProbeVariable, "500"))).Mode);

        var manualAdaptive = Env((TunnelEffectiveWindowTuning.AdaptiveVariable, "1"), (TunnelEffectiveWindowTuning.FloorVariable, "2097152"), (TunnelEffectiveWindowTuning.FixedVariable, "2048"));
        TunnelLinkTuningDecision? disabled = TunnelLinkTuningPolicy.Decide(Env());
        Assert.Null(disabled);
        TunnelEffectiveWindowSettings adaptive = TunnelEffectiveWindowTuning.FromEnvironment(manualAdaptive);
        Assert.Equal(TunnelEffectiveWindowMode.Adaptive, adaptive.Mode);
        Assert.Equal(2097152, adaptive.FloorBytes);
        var manualFixed = Env((TunnelEffectiveWindowTuning.FixedVariable, "8388608"), (TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "100"));
        TunnelEffectiveWindowSettings fixedWindow = TunnelEffectiveWindowTuning.FromEnvironment(manualFixed);
        Assert.Equal(TunnelEffectiveWindowMode.Fixed, fixedWindow.Mode);
        Assert.Equal(8388608, fixedWindow.FixedBytes);
    }

    [Fact]
    public void High_bandwidth_probe_selects_fixed_24MiB_eight_flows_and_default_four_carriers()
    {
        var env = Env((TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "500"));
        TunnelLinkTuningDecision decision = Assert.IsType<TunnelLinkTuningDecision>(TunnelLinkTuningPolicy.Decide(env));
        Assert.True(decision.HighBandwidth);
        Assert.Equal(4, decision.Carriers);
        Assert.Equal(TunnelEffectiveWindowMode.Fixed, decision.WindowMode);
        Assert.Equal(24 * 1024 * 1024, decision.FixedWindowBytes);
        Assert.Equal(24 * 1024 * 1024, decision.ReceiveWindowBytes);
        Assert.Equal(8, decision.MaxConcurrentFlows);
        Assert.Equal(TunnelLinkTuningPolicy.HbFixedWindowBytes, decision.FixedWindowBytes);
        Assert.Equal(TunnelLinkTuningPolicy.HbMaxConcurrentFlows, decision.MaxConcurrentFlows);
        Assert.Equal(300, decision.ThresholdMbps);
        Assert.Equal(500, decision.ProbeMbps);

        TunnelEffectiveWindowSettings window = TunnelEffectiveWindowTuning.FromEnvironment(env);
        Assert.Equal(TunnelEffectiveWindowMode.Fixed, window.Mode);
        Assert.Equal(24 * 1024 * 1024, window.FixedBytes);
    }

    [Fact]
    public void Low_bandwidth_probe_selects_single_carrier_adaptive_with_defaults()
    {
        var env = Env((TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "100"));
        TunnelLinkTuningDecision decision = Assert.IsType<TunnelLinkTuningDecision>(TunnelLinkTuningPolicy.Decide(env));
        Assert.False(decision.HighBandwidth);
        Assert.Equal(1, decision.Carriers);
        Assert.Equal(TunnelEffectiveWindowMode.Adaptive, decision.WindowMode);
        Assert.Equal(0, decision.FixedWindowBytes);
        Assert.Equal(0, decision.ReceiveWindowBytes);
        Assert.Equal(0, decision.MaxConcurrentFlows);
        Assert.Equal(100, decision.ProbeMbps);

        TunnelEffectiveWindowSettings window = TunnelEffectiveWindowTuning.FromEnvironment(env);
        Assert.Equal(TunnelEffectiveWindowMode.Adaptive, window.Mode);
        Assert.Equal(TunnelEffectiveWindowTuning.DefaultFloorBytes, window.FloorBytes);
        Assert.Equal(TunnelEffectiveWindowTuning.DefaultStartBytes, window.StartBytes);
        Assert.Equal(TunnelEffectiveWindowTuning.DefaultHeadroomPercent, window.HeadroomPercent);
        Assert.Equal(TunnelEffectiveWindowTuning.DefaultMinHeadroomBytes, window.MinHeadroomBytes);
        Assert.Equal(TunnelEffectiveWindowTuning.DefaultDeadbandPercent, window.DeadbandPercent);
    }

    [Fact]
    public void Missing_or_invalid_probe_falls_back_to_existing_defaults()
    {
        Assert.Null(TunnelLinkTuningPolicy.Decide(Env((TunnelLinkTuningPolicy.AutoVariable, "1"))));
        Assert.Null(TunnelLinkTuningPolicy.Decide(Env((TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, ""))));
        Assert.Null(TunnelLinkTuningPolicy.Decide(Env((TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "0"))));
        Assert.Null(TunnelLinkTuningPolicy.Decide(Env((TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "-5"))));
        Assert.Null(TunnelLinkTuningPolicy.Decide(Env((TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "abc"))));
        Assert.Null(TunnelLinkTuningPolicy.Decide(Env((TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "NaN"))));
        Assert.Null(TunnelLinkTuningPolicy.Decide(Env((TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "Infinity"))));
        Assert.Null(TunnelLinkTuningPolicy.Decide(Env((TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "1000001"))));
        Assert.Equal(TunnelEffectiveWindowMode.Off, TunnelEffectiveWindowTuning.FromEnvironment(Env((TunnelLinkTuningPolicy.AutoVariable, "1"))).Mode);
        TunnelEffectiveWindowSettings manual = TunnelEffectiveWindowTuning.FromEnvironment(Env((TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelEffectiveWindowTuning.AdaptiveVariable, "1")));
        Assert.Equal(TunnelEffectiveWindowMode.Adaptive, manual.Mode);
    }

    [Fact]
    public void Manual_window_and_carrier_settings_take_precedence_over_auto()
    {
        var fixedManual = Env((TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "500"), (TunnelEffectiveWindowTuning.FixedVariable, "8388608"));
        TunnelEffectiveWindowSettings fixedWindow = TunnelEffectiveWindowTuning.FromEnvironment(fixedManual);
        Assert.Equal(TunnelEffectiveWindowMode.Fixed, fixedWindow.Mode);
        Assert.Equal(8388608, fixedWindow.FixedBytes);

        var adaptiveManual = Env((TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "500"), (TunnelEffectiveWindowTuning.AdaptiveVariable, "1"), (TunnelEffectiveWindowTuning.FloorVariable, "1048576"));
        TunnelEffectiveWindowSettings adaptive = TunnelEffectiveWindowTuning.FromEnvironment(adaptiveManual);
        Assert.Equal(TunnelEffectiveWindowMode.Adaptive, adaptive.Mode);
        Assert.Equal(1048576, adaptive.FloorBytes);

        var adaptiveExplicitOff = Env((TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "500"), (TunnelEffectiveWindowTuning.AdaptiveVariable, "0"));
        Assert.Equal(TunnelEffectiveWindowMode.Off, TunnelEffectiveWindowTuning.FromEnvironment(adaptiveExplicitOff).Mode);
    }

    [Fact]
    public void Threshold_boundary_and_knobs_are_applied_deterministically()
    {
        var below = Env((TunnelLinkTuningPolicy.AutoVariable, "true"), (TunnelLinkTuningPolicy.ProbeVariable, "349.9"), (TunnelLinkTuningPolicy.ThresholdVariable, "350"), (TunnelLinkTuningPolicy.HbCarriersVariable, "3"));
        TunnelLinkTuningDecision d1 = Assert.IsType<TunnelLinkTuningDecision>(TunnelLinkTuningPolicy.Decide(below));
        Assert.False(d1.HighBandwidth);
        Assert.Equal(1, d1.Carriers);
        Assert.Equal(0, d1.ReceiveWindowBytes);
        Assert.Equal(0, d1.MaxConcurrentFlows);
        Assert.Equal(350, d1.ThresholdMbps);

        var atThreshold = Env((TunnelLinkTuningPolicy.AutoVariable, "true"), (TunnelLinkTuningPolicy.ProbeVariable, "350"), (TunnelLinkTuningPolicy.ThresholdVariable, "350"), (TunnelLinkTuningPolicy.HbCarriersVariable, "3"));
        TunnelLinkTuningDecision d2 = Assert.IsType<TunnelLinkTuningDecision>(TunnelLinkTuningPolicy.Decide(atThreshold));
        Assert.True(d2.HighBandwidth);
        Assert.Equal(3, d2.Carriers);
        Assert.Equal(TunnelEffectiveWindowMode.Fixed, d2.WindowMode);
        Assert.Equal(24 * 1024 * 1024, d2.FixedWindowBytes);
        Assert.Equal(24 * 1024 * 1024, d2.ReceiveWindowBytes);
        Assert.Equal(8, d2.MaxConcurrentFlows);

        // Repeated calls with the same initial probe return the same decision (no runtime-rate input exists).
        Assert.Equal(d2, TunnelLinkTuningPolicy.Decide(atThreshold));
        Assert.Equal(d2, TunnelLinkTuningPolicy.Decide(atThreshold));
    }

    [Fact]
    public void Invalid_threshold_and_carrier_knobs_fall_back_to_defaults()
    {
        var env = Env((TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "300"), (TunnelLinkTuningPolicy.ThresholdVariable, "10"), (TunnelLinkTuningPolicy.HbCarriersVariable, "8"));
        TunnelLinkTuningDecision d = Assert.IsType<TunnelLinkTuningDecision>(TunnelLinkTuningPolicy.Decide(env));
        Assert.True(d.HighBandwidth);
        Assert.Equal(4, d.Carriers);
        Assert.Equal(300, d.ThresholdMbps);

        var env2 = Env((TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "300"), (TunnelLinkTuningPolicy.ThresholdVariable, "abc"), (TunnelLinkTuningPolicy.HbCarriersVariable, "1"));
        TunnelLinkTuningDecision d2 = Assert.IsType<TunnelLinkTuningDecision>(TunnelLinkTuningPolicy.Decide(env2));
        Assert.True(d2.HighBandwidth);
        Assert.Equal(4, d2.Carriers);
        Assert.Equal(300, d2.ThresholdMbps);
    }

    [Fact]
    public void High_bandwidth_probe_accepts_opt_in_six_carriers_and_rejects_values_above_the_cap()
    {
        var six = Env(
            (TunnelLinkTuningPolicy.AutoVariable, "1"),
            (TunnelLinkTuningPolicy.ProbeVariable, "1000"),
            (TunnelLinkTuningPolicy.HbCarriersVariable, "6"));
        TunnelLinkTuningDecision d6 = Assert.IsType<TunnelLinkTuningDecision>(TunnelLinkTuningPolicy.Decide(six));
        Assert.True(d6.HighBandwidth);
        Assert.Equal(6, d6.Carriers);
        Assert.Equal(TunnelEffectiveWindowMode.Fixed, d6.WindowMode);
        Assert.Equal(24 * 1024 * 1024, d6.FixedWindowBytes);
        Assert.Equal(24 * 1024 * 1024, d6.ReceiveWindowBytes);
        Assert.Equal(8, d6.MaxConcurrentFlows);

        var seven = Env(
            (TunnelLinkTuningPolicy.AutoVariable, "1"),
            (TunnelLinkTuningPolicy.ProbeVariable, "1000"),
            (TunnelLinkTuningPolicy.HbCarriersVariable, "7"));
        TunnelLinkTuningDecision d7 = Assert.IsType<TunnelLinkTuningDecision>(TunnelLinkTuningPolicy.Decide(seven));
        Assert.Equal(4, d7.Carriers);
        Assert.Equal(24 * 1024 * 1024, d7.FixedWindowBytes);
        Assert.Equal(24 * 1024 * 1024, d7.ReceiveWindowBytes);
        Assert.Equal(8, d7.MaxConcurrentFlows);
    }

    [Fact]
    public void High_bandwidth_window_override_selects_32MiB_and_invalid_values_fall_back_to_24MiB()
    {
        var c6 = Env(
            (TunnelLinkTuningPolicy.AutoVariable, "1"),
            (TunnelLinkTuningPolicy.ProbeVariable, "1000"),
            (TunnelLinkTuningPolicy.HbWindowVariable, "33554432"));
        TunnelLinkTuningDecision decision = Assert.IsType<TunnelLinkTuningDecision>(TunnelLinkTuningPolicy.Decide(c6));
        Assert.True(decision.HighBandwidth);
        Assert.Equal(TunnelEffectiveWindowMode.Fixed, decision.WindowMode);
        Assert.Equal(32 * 1024 * 1024, decision.FixedWindowBytes);
        Assert.Equal(32 * 1024 * 1024, decision.ReceiveWindowBytes);
        Assert.Equal(8, decision.MaxConcurrentFlows);
        Assert.Equal(4, decision.Carriers);
        TunnelEffectiveWindowSettings window = TunnelEffectiveWindowTuning.FromEnvironment(c6);
        Assert.Equal(TunnelEffectiveWindowMode.Fixed, window.Mode);
        Assert.Equal(32 * 1024 * 1024, window.FixedBytes);

        // The historical 24 MiB tier remains the default when the knob is absent or invalid.
        foreach (string invalid in new[] { "0", "4095", "33554433", "abc", "-1" })
        {
            TunnelLinkTuningDecision fallback = Assert.IsType<TunnelLinkTuningDecision>(TunnelLinkTuningPolicy.Decide(
                Env((TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "1000"), (TunnelLinkTuningPolicy.HbWindowVariable, invalid))));
            Assert.True(fallback.HighBandwidth);
            Assert.Equal(TunnelLinkTuningPolicy.HbFixedWindowBytes, fallback.FixedWindowBytes);
            Assert.Equal(TunnelLinkTuningPolicy.HbFixedWindowBytes, fallback.ReceiveWindowBytes);
        }

        // The window knob is a high-bandwidth-tier option only: the low tier stays adaptive and unchanged.
        TunnelLinkTuningDecision low = Assert.IsType<TunnelLinkTuningDecision>(TunnelLinkTuningPolicy.Decide(
            Env((TunnelLinkTuningPolicy.AutoVariable, "1"), (TunnelLinkTuningPolicy.ProbeVariable, "100"), (TunnelLinkTuningPolicy.HbWindowVariable, "33554432"))));
        Assert.False(low.HighBandwidth);
        Assert.Equal(TunnelEffectiveWindowMode.Adaptive, low.WindowMode);
        Assert.Equal(0, low.FixedWindowBytes);
        Assert.Equal(0, low.ReceiveWindowBytes);
    }
}
