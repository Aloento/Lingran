namespace Lingran.TunnelCore.Tests;

public sealed class AdaptiveProfileEnvTests
{
    [Fact]
    public void LossyWan_profile_defaults_to_full_receive_window_and_generic_keeps_one_mib()
    {
        TunnelFlowMuxOptions lossyWan = TunnelFlowMuxOptions.CreateLossyWanAdaptiveFlowWindowProfile(8, null);
        lossyWan.Validate();
        Assert.True(lossyWan.AdaptiveFlowWindow);
        Assert.Equal(4 * 1024 * 1024, lossyWan.AdaptiveFlowWindowMinBytes);
        Assert.Equal(lossyWan.FlowReceiveWindowBytes, lossyWan.AdaptiveFlowWindowMinBytes);
        Assert.Equal(8, lossyWan.MaxConcurrentFlows);

        TunnelFlowMuxOptions generic = TunnelFlowMuxOptions.CreateAdaptiveFlowWindowProfile(8, null);
        generic.Validate();
        Assert.Equal(1024 * 1024, generic.AdaptiveFlowWindowMinBytes);
        Assert.Equal(4 * 1024 * 1024, generic.FlowReceiveWindowBytes);
    }

    [Theory]
    [InlineData("4096", 4096)]
    [InlineData("2097152", 2 * 1024 * 1024)]
    [InlineData(" 4194304 ", 4 * 1024 * 1024)]
    public void Adaptive_profile_environment_override_is_applied_and_keeps_per_flow_ceiling(string value, int expected)
    {
        TunnelFlowMuxOptions options = TunnelFlowMuxOptions.CreateLossyWanAdaptiveFlowWindowProfile(16, value);
        options.Validate();
        Assert.Equal(expected, options.AdaptiveFlowWindowMinBytes);
        Assert.Equal(4 * 1024 * 1024, options.FlowReceiveWindowBytes);
        Assert.Equal(16, options.MaxConcurrentFlows);
        Assert.True(options.AdaptiveFlowWindow);
    }

    [Theory]
    [InlineData("4095")]
    [InlineData("4194305")]
    [InlineData("not-a-number")]
    [InlineData("-1")]
    [InlineData("0x100000")]
    public void Adaptive_profile_environment_override_rejects_invalid_values(string value)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => TunnelFlowMuxOptions.CreateLossyWanAdaptiveFlowWindowProfile(64, value));
        Assert.Throws<ArgumentOutOfRangeException>(() => TunnelFlowMuxOptions.CreateAdaptiveFlowWindowProfile(64, value));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(null)]
    public void Adaptive_profile_blank_environment_value_uses_profile_default(string? value)
    {
        Assert.Equal(4 * 1024 * 1024,
            TunnelFlowMuxOptions.CreateLossyWanAdaptiveFlowWindowProfile(64, value).AdaptiveFlowWindowMinBytes);
        Assert.Equal(1024 * 1024,
            TunnelFlowMuxOptions.CreateAdaptiveFlowWindowProfile(64, value).AdaptiveFlowWindowMinBytes);
    }
}
