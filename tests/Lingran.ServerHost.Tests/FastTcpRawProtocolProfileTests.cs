using Lingran.Config;
using Lingran.StreamCore;

namespace Lingran.ServerHost.Tests;

public sealed class FastTcpRawProtocolProfileTests
{
    [Fact]
    public void BuildRawProtocolConfig_DefaultProfile_PreservesExistingRawDefaults()
    {
        ProtocolConfig config = StreamCoreServerHost.BuildRawProtocolConfig(new ProtocolConfig(), 1500, FastTcpRawProtocolProfile.Default, 1408);
        Assert.Equal(RateControlMode.Fate, config.RateControlMode);
        Assert.Equal(50.0, config.InitialRateMbps);
        Assert.Equal(3, config.AdaptiveMidLossMaxBaseRows);
        Assert.Equal(0.30, config.AdaptiveBlockFailureTarget);
        Assert.Equal(0.02, config.AdaptiveInitialLossEstimate);
        Assert.Equal(0.20, config.AdaptiveLossEwmaAlpha);
        Assert.False(config.AdaptivePartialBlockParityScaling);
        Assert.False(config.AdaptiveParitySuppressCongestionExpansion);
        Assert.Equal(0.0, config.BbrStartupRateGuardMbps);
        Assert.False(config.BbrIgnoreCongestedLossBaseline);
        Assert.Equal(1408, config.SymbolBytes);
        Assert.Equal(1500, config.MtuBytes);
        Assert.Equal(4, config.BaseRowsForLoss(0.05));
        config.Validate();
    }

    [Fact]
    public void BuildRawProtocolConfig_LossyWan_OverlaysBbrRateAndFec_AndClampsRowsToMax()
    {
        var baseConfig = new ProtocolConfig
        {
            AdaptiveMaxBaseParityRows = 12, BaseParityRows = 9, MaxExtraRepairRows = 6,
            AdaptivePartialBlockParityScaling = false, AdaptiveParitySuppressCongestionExpansion = true,
            BbrStartupRateGuardMbps = 75.0, BbrIgnoreCongestedLossBaseline = false,
        };
        ProtocolConfig config = StreamCoreServerHost.BuildRawProtocolConfig(baseConfig, 1500, FastTcpRawProtocolProfile.LossyWan, 1408);
        Assert.Equal(RateControlMode.Bbr, config.RateControlMode);
        Assert.Equal(100.0, config.InitialRateMbps);
        Assert.Equal(12, config.AdaptiveMaxBaseParityRows);
        Assert.Equal(12, config.AdaptiveMidLossMaxBaseRows);
        Assert.Equal(0.02, config.AdaptiveBlockFailureTarget);
        Assert.Equal(0.05, config.AdaptiveInitialLossEstimate);
        Assert.Equal(0.10, config.AdaptiveLossEwmaAlpha);
        Assert.True(config.AdaptivePartialBlockParityScaling);
        Assert.False(config.AdaptiveParitySuppressCongestionExpansion);
        Assert.Equal(0.0, config.BbrStartupRateGuardMbps);
        Assert.True(config.BbrIgnoreCongestedLossBaseline);
        Assert.Equal(9, config.BaseParityRows);
        Assert.Equal(6, config.MaxExtraRepairRows);
        Assert.Equal(1408, config.SymbolBytes);
        config.Validate();

        ProtocolConfig full = StreamCoreServerHost.BuildRawProtocolConfig(new ProtocolConfig(), 1500, FastTcpRawProtocolProfile.LossyWan, 1396);
        Assert.Equal(20, full.AdaptiveMidLossMaxBaseRows);
        Assert.Equal(8, full.BaseRowsForLoss(0.05));
        full.Validate();

        ProtocolConfig preserved = StreamCoreServerHost.BuildRawProtocolConfig(baseConfig, 1500, FastTcpRawProtocolProfile.Default, 1408);
        Assert.False(preserved.AdaptivePartialBlockParityScaling);
        Assert.True(preserved.AdaptiveParitySuppressCongestionExpansion);
        Assert.Equal(75.0, preserved.BbrStartupRateGuardMbps);
        Assert.False(preserved.BbrIgnoreCongestedLossBaseline);
        preserved.Validate();
    }

    [Fact]
    public void BuildRawProtocolConfig_LossyWan_RejectsBrutalBaseRateMode()
    {
        var brutal = new ProtocolConfig { RateControlMode = RateControlMode.Brutal, BrutalRateMbps = 10.0 };
        Assert.Throws<ArgumentException>(() => StreamCoreServerHost.BuildRawProtocolConfig(brutal, 1500, FastTcpRawProtocolProfile.LossyWan, 1408));
        ProtocolConfig preserved = StreamCoreServerHost.BuildRawProtocolConfig(brutal, 1500, FastTcpRawProtocolProfile.Default, 1408);
        Assert.Equal(RateControlMode.Brutal, preserved.RateControlMode);
        Assert.Equal(10.0, preserved.BrutalRateMbps);
        preserved.Validate();
    }
}
