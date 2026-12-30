namespace TsubasaSharp.QuicFec.Tests;

public sealed class FecLossEstimatorTests
{
    [Fact]
    public void Clean_samples_report_zero_and_small_loss_uses_wilson_upper_bound()
    {
        var estimator = new FecLossEstimator();
        Assert.Equal(0.0, estimator.Estimate);
        estimator.ObserveBlock(0, 64);
        Assert.Equal(0.0, estimator.Estimate);

        estimator.ObserveBlock(3, 64);
        Assert.True(estimator.Estimate > 3.0 / 64.0);
        Assert.True(estimator.Estimate < FecLossEstimator.DefaultBurstThreshold);
        Assert.Equal(3, estimator.WindowLost);
        Assert.Equal(128, estimator.WindowTotal);

        for (int i = 0; i < 40; i++) estimator.ObserveBlock(3, 64);
        Assert.InRange(estimator.Estimate, 0.045, 0.09);
    }

    [Fact]
    public void Heavy_loss_block_arms_a_decaying_burst_guard_and_old_loss_ages_out()
    {
        var estimator = new FecLossEstimator();
        estimator.ObserveBlock(0, 64);
        estimator.ObserveBlock(20, 64);
        Assert.True(estimator.Estimate >= 20.0 / 64.0);
        double armed = estimator.Estimate;
        for (int i = 0; i < 10; i++) estimator.ObserveBlock(0, 64);
        Assert.True(estimator.Estimate < armed);
        Assert.True(estimator.Estimate > 0.0);
        for (int i = 0; i < 80; i++) estimator.ObserveBlock(0, 64);
        Assert.Equal(0.0, estimator.Estimate);
        Assert.Equal(0.0, estimator.BurstGuard);
    }

    [Fact]
    public void Invalid_arguments_are_rejected()
    {
        var estimator = new FecLossEstimator();
        Assert.Throws<ArgumentOutOfRangeException>(() => new FecLossEstimator(-0.1));
        Assert.Throws<ArgumentOutOfRangeException>(() => new FecLossEstimator(0.0, windowBlocks: 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => estimator.ObserveBlock(-1, 64));
        Assert.Throws<ArgumentOutOfRangeException>(() => estimator.ObserveBlock(65, 64));
    }
}
