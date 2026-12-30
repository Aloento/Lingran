namespace TsubasaSharp.QuicFec.Tests;

public sealed class FecRedundancyTests
{
    [Theory]
    [InlineData(0.01, 0.001, 4)]
    [InlineData(0.02, 0.001, 6)]
    [InlineData(0.05, 0.001, 11)]
    [InlineData(0.10, 0.001, 17)]
    [InlineData(0.20, 0.001, 32)]
    [InlineData(0.40, 0.001, 72)]
    [InlineData(0.01, 0.002, 4)]
    [InlineData(0.02, 0.002, 6)]
    [InlineData(0.05, 0.002, 10)]
    [InlineData(0.10, 0.002, 17)]
    [InlineData(0.20, 0.002, 31)]
    [InlineData(0.40, 0.002, 70)]
    [InlineData(0.01, 0.01, 3)]
    [InlineData(0.02, 0.01, 5)]
    [InlineData(0.05, 0.01, 8)]
    [InlineData(0.10, 0.01, 14)]
    [InlineData(0.20, 0.01, 27)]
    [InlineData(0.40, 0.01, 64)]
    public void Redundancy_table_matches_the_design_for_k64(double p, double epsilon, int expected)
    {
        Assert.Equal(expected, FecRedundancy.ChooseRepairCount(64, p, epsilon, 96, 1.25));
        Assert.True(FecRedundancy.BlockFailureProbability(64, expected, p) <= epsilon);
        if (expected > 0)
            Assert.True(FecRedundancy.BlockFailureProbability(64, expected - 1, p) > epsilon);
    }

    [Fact]
    public void Redundancy_edges_and_limits_are_enforced()
    {
        Assert.Equal(0.0, FecRedundancy.BlockFailureProbability(64, 10, 0.0));
        Assert.Equal(1.0, FecRedundancy.BlockFailureProbability(64, 10, 1.0));
        Assert.True(FecRedundancy.BlockFailureProbability(64, 10, 0.05) < FecRedundancy.BlockFailureProbability(64, 5, 0.05));
        Assert.Equal(0, FecRedundancy.ChooseRepairCount(64, 0.0, 0.002, 96, 1.25));
        Assert.Equal(0, FecRedundancy.ChooseRepairCount(64, 0.05, 0.002, 0, 1.25));
        Assert.Equal(0, FecRedundancy.ChooseRepairCount(64, 0.05, 0.002, 96, 0));
        Assert.Equal(32, FecRedundancy.ChooseRepairCount(64, 0.40, 0.001, 96, 0.5));
        Assert.Equal(1, FecRedundancy.ChooseRepairCount(3, 0.05, 0.002, 96, 1.25));
        Assert.Equal(0, FecRedundancy.ChooseRepairCount(3, 0.05, 0.002, 0, 1.25));
        Assert.Throws<ArgumentOutOfRangeException>(() => FecRedundancy.ChooseRepairCount(0, 0.05, 0.002, 96, 1.25));
        Assert.Throws<ArgumentOutOfRangeException>(() => FecRedundancy.ChooseRepairCount(64, 1.5, 0.002, 96, 1.25));
        Assert.Throws<ArgumentOutOfRangeException>(() => FecRedundancy.ChooseRepairCount(64, 0.05, 0, 96, 1.25));
        Assert.Throws<ArgumentOutOfRangeException>(() => FecRedundancy.BlockFailureProbability(64, 97, 0.05));
    }
}
