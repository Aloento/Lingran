using Lingran.StreamCore;

namespace Lingran.StreamCore.Tests;

public sealed class FixedRatePrototypeTests
{
    [Fact]
    public void Fixed_controller_pins_pacing_across_loss_rtt_and_rounds()
    {
        var config = new ProtocolConfig { FixedRateMbps = 100.0, InitialRateMbps = 25.0, FloorMbps = 1.0 };
        config.Validate();
        var controller = new FateRateController(config, fixedMode: true, fixedRateBps: 100_000_000.0);
        for (int round = 0; round < 200; round++)
        {
            long nowUs = round * 50_000L;
            controller.OnBandwidthSample(nowUs, 10_000_000.0 + round * 100_000.0);
            controller.OnRttSample(nowUs, 10_000L + (round % 7) * 20_000L);
            controller.AddLossSample(nowUs, 100, round % 3 == 0 ? 50 : 0, highRate: true);
            controller.OnRound(nowUs);
        }
        Assert.Equal(RateControlState.Fixed, controller.State);
        Assert.Equal(100_000_000.0, controller.PacingRateBps);
        Assert.Equal(0, controller.ProbeCount);
        Assert.Equal(0, controller.Rounds);
    }

    [Fact]
    public async Task Duplex_session_uses_configured_fixed_rate_and_keeps_it_after_transfer()
    {
        var config = new ProtocolConfig { FixedRateMbps = 100.0 };
        config.Validate();
        var (client, server) = await TestSupport.CreateSessionPairAsync(config);
        try
        {
            Assert.Equal(100.0, client.GetStats().PacingRateMbps);
            Assert.Equal(100.0, server.GetStats().PacingRateMbps);
            byte[] payload = TestSupport.MakePattern(7, 200_000);
            Task<byte[]> read = TestSupport.ReadToEndAsync(server.Stream);
            await client.Stream.WriteAsync(payload);
            await client.Stream.CompleteWritingAsync();
            Assert.Equal(payload, await read.WaitAsync(TimeSpan.FromSeconds(15)));
            Assert.Equal(100.0, client.GetStats().PacingRateMbps);
            Assert.Equal(100.0, server.GetStats().PacingRateMbps);
        }
        finally
        {
            await client.DisposeAsync();
            await server.DisposeAsync();
        }
    }

    [Theory]
    [InlineData(-1.0)]
    [InlineData(double.NaN)]
    [InlineData(double.PositiveInfinity)]
    [InlineData(1_000_001.0)]
    public void Fixed_rate_validation_rejects_out_of_range_values(double rate)
    {
        var config = new ProtocolConfig { FixedRateMbps = rate };
        Assert.Throws<ArgumentOutOfRangeException>(() => config.Validate());
    }
}
