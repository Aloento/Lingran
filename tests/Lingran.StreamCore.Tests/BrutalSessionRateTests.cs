using Lingran.StreamCore;

namespace Lingran.StreamCore.Tests;

public sealed class BrutalSessionRateTests
{
    [Fact]
    public async Task Duplex_session_uses_configured_brutal_rate_and_keeps_it_after_transfer()
    {
        var config = new ProtocolConfig { RateControlMode = RateControlMode.Brutal, BrutalRateMbps = 100.0 };
        config.Validate();
        var (client, server) = await TestSupport.CreateSessionPairAsync(config);
        try
        {
            Assert.Equal(100.0, client.GetStats().PacingRateMbps);
            Assert.Equal(100.0, server.GetStats().PacingRateMbps);
            Assert.Equal("Fixed", client.GetStats().ControlState);
            Assert.Equal("Fixed", server.GetStats().ControlState);
            byte[] payload = TestSupport.MakePattern(7, 200_000);
            Task<byte[]> read = TestSupport.ReadToEndAsync(server.Stream);
            await client.Stream.WriteAsync(payload);
            await client.Stream.CompleteWritingAsync();
            Assert.Equal(payload, await read.WaitAsync(TimeSpan.FromSeconds(15)));
            Assert.Equal(100.0, client.GetStats().PacingRateMbps);
            Assert.Equal(100.0, server.GetStats().PacingRateMbps);
            Assert.Equal("Fixed", client.GetStats().ControlState);
            Assert.Equal("Fixed", server.GetStats().ControlState);
        }
        finally
        {
            await client.DisposeAsync();
            await server.DisposeAsync();
        }
    }
}
