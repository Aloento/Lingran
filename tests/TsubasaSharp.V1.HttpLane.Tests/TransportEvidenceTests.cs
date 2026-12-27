namespace TsubasaSharp.V1.HttpLane.Tests;

public sealed class TransportEvidenceTests
{
    [Theory]
    [InlineData("https://example.com/api/stream", true, HttpLaneTransportSecurity.OwnedTls13Enforced)]
    [InlineData("https://example.com/api/stream", false, HttpLaneTransportSecurity.CallerSuppliedUnknown)]
    [InlineData("http://127.0.0.1:5000/api/stream", true, HttpLaneTransportSecurity.PlaintextLoopbackTest)]
    [InlineData("http://127.0.0.1:5000/api/stream", false, HttpLaneTransportSecurity.PlaintextLoopbackTest)]
    public void TransportEvidence_DistinguishesOwnedHttpsFromCallerSuppliedAndLoopbackTest(string endpoint, bool ownsClient, HttpLaneTransportSecurity expected)
    {
        var options = new HttpLaneClientOptions
        {
            Endpoint = new Uri(endpoint),
            BearerToken = "synthetic-not-a-real-token",
            AllowInsecureLoopback = endpoint.StartsWith("http:", StringComparison.Ordinal),
        };

        Assert.Equal(expected, HttpLaneClient.ResolveTransportSecurity(options, ownsClient));
    }

    [Fact]
    public async Task OwnedPlaintextLoopbackLane_ReportsLoopbackTestTransport()
    {
        var server = new HttpLaneServer(new HttpLaneServerOptions { RequireHttps = false });
        await using var host = new LaneTestHost(server);

        await using HttpLaneClient client = await HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
        {
            Endpoint = host.Endpoint,
            BearerToken = host.Token,
            AllowInsecureLoopback = true,
        }).AsTask().WaitAsync(LaneTestSupport.Timeout);

        Assert.Equal(HttpLaneTransportSecurity.PlaintextLoopbackTest, client.TransportSecurity);
        client.Abort();
        await client.WaitForClosedAsync().WaitAsync(LaneTestSupport.Timeout);
    }
}
