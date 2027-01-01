using System.Net;
using System.Text;
using Lingran.QuicLook;

namespace Lingran.QuicLook.Tests;

/// <summary>RFC 9114 section 5.2 GOAWAY behavior: allow lower stream IDs, reject at or above the advertised ID.</summary>
public sealed class GoAwayBehaviorTests
{
    private static SyntheticServerOptions ManualOptions => new(
        InitialMaxStreamsBidi: 10,
        InitialMaxStreamsUni: 3,
        InitialMaxData: 1_048_576,
        InitialMaxStreamDataBidiRemote: 65_536,
        InitialMaxStreamDataUni: 65_536,
        Http3Mode: SyntheticHttp3Mode.Manual);

    private const ulong GracefulGoAwayId = 0x3FFFFFFFFFFFFFFCUL; // largest valid client-initiated bidirectional stream ID (2^62 - 4)

    [Fact]
    public async Task GracefulGoAway_AllowsRequestsBelowAdvertisedId_ThenStopsAtTheNextStreamId()
    {
        using var server = new SyntheticQuicServer(ManualOptions);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await using LookHttp3Client client = await ConnectAsync(server, cts.Token);

        await using (LookHttp3Request first = await client.OpenRequestAsync("GET", "localhost", "/", cancellationToken: cts.Token))
        {
            await WaitUntilAsync(() => server.HasManualRequestStream(0), cts.Token);
            server.SendHttp3Response(0, "first");
            LookHttp3ResponseHeaders headers = await first.ResponseHeaders.WaitAsync(cts.Token);
            Assert.Equal(200, headers.StatusCode);
            Assert.Equal("first", await ReadAllAsync(first, cts.Token));
        }

        server.SendHttp3GoAway(GracefulGoAwayId);
        await WaitUntilAsync(() => client.ServerGoAwayId == GracefulGoAwayId, cts.Token);
        Assert.Null(client.FatalError);

        // Stream ID 4 is below the advertised GOAWAY ID, so a new request is still allowed.
        await using (LookHttp3Request second = await client.OpenRequestAsync("GET", "localhost", "/", cancellationToken: cts.Token))
        {
            Assert.Equal(4UL, second.Stream.Id);
            await WaitUntilAsync(() => server.HasManualRequestStream(4), cts.Token);
            server.SendHttp3Response(4, "second");
            LookHttp3ResponseHeaders headers = await second.ResponseHeaders.WaitAsync(cts.Token);
            Assert.Equal(200, headers.StatusCode);
            Assert.Equal("second", await ReadAllAsync(second, cts.Token));
        }

        // A decreasing GOAWAY is legal and lowers the limit to 8: the next stream (ID 8) is no longer acceptable.
        server.SendHttp3GoAway(8);
        await WaitUntilAsync(() => client.ServerGoAwayId == 8, cts.Token);
        IOException error = await Assert.ThrowsAsync<IOException>(() => client.OpenRequestAsync("GET", "localhost", "/", cancellationToken: cts.Token).AsTask());
        Assert.Contains("GOAWAY", error.Message, StringComparison.Ordinal);
        Assert.Null(client.FatalError);
        Assert.False(client.Connection.IsClosed);
    }

    [Fact]
    public async Task GoAway_RejectsInFlightRequestsAtOrAboveAdvertisedId_AndKeepsLowerRequestsAlive()
    {
        using var server = new SyntheticQuicServer(ManualOptions);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        await using LookHttp3Client client = await ConnectAsync(server, cts.Token);

        await using LookHttp3Request allowed = await client.OpenRequestAsync("GET", "localhost", "/", cancellationToken: cts.Token);
        await using LookHttp3Request rejected = await client.OpenRequestAsync("GET", "localhost", "/", cancellationToken: cts.Token);
        Assert.Equal(0UL, allowed.Stream.Id);
        Assert.Equal(4UL, rejected.Stream.Id);
        await WaitUntilAsync(() => server.HasManualRequestStream(0) && server.HasManualRequestStream(4), cts.Token);

        server.SendHttp3GoAway(4);
        await WaitUntilAsync(() => client.ServerGoAwayId == 4, cts.Token);
        IOException error = await Assert.ThrowsAsync<IOException>(() => rejected.ResponseHeaders.WaitAsync(TimeSpan.FromSeconds(3)));
        Assert.Contains("GOAWAY", error.Message, StringComparison.Ordinal);
        Assert.Null(client.FatalError);
        Assert.False(client.Connection.IsClosed);

        // The request with stream ID 0 is below the GOAWAY ID and must still complete normally.
        server.SendHttp3Response(0, "allowed");
        LookHttp3ResponseHeaders headers = await allowed.ResponseHeaders.WaitAsync(cts.Token);
        Assert.Equal(200, headers.StatusCode);
        Assert.Equal("allowed", await ReadAllAsync(allowed, cts.Token));
        Assert.Null(client.FatalError);
    }

    private static async Task<LookHttp3Client> ConnectAsync(SyntheticQuicServer server, CancellationToken cancellationToken)
    {
        return await LookHttp3Client.ConnectAsync(
            IPAddress.Loopback, server.Port, server.CreateClientOptions(),
            new LookQuicConnectionOptions { HandshakeTimeout = TimeSpan.FromSeconds(10) }, cancellationToken);
    }

    private static async Task<string> ReadAllAsync(LookHttp3Request request, CancellationToken cancellationToken)
    {
        using var memory = new MemoryStream();
        byte[] buffer = new byte[256];
        while (true)
        {
            int read = await request.ReadDataAsync(buffer, cancellationToken);
            if (read == 0) break;
            memory.Write(buffer, 0, read);
        }
        return Encoding.UTF8.GetString(memory.ToArray());
    }

    private static async Task WaitUntilAsync(Func<bool> condition, CancellationToken cancellationToken)
    {
        while (!condition()) await Task.Delay(10, cancellationToken);
    }
}
