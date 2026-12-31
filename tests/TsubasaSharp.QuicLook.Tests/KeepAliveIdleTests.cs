using System.Diagnostics;
using System.Net;
using System.Text;
using TsubasaSharp.QuicLook;

namespace TsubasaSharp.QuicLook.Tests;

public sealed class KeepAliveIdleTests
{
    private static SyntheticServerOptions ResumeOptions => new(
        InitialMaxStreamsBidi: 10,
        InitialMaxStreamsUni: 3,
        InitialMaxData: 1_048_576,
        InitialMaxStreamDataBidiRemote: 65_536,
        InitialMaxStreamDataUni: 65_536,
        Http3Mode: SyntheticHttp3Mode.KeepAliveResume,
        MaxIdleTimeoutMs: 30_000);

    [Fact]
    public async Task KeepAlivePing_PreservesOneHttp3RequestStreamAcrossMoreThan30SecondsIdle()
    {
        using var server = new SyntheticQuicServer(ResumeOptions);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(55));
        await using LookHttp3Client client = await LookHttp3Client.ConnectAsync(
            IPAddress.Loopback, server.Port, server.CreateClientOptions(),
            new LookQuicConnectionOptions { HandshakeTimeout = TimeSpan.FromSeconds(10) }, cts.Token);

        await using LookHttp3Request request = await client.OpenRequestAsync("POST", "localhost", "/tunnel", cancellationToken: cts.Token);
        LookHttp3ResponseHeaders headers = await request.ResponseHeaders.WaitAsync(cts.Token);
        Assert.Equal(200, headers.StatusCode);
        byte[] buffer = new byte[16];
        int firstRead = await request.ReadDataAsync(buffer, cts.Token);
        Assert.Equal("first", Encoding.ASCII.GetString(buffer, 0, firstRead));
        Assert.Equal(1, server.RequestStreamsHandled);

        var idle = Stopwatch.StartNew();
        await Task.Delay(TimeSpan.FromMilliseconds(30_500), cts.Token);
        Assert.True(idle.Elapsed > TimeSpan.FromSeconds(30));
        Assert.False(client.Connection.IsClosed,
            "The same HTTP/3 connection closed during the >30 s idle gap. Failure: " + client.Connection.FailureForTests?.Message);
        Assert.Null(client.FatalError);
        Assert.True(server.ClientPingFramesObserved >= 1, "No keepalive PING reached the server during the idle gap.");
        Assert.InRange(client.Connection.KeepAlivePingsSentForTests, 1, 3);
        Assert.False(client.Connection.KeepAlivePingOutstandingForTests, "The keepalive PING was not acknowledged by the peer.");

        server.SendKeepAliveResumeChunk();
        int secondRead = await request.ReadDataAsync(buffer, cts.Token);
        Assert.Equal("second", Encoding.ASCII.GetString(buffer, 0, secondRead));
        Assert.Equal(0, await request.ReadDataAsync(buffer, cts.Token));
        Assert.Equal(1, server.RequestStreamsHandled);
        Assert.False(client.Connection.IsClosed);
        Assert.Null(client.FatalError);
    }

    [Fact]
    public async Task KeepAlivePing_WithoutPeerAck_DoesNotPreventIdleTimeoutExpiry()
    {
        using var server = new SyntheticQuicServer(new SyntheticServerOptions(
            InitialMaxStreamsBidi: 10,
            InitialMaxStreamsUni: 3,
            InitialMaxData: 1_048_576,
            InitialMaxStreamDataBidiRemote: 65_536,
            InitialMaxStreamDataUni: 65_536));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        await using LookQuicConnection connection = await LookQuicConnection.ConnectAsync(
            "127.0.0.1", server.Port, server.CreateClientOptions(),
            new LookQuicConnectionOptions { IdleTimeout = TimeSpan.FromMilliseconds(400) }, cts.Token);
        while (!connection.IsClosed)
        {
            await Task.Delay(10, cts.Token);
            if (cts.IsCancellationRequested) Assert.Fail("The connection did not expire at its idle timeout.");
        }
        Assert.Contains("idle timeout expired", connection.FailureForTests?.Message, StringComparison.Ordinal);
        Assert.True(connection.KeepAlivePingsSentForTests >= 1, "The client did not attempt a bounded keepalive PING before expiry.");
    }
}
