using System.Threading.Channels;
using TsubasaSharp.TS1;
using TsubasaSharp.TS1.Wire;

namespace TsubasaSharp.V1.HttpLane.Hosting.Tests;

/// <summary>
/// Functional h2c regression for the ServerHost credential-ending test race: HttpLaneSessionServer always
/// attaches a real TS1 session, so intentionally invalid raw bytes produce one pre-revocation terminal ERROR.
/// This does not claim TLS 1.3 or production carrier evidence.
/// </summary>
public sealed class RawLaneProtocolErrorTests
{
    [Fact]
    public async Task RawLaneClient_ConsumesTerminalTs1ErrorBeforeRevocation_ThenReceivesNoFurtherFrames()
    {
        const int mps = 16_384;
        var admitted = new TaskCompletionSource<HttpLaneServerLane>(TaskCreationOptions.RunContinuationsAsynchronously);
        var serverClosed = new TaskCompletionSource<HttpLaneClosure>(TaskCreationOptions.RunContinuationsAsynchronously);
        var clientClosed = new TaskCompletionSource<HttpLaneClosure>(TaskCreationOptions.RunContinuationsAsynchronously);
        Channel<byte[]> serverReceived = Channel.CreateUnbounded<byte[]>();
        Channel<byte[]> clientReceived = Channel.CreateUnbounded<byte[]>();
        int handlerCalls = 0;
        HttpLaneSessionHandler handler = async (_, lane, cancellationToken) =>
        {
            Interlocked.Increment(ref handlerCalls);
            lane.PacketReceived += (_, packet) => serverReceived.Writer.TryWrite(packet.ToArray());
            lane.Closed += (_, closure) => serverClosed.TrySetResult(closure);
            admitted.TrySetResult(lane);
            try
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
            }
        };

        await using HostingTestHost host = await HostingTestHost.StartAsync(handler);
        await using HttpLaneClient client = await HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
        {
            Endpoint = host.Endpoint,
            BearerToken = host.Token,
            AllowInsecureLoopback = true,
            OnPacketReceived = (_, packet) => clientReceived.Writer.TryWrite(packet.ToArray()),
            OnClosed = (_, closure) => clientClosed.TrySetResult(closure),
        }).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        HttpLaneServerLane lane = await admitted.Task.WaitAsync(TimeSpan.FromSeconds(5));

        byte[] opaque = "before credential ending"u8.ToArray();
        await client.SendPacketAsync(opaque).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(opaque, await serverReceived.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5)));

        // The attached responder rejects the opaque bytes as an unsupported TS1 version. Its terminal ERROR
        // is legitimate traffic emitted before token revocation; it is not a post-invalidation send leak.
        byte[] errorFrame = await clientReceived.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        DecodedPacket decoded = PacketCodec.Decode(errorFrame, mps);
        Assert.Equal(PacketDecodeStatus.Ok, decoded.Status);
        ErrorRecord error = Assert.IsType<ErrorRecord>(Assert.Single(decoded.Records));
        Assert.Equal((ushort)Ts1ErrorCode.UnsupportedVersion, error.Code);
        Assert.True(lane.IsOpen);
        Assert.Equal(1, Volatile.Read(ref handlerCalls));
        Assert.Equal(1, host.Sessions.ActiveSessions);

        // The HTTP lane is still an independent opaque carrier after the TS1 session has rejected bad input.
        byte[] reply = "reply before credential ending"u8.ToArray();
        await lane.SendPacketAsync(reply).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(reply, await clientReceived.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.False(clientReceived.Reader.TryPeek(out _), "The terminal TS1 error must leave no further automatic traffic.");

        Assert.True(await host.Tokens.RevokeAsync(host.TokenId).AsTask().WaitAsync(TimeSpan.FromSeconds(5)));
        HttpLaneClosure serverClosure = await serverClosed.Task.WaitAsync(TimeSpan.FromSeconds(5));
        HttpLaneClosure clientClosure = await clientClosed.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(HttpLaneCloseReason.TokenInvalidated, serverClosure.Reason);
        Assert.NotEqual(HttpLaneCloseReason.Completed, clientClosure.Reason);
        await HostingTestWait.UntilAsync(() => host.Sessions.ActiveSessions == 0 && host.Sessions.Lane.ActiveLaneCount == 0);
        Assert.False(lane.IsOpen);
        Assert.Equal(1, Volatile.Read(ref handlerCalls));
        Assert.Equal(0, serverReceived.Reader.Count);
        Assert.Equal(0, clientReceived.Reader.Count);
        await Assert.ThrowsAsync<HttpLaneClosedException>(async () =>
            await lane.SendPacketAsync("server send after revocation"u8.ToArray()).AsTask().WaitAsync(TimeSpan.FromSeconds(5)));
        await Assert.ThrowsAsync<HttpLaneClosedException>(async () =>
            await client.SendPacketAsync("client send after revocation"u8.ToArray()).AsTask().WaitAsync(TimeSpan.FromSeconds(5)));
    }
}

