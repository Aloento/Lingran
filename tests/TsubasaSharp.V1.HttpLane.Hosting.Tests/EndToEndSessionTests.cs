using System.Threading.Channels;
using TsubasaSharp.TS1;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.HttpLane.Hosting.Tests;

public sealed class EndToEndSessionTests
{
    private sealed record CapturedSession(Ts1Session Session, HttpLaneServerLane Lane);

    [Fact]
    public async Task RealKestrel_BearerHttp2_HttpClient_AndRuntime_ExchangeReliableFlowsEndToEnd()
    {
        var captured = Channel.CreateUnbounded<CapturedSession>();
        var accepted = Channel.CreateUnbounded<Ts1Flow>();
        HttpLaneSessionHandler handler = async (session, lane, cancellationToken) =>
        {
            captured.Writer.TryWrite(new CapturedSession(session, lane));
            try
            {
                while (!cancellationToken.IsCancellationRequested)
                {
                    foreach (uint flowId in session.PendingAcceptFlowIds)
                    {
                        try
                        {
                            Ts1Flow flow = await session.AcceptFlowAsync(flowId, cancellationToken: cancellationToken);
                            accepted.Writer.TryWrite(flow);
                        }
                        catch (Ts1SessionException)
                        {
                            // The flow may have been reset by the client while this polling handler was accepting it.
                        }
                    }
                    await Task.Delay(5, cancellationToken);
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
            }
        };

        // This test assembly alone enables the internal Unknown+authenticated functional gate. Both endpoints
        // use real sockets, Kestrel HTTP/2, opaque bearer authentication, HttpClient, frame codecs and TS1 actors.
        var sessionOptions = new Ts1SessionOptions { PingIdleMs = 600_000, PingTimeoutMs = 600_000 };
        await using HostingTestHost host = await HostingTestHost.StartAsync(handler, sessionOptions: sessionOptions);
        await using var runtime = new Ts1SessionRuntime(
            new ITs1CarrierFactory[] { new HttpLaneCarrierFactory(host.ClientOptions()) },
            new AllowAllAuthenticationGate(),
            new Ts1SessionRuntimeOptions
            {
                PreferredCarrier = Ts1CarrierKind.T1TlsHttp2,
                SessionOptions = sessionOptions,
                TickIntervalMs = 25,
                NoProgressTimeoutMs = 30_000,
                MaxConnectRounds = 1,
                ConnectTimeoutMs = 5_000,
                InitialBackoffMs = 100,
                MaxBackoffMs = 1_000,
            },
            clock: null,
            allowUnverifiedCarrierTest: true);

        await runtime.StartAsync().WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, runtime.Status.CurrentCarrier);
        Assert.Null(runtime.Status.PreviousCarrier);
        Assert.Equal(1, runtime.Status.Generation);
        Ts1Session clientSession = Assert.IsType<Ts1Session>(runtime.CurrentSession);
        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, clientSession.CarrierKind);
        Assert.Equal(16384, clientSession.Mps);

        CapturedSession server = await captured.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(host.TokenId.ToString("D"), server.Lane.TokenId);
        Assert.Equal(host.DeviceId.ToString("D"), server.Lane.DeviceId);
        Assert.Equal(host.DeviceLabel, server.Lane.DeviceLabel);
        Assert.False(string.IsNullOrEmpty(server.Lane.ConnectionId));
        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, server.Session.CarrierKind);

        Ts1Flow clientOne = await runtime.OpenReliableBytesAsync().WaitAsync(TimeSpan.FromSeconds(5));
        Ts1Flow clientTwo = await runtime.OpenReliableBytesAsync().WaitAsync(TimeSpan.FromSeconds(5));
        Ts1Flow serverOne = await AcceptedForAsync(accepted, clientOne.FlowId);
        Ts1Flow serverTwo = await AcceptedForAsync(accepted, clientTwo.FlowId);
        await Task.WhenAll(
            clientOne.WaitUntilEstablishedAsync().WaitAsync(TimeSpan.FromSeconds(5)),
            clientTwo.WaitUntilEstablishedAsync().WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.NotEqual(clientOne.FlowId, clientTwo.FlowId);
        Assert.True(serverOne.IsOpener == false && serverTwo.IsOpener == false);

        byte[] clientSmall = "client to server through a real HTTP/2 lane"u8.ToArray();
        byte[] serverSmall = "server to client through the same open lane"u8.ToArray();
        byte[] clientLarge = Pattern(16384 * 9 + 311, 17);
        byte[] serverLarge = Pattern(16384 * 6 + 97, 43);

        await Task.WhenAll(
            WriteAllAsync(clientOne, clientSmall),
            WriteAllAsync(serverOne, serverSmall),
            WriteAllAsync(clientTwo, clientLarge),
            WriteAllAsync(serverTwo, serverLarge));

        Assert.Equal(clientSmall, await ReadAllAsync(serverOne, clientSmall.Length));
        Assert.Equal(serverSmall, await ReadAllAsync(clientOne, serverSmall.Length));
        Assert.Equal(clientLarge, await ReadAllAsync(serverTwo, clientLarge.Length));
        Assert.Equal(serverLarge, await ReadAllAsync(clientTwo, serverLarge.Length));

        // A flow can finish without closing the TS1 session; the other flow remains usable until its own FIN.
        await clientOne.FinishAsync();
        await serverOne.FinishAsync();
        await Task.WhenAll(
            clientOne.WaitUntilClosedAsync().WaitAsync(TimeSpan.FromSeconds(5)),
            serverOne.WaitUntilClosedAsync().WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.True(clientOne.ClosedNormally);
        Assert.True(serverOne.ClosedNormally);
        Assert.False(clientTwo.IsClosed);
        byte[] afterHalfClose = "second flow remains independent"u8.ToArray();
        await WriteAllAsync(clientTwo, afterHalfClose);
        Assert.Equal(afterHalfClose, await ReadAllAsync(serverTwo, afterHalfClose.Length));

        await clientTwo.FinishAsync();
        await serverTwo.FinishAsync();
        await Task.WhenAll(
            clientTwo.WaitUntilClosedAsync().WaitAsync(TimeSpan.FromSeconds(5)),
            serverTwo.WaitUntilClosedAsync().WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.True(clientTwo.ClosedNormally);
        Assert.False(clientSession.IsClosed);
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);

        await runtime.CloseAsync().WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(Ts1RuntimeState.Closed, runtime.Status.State);
        Assert.Null(runtime.CurrentSession);
        // The server's lane-abort cleanup may finish before CloseAsync returns; wait for the terminal
        // observations rather than assuming an intermediate active count or a refreshed status after
        // hard disposal (Ts1Session.DisposeAsync cancels its inbox before the carrier-closure event).
        await HostingTestWait.UntilAsync(() => host.Sessions.ActiveSessions == 0);
        await HostingTestWait.UntilAsync(() => !server.Lane.IsOpen);
    }

    private static async Task<Ts1Flow> AcceptedForAsync(ChannelReader<Ts1Flow> reader, uint flowId)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        while (true)
        {
            Ts1Flow flow = await reader.ReadAsync(timeout.Token);
            if (flow.FlowId == flowId) return flow;
        }
    }

    private static byte[] Pattern(int length, int salt)
    {
        var bytes = new byte[length];
        for (int i = 0; i < bytes.Length; i++) bytes[i] = (byte)((i * 31) + salt);
        return bytes;
    }

    private static async Task WriteAllAsync(Ts1Flow flow, byte[] data)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        int written = 0;
        while (written < data.Length)
        {
            int count = await flow.WriteAsync(data.AsMemory(written), timeout.Token);
            if (count == 0)
            {
                await Task.Delay(5, timeout.Token);
                continue;
            }
            Assert.InRange(count, 1, data.Length - written);
            written += count;
        }
    }

    private static async Task<byte[]> ReadAllAsync(Ts1Flow flow, int count)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var data = new byte[count];
        int read = 0;
        while (read < count)
        {
            int n = await flow.ReadAsync(data.AsMemory(read), timeout.Token);
            if (n == 0)
            {
                // Ts1Flow.ReadAsync is a non-blocking read: a zero result can mean data is not available yet.
                await Task.Delay(5, timeout.Token);
                continue;
            }
            Assert.InRange(n, 1, count - read);
            read += n;
        }
        return data;
    }
}

internal static class HostingTestWait
{
    public static async Task UntilAsync(Func<bool> condition, int milliseconds = 10_000)
    {
        var watch = System.Diagnostics.Stopwatch.StartNew();
        while (!condition())
        {
            Assert.True(watch.ElapsedMilliseconds < milliseconds, "Timed out waiting for the expected hosting state.");
            await Task.Delay(20);
        }
    }
}