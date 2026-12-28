using System.Threading.Channels;
using TsubasaSharp.TS1;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.HttpLane.Hosting.Tests;

public sealed class ReconnectEndToEndTests
{
    private sealed record CapturedSession(Ts1Session Session, HttpLaneServerLane Lane);

    [Fact]
    public async Task Runtime_ReconnectsThroughANewRealLaneAfterCarrierLoss_AndOpensUsableFlowsAgain()
    {
        var captures = Channel.CreateUnbounded<CapturedSession>();
        var accepted = Channel.CreateUnbounded<Ts1Flow>();
        HttpLaneSessionHandler handler = async (session, lane, cancellationToken) =>
        {
            captures.Writer.TryWrite(new CapturedSession(session, lane));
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
                        }
                    }
                    await Task.Delay(5, cancellationToken);
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
            }
        };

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
                MaxConnectRounds = 3,
                ConnectTimeoutMs = 5_000,
                InitialBackoffMs = 100,
                MaxBackoffMs = 300,
                StableConnectionMs = 100,
                SwitchWindowMs = 300_000,
                MaxSwitchesPerWindow = 3,
            },
            clock: null,
            allowUnverifiedCarrierTest: true);

        await runtime.StartAsync().WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Equal(1, runtime.Status.Generation);
        CapturedSession first = await captures.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Ts1Flow firstClientFlow = await runtime.OpenReliableBytesAsync().WaitAsync(TimeSpan.FromSeconds(10));
        Ts1Flow firstServerFlow = await AcceptedForAsync(accepted, firstClientFlow.FlowId);
        byte[] before = "before carrier loss"u8.ToArray();
        await WriteAllAsync(firstClientFlow, before);
        Assert.Equal(before, await ReadAllAsync(firstServerFlow, before.Length));

        // Inject a full carrier loss at the server endpoint. The adapter cannot retransmit at frame level;
        // the Session runtime must replace the lost session on a fresh HTTP/2 connection.
        first.Lane.Abort();
        await HostingTestWait.UntilAsync(
            () => runtime.Status.State == Ts1RuntimeState.Connected
                && runtime.Status.Generation > 1
                && runtime.CurrentSession is not null,
            15_000);
        Ts1RuntimeStatus status = runtime.Status;
        Assert.Equal(2, status.Generation);
        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, status.CurrentCarrier);
        Assert.NotNull(status.LastReconnectReason);
        Assert.Equal(Ts1SwitchReason.CarrierClosed, status.LastReconnectReason);
        Assert.Null(status.LastSwitchReason);
        CapturedSession second = await captures.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.NotSame(first.Session, second.Session);
        Assert.NotSame(first.Lane, second.Lane);
        Assert.NotEqual(first.Lane.ConnectionId, second.Lane.ConnectionId);
        Assert.Equal(host.TokenId.ToString("D"), second.Lane.TokenId);
        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, second.Session.CarrierKind);

        Ts1Flow secondClientFlow = await runtime.OpenReliableBytesAsync().WaitAsync(TimeSpan.FromSeconds(10));
        Ts1Flow secondServerFlow = await AcceptedForAsync(accepted, secondClientFlow.FlowId);
        // Flow IDs are scoped to one TS1 session and may be reused by the replacement session.
        byte[] after = "after reconnect on a fresh lane"u8.ToArray();
        await WriteAllAsync(secondClientFlow, after);
        Assert.Equal(after, await ReadAllAsync(secondServerFlow, after.Length));

        await secondClientFlow.FinishAsync();
        await secondServerFlow.FinishAsync();
        await Task.WhenAll(
            secondClientFlow.WaitUntilClosedAsync().WaitAsync(TimeSpan.FromSeconds(5)),
            secondServerFlow.WaitUntilClosedAsync().WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.True(secondClientFlow.ClosedNormally);
        await runtime.CloseAsync().WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(Ts1RuntimeState.Closed, runtime.Status.State);
        await HostingTestWait.UntilAsync(() => host.Sessions.ActiveSessions == 0);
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
                await Task.Delay(5, timeout.Token);
                continue;
            }
            Assert.InRange(n, 1, count - read);
            read += n;
        }
        return data;
    }
}