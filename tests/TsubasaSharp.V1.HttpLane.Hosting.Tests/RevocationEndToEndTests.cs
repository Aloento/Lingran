using System.Threading.Channels;
using TsubasaSharp.TS1;
using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.HttpLane.Hosting.Tests;

/// <summary>
/// Real Kestrel + HttpClient + TS1 runtime revocation regression over h2c (this Windows 10 host cannot run
/// TLS 1.3). The internal Session seam is used only by this test assembly; the lane and credential checks
/// themselves are the production implementations.
/// </summary>
public sealed class RevocationEndToEndTests
{
    private sealed record CapturedSession(Ts1Session Session, HttpLaneServerLane Lane);

    [Fact]
    public async Task Runtime_RevokedBearer_HardClosesEstablishedLaneAndFlows_FaultsSession_AndRejectsOldToken()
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
                            // The client can reset a flow while this polling handler is accepting it.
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
        await using HostingTestHost host = await HostingTestHost.StartAsync(
            handler,
            sessionOptions: sessionOptions,
            // A one-minute revalidation interval leaves only the immediate in-process store signal.
            tokenRevalidationInterval: TimeSpan.FromMinutes(1));
        var gate = new AllowAllAuthenticationGate();
        var factory = new HttpLaneCarrierFactory(host.ClientOptions());
        await using var runtime = new Ts1SessionRuntime(
            new ITs1CarrierFactory[] { factory },
            gate,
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
        Assert.Equal(1, gate.Calls);
        Assert.Equal(1, runtime.Status.Generation);
        Ts1Session clientSession = Assert.IsType<Ts1Session>(runtime.CurrentSession);
        CapturedSession server = await captured.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
        Assert.Null(server.Lane.Closure);

        Ts1Flow clientFlow = await runtime.OpenReliableBytesAsync().WaitAsync(TimeSpan.FromSeconds(5));
        Ts1Flow serverAcceptedFlow = await AcceptedForAsync(accepted.Reader, clientFlow.FlowId);
        await Task.WhenAll(
            clientFlow.WaitUntilEstablishedAsync().WaitAsync(TimeSpan.FromSeconds(5)),
            serverAcceptedFlow.WaitUntilEstablishedAsync().WaitAsync(TimeSpan.FromSeconds(5)));
        byte[] upstream = "established flow before revocation"u8.ToArray();
        byte[] downstream = "established flow reverse direction before revocation"u8.ToArray();
        await Task.WhenAll(WriteAllAsync(clientFlow, upstream), WriteAllAsync(serverAcceptedFlow, downstream));
        Assert.Equal(upstream, await ReadAllAsync(serverAcceptedFlow, upstream.Length));
        Assert.Equal(downstream, await ReadAllAsync(clientFlow, downstream.Length));
        Assert.False(clientFlow.IsClosed);
        Assert.False(serverAcceptedFlow.IsClosed);
        Assert.False(clientSession.IsClosed);
        Assert.True(host.Sessions.ActiveSessions == 1 && host.Sessions.Lane.ActiveLaneCount == 1);

        Assert.True(await host.Tokens.RevokeAsync(host.TokenId).AsTask().WaitAsync(TimeSpan.FromSeconds(5)));

        // The established lane was not half-closed or allowed to drain: revocation is a forced termination.
        await HostingTestWait.UntilAsync(() => runtime.Status.State == Ts1RuntimeState.Faulted);
        Assert.Null(runtime.CurrentSession);
        Assert.Null(runtime.Status.CurrentCarrier);
        // The client observes the aborted HTTP/2 stream as a transport loss, so its runtime may make one
        // reconnect attempt with the now-revoked token. That attempt must be refused fatally, without
        // creating another lane or handler invocation.
        Assert.NotNull(runtime.Status.LastCarrierCloseReason);
        Assert.NotEqual(Ts1CarrierCloseReason.PeerClose, runtime.Status.LastCarrierCloseReason);
        Assert.NotEqual(Ts1CarrierCloseReason.LocalClose, runtime.Status.LastCarrierCloseReason);
        Assert.NotNull(runtime.Status.LastError);
        Assert.Contains("refused the connection", runtime.Status.LastError, StringComparison.Ordinal);
        Assert.Equal(2, gate.Calls);
        Assert.True(clientSession.IsClosed);
        await clientFlow.WaitUntilClosedAsync().WaitAsync(TimeSpan.FromSeconds(5));
        await serverAcceptedFlow.WaitUntilClosedAsync().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.False(clientFlow.ClosedNormally);
        Assert.False(serverAcceptedFlow.ClosedNormally);
        Assert.NotNull(server.Lane.Closure);
        Assert.Equal(HttpLaneCloseReason.TokenInvalidated, server.Lane.Closure!.Reason);

        await HostingTestWait.UntilAsync(() => host.Sessions.ActiveSessions == 0 && host.Sessions.Lane.ActiveLaneCount == 0);
        Assert.True(server.Session.IsClosed);
        Assert.False(server.Lane.IsOpen);
        Assert.Equal(0, host.Sessions.Lane.ActiveLaneCount);
        Assert.False(captured.Reader.TryPeek(out _), "A refused reconnect must not create a second server session.");

        await Assert.ThrowsAnyAsync<Exception>(async () =>
            await clientFlow.WriteAsync("must not be accepted after revocation"u8.ToArray(), CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(3)));
        Assert.Equal(2, gate.Calls);
        Assert.Equal(0, host.Sessions.ActiveSessions);

        // A later attempt with the same token is rejected before any new server-side lane or handler is
        // created. The runtime has stopped trying after the fatal authentication refusal.
        Ts1CarrierConnectException rejection = await Assert.ThrowsAsync<Ts1CarrierConnectException>(() =>
            factory.ConnectAsync(new Ts1CarrierConnectContext(2, 1)).AsTask().WaitAsync(TimeSpan.FromSeconds(10)));
        Assert.Equal(Ts1CarrierConnectFailure.AuthenticationFailed, rejection.Failure);
        Assert.True(rejection.IsFatal);
        Assert.Equal(Ts1RuntimeState.Faulted, runtime.Status.State);
        Assert.Equal(2, gate.Calls);
        Assert.Equal(0, host.Sessions.ActiveSessions);
        Assert.Equal(0, host.Sessions.Lane.ActiveLaneCount);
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
