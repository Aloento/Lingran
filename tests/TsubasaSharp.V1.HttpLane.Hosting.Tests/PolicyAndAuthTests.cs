using TsubasaSharp.V1.Session;

namespace TsubasaSharp.V1.HttpLane.Hosting.Tests;

public sealed class PolicyAndAuthTests
{
    private static Ts1SessionRuntimeOptions RuntimeOptions() => new()
    {
        PreferredCarrier = Ts1CarrierKind.T1TlsHttp2,
        SessionOptions = new TsubasaSharp.TS1.Ts1SessionOptions { PingIdleMs = 600_000, PingTimeoutMs = 600_000 },
        TickIntervalMs = 25,
        NoProgressTimeoutMs = 30_000,
        MaxConnectRounds = 1,
        ConnectTimeoutMs = 5_000,
        InitialBackoffMs = 100,
        MaxBackoffMs = 1_000,
    };

    [Fact]
    public async Task InvalidBearer_IsFatalAuthenticationFailure_NoHandlerOrLaneState_AndTokenIsNotReported()
    {
        int handlerCalls = 0;
        await using HostingTestHost host = await HostingTestHost.StartAsync((_, _, _) =>
        {
            Interlocked.Increment(ref handlerCalls);
            return ValueTask.CompletedTask;
        });
        string invalid = new('A', 43);
        Assert.NotEqual(host.Token, invalid);

        var factory = new HttpLaneCarrierFactory(host.ClientOptions(invalid));
        Ts1CarrierConnectException ex = await Assert.ThrowsAsync<Ts1CarrierConnectException>(
            () => factory.ConnectAsync(new Ts1CarrierConnectContext(1, 1)).AsTask().WaitAsync(TimeSpan.FromSeconds(10)));
        Assert.Equal(Ts1CarrierConnectFailure.AuthenticationFailed, ex.Failure);
        Assert.True(ex.IsFatal);
        Assert.DoesNotContain(invalid, ex.Message);
        Assert.Equal(0, host.Sessions.ActiveSessions);

        var gate = new AllowAllAuthenticationGate();
        await using var runtime = new Ts1SessionRuntime(
            new ITs1CarrierFactory[] { new HttpLaneCarrierFactory(host.ClientOptions(invalid)) },
            gate,
            RuntimeOptions());
        await runtime.StartAsync().WaitAsync(TimeSpan.FromSeconds(10));

        Assert.Equal(Ts1RuntimeState.Faulted, runtime.Status.State);
        Assert.Null(runtime.CurrentSession);
        Assert.Null(runtime.Status.CurrentCarrier);
        Assert.NotNull(runtime.Status.LastError);
        Assert.Contains("refused the connection", runtime.Status.LastError);
        Assert.DoesNotContain(invalid, runtime.Status.LastError);
        Assert.Equal(1, gate.Calls);
        Assert.Equal(0, Volatile.Read(ref handlerCalls));
        Assert.Equal(0, host.Sessions.ActiveSessions);
    }

    [Fact]
    public async Task PublicProductionServer_RejectsH2cCarrierWithoutTls13Evidence_BeforeSessionOrHandler()
    {
        int handlerCalls = 0;
        await using HostingTestHost host = await HostingTestHost.StartAsync(
            (_, _, _) =>
            {
                Interlocked.Increment(ref handlerCalls);
                return ValueTask.CompletedTask;
            },
            productionSessionFactory: true);

        var closed = new TaskCompletionSource<HttpLaneClosure>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var attemptTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        bool connected = false;
        Exception? connectError = null;
        try
        {
            await using HttpLaneClient client = await HttpLaneClient.ConnectAsync(new HttpLaneClientOptions
            {
                Endpoint = host.Endpoint,
                BearerToken = host.Token,
                AllowInsecureLoopback = true,
                OnClosed = (_, closure) => closed.TrySetResult(closure),
            }, attemptTimeout.Token).AsTask().WaitAsync(TimeSpan.FromSeconds(10));
            connected = true;
            HttpLaneClosure closure = await closed.Task.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.NotEqual(HttpLaneCloseReason.Completed, closure.Reason);
        }
        catch (Exception ex) when ((ex is HttpRequestException or IOException)
            || (ex is OperationCanceledException && !attemptTimeout.IsCancellationRequested))
        {
            // The server may reject and tear down the stream before the client finishes observing 200 headers.
            // On some SocketsHttpHandler/HTTP2 timing, that RST_STREAM surfaces as an uncanceled serializer
            // OperationCanceledException. The attempt's own timeout is excluded so a hang cannot pass as rejection.
            connectError = ex;
        }

        Assert.True(connected || connectError is not null, "The h2c admission attempt produced neither a lane nor a rejection.");
        await HostingTestWait.UntilAsync(() => host.Sessions.ActiveSessions == 0);
        Assert.Equal(0, Volatile.Read(ref handlerCalls));
    }

    [Fact]
    public async Task PublicRuntime_RejectsAuthenticatedH2cCarrierWithoutProductionEvidence_AndReleasesTheServerLane()
    {
        int handlerCalls = 0;
        HttpLaneSessionHandler hold = async (_, _, cancellationToken) =>
        {
            Interlocked.Increment(ref handlerCalls);
            await Task.Delay(Timeout.Infinite, cancellationToken);
        };
        // The server uses the internal functional seam so that it accepts the authenticated h2c lane.
        // The client runtime uses its public default constructor and must still fail closed on Unknown evidence.
        await using HostingTestHost host = await HostingTestHost.StartAsync(hold);
        var factory = new HttpLaneCarrierFactory(host.ClientOptions());
        await using var runtime = new Ts1SessionRuntime(
            new ITs1CarrierFactory[] { factory },
            new AllowAllAuthenticationGate(),
            RuntimeOptions());

        await runtime.StartAsync().WaitAsync(TimeSpan.FromSeconds(10));

        Assert.Equal(Ts1RuntimeState.Faulted, runtime.Status.State);
        Assert.Null(runtime.CurrentSession);
        Assert.NotNull(runtime.Status.LastError);
        Assert.Contains("did not prove authenticated TLS 1.3 without 0-RTT", runtime.Status.LastError);
        await HostingTestWait.UntilAsync(() => host.Sessions.ActiveSessions == 0);
        Assert.Equal(1, Volatile.Read(ref handlerCalls));
    }

    [Fact]
    public async Task PublicSessionServer_RejectsNonNullLaneCallbackOption_SoHostingKeepsExclusiveLaneLifecycle()
    {
        var options = new HttpLaneServerOptions { OnLaneStartedAsync = (_, _) => ValueTask.CompletedTask };
        HttpLaneSessionHandler handler = (_, _, _) => ValueTask.CompletedTask;
        ArgumentException ex = Assert.Throws<ArgumentException>(() => new HttpLaneSessionServer(options, handler));
        Assert.Contains("OnLaneStartedAsync", ex.Message);
        await Task.CompletedTask;
    }
}
