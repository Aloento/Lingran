using Microsoft.AspNetCore.Server.Kestrel.Core;
using TsubasaSharp.TS1;
using TsubasaSharp.Session;

namespace TsubasaSharp.HttpLane.Hosting.Tests;

public sealed class EndToEndBackpressureTests
{
    [Fact]
    public async Task Runtime_WaitsForRealLaneFlowControl_ThenDrainsAnEstablishedFlowAfterPeerReads()
    {
        const int mps = 16384;
        var sessionOptions = new Ts1SessionOptions { PingIdleMs = 600_000, PingTimeoutMs = 600_000 };
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var readerBlocked = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var started = new TaskCompletionSource<(Ts1Session Session, HttpLaneServerLane Lane)>(TaskCreationOptions.RunContinuationsAsynchronously);
        bool pauseReader = false;
        await using HostingTestHost host = await HostingTestHost.StartAsync(
            async (session, lane, cancellationToken) =>
            {
                // h2c reaches the internal functional-test session seam; the production path still rejects
                // Unknown transport evidence and the public conservative adapter never upgrades it.
                lane.PacketReceived += (_, _) =>
                {
                    if (!Volatile.Read(ref pauseReader)) return;
                    readerBlocked.TrySetResult();
                    gate.Task.GetAwaiter().GetResult();
                };
                started.TrySetResult((session, lane));
                try
                {
                    await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                }
            },
            sessionOptions: sessionOptions,
            configureKestrel: options =>
            {
                options.Limits.Http2.InitialStreamWindowSize = 64 * 1024;
                options.Limits.Http2.InitialConnectionWindowSize = 64 * 1024;
            });
        try
        {
            ITs1CarrierConnection? observedCarrier = null;
            var factory = new ObservingCarrierFactory(
                new HttpLaneCarrierFactory(new HttpLaneClientOptions
                {
                    Endpoint = host.Endpoint,
                    BearerToken = host.Token,
                    AllowInsecureLoopback = true,
                    MaxPacketSize = mps,
                    OutboundQueueCapacity = 32,
                }),
                connection => Volatile.Write(ref observedCarrier, connection));
            await using var runtime = new Ts1SessionRuntime(
                new ITs1CarrierFactory[] { factory },
                new AllowAllAuthenticationGate(),
                new Ts1SessionRuntimeOptions
                {
                    PreferredCarrier = Ts1CarrierKind.T1TlsHttp2,
                    SessionOptions = sessionOptions,
                    TickIntervalMs = 25,
                    NoProgressTimeoutMs = 30_000,
                    MaxConnectRounds = 1,
                    ConnectTimeoutMs = 5_000,
                },
                clock: null,
                allowUnverifiedCarrierTest: true);

            await runtime.StartAsync().WaitAsync(TimeSpan.FromSeconds(10));
            Ts1Session clientSession = Assert.IsType<Ts1Session>(runtime.CurrentSession);
            (Ts1Session serverSession, HttpLaneServerLane lane) = await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
            Assert.Equal(mps, clientSession.Mps);
            ITs1CarrierConnection activeCarrier = observedCarrier ?? throw new Xunit.Sdk.XunitException("The runtime did not connect through the observing factory.");

            Ts1Flow clientFlow = await runtime.OpenReliableBytesAsync().WaitAsync(TimeSpan.FromSeconds(5));
            Ts1Flow serverFlow = await AcceptWhenPendingAsync(serverSession, clientFlow.FlowId);
            await Task.WhenAll(
                clientFlow.WaitUntilEstablishedAsync().WaitAsync(TimeSpan.FromSeconds(10)),
                serverFlow.WaitUntilEstablishedAsync().WaitAsync(TimeSpan.FromSeconds(10)));

            // Pause the actual Kestrel request-body reader at the application callback, after the lane
            // frames have entered the real HTTP/2 stack and the session carrier has consumed them.
            Volatile.Write(ref pauseReader, true);
            byte[] payload = Pattern(1_500_000, 31);
            Task writeTask = Task.Run(() => WriteAllAsync(clientFlow, payload));
            await readerBlocked.Task.WaitAsync(TimeSpan.FromSeconds(10));
            // Data now fills the 64 KiB HTTP/2 window, the 32-frame lane queue and the adapter's one
            // reserved send slot. The adapter publishes zero allowance and the runtime must wait.
            // A single zero observation can catch the adapter while its one reserved slot is
            // being handed to the lane. With the real peer reader paused, the bounded lane,
            // HTTP/2 window and adapter must eventually stay saturated. Require that sustained
            // zero state rather than assuming the first transient zero is the steady state.
            DateTime backpressureDeadline = DateTime.UtcNow.AddSeconds(15);
            DateTime? zeroSince = null;
            while (true)
            {
                bool zero = activeCarrier.GetTxAllowanceBytes() == 0
                    && clientSession.Status.TxAllowanceBytes == 0;
                if (zero)
                {
                    zeroSince ??= DateTime.UtcNow;
                    if (DateTime.UtcNow - zeroSince.Value >= TimeSpan.FromMilliseconds(500)) break;
                }
                else
                {
                    zeroSince = null;
                }

                if (DateTime.UtcNow >= backpressureDeadline)
                    Assert.Fail($"The bounded path did not stay flow-controlled: carrier allowance={activeCarrier.GetTxAllowanceBytes()}, runtime allowance={clientSession.Status.TxAllowanceBytes}, pending={clientSession.Status.PendingSendBytes}/{clientFlow.PendingSendBytes}.");
                await Task.Delay(25);
            }

            Assert.Equal(0, activeCarrier.GetTxAllowanceBytes());
            Assert.Equal(0, clientSession.Status.TxAllowanceBytes);
            Assert.True(clientSession.Status.PendingSendBytes > 0 || clientFlow.PendingSendBytes > 0);
            Assert.Equal(Ts1RuntimeState.Connected, runtime.Status.State);
            Assert.True(clientFlow.CanSendNew || clientFlow.PendingSendBytes > 0);
            Assert.True(lane.IsOpen);

            // Releasing the real peer reader drains HTTP/2, then the lane, then the adapter. The adapter
            // wakes the waiting runtime; the same lane and session finish delivering all bytes.
            gate.TrySetResult();
            await writeTask.WaitAsync(TimeSpan.FromSeconds(15));
            Assert.Equal(payload, await ReadAllAsync(serverFlow, payload.Length));
            byte[] reply = "flow recovered after real transport backpressure"u8.ToArray();
            await WriteAllAsync(serverFlow, reply);
            Assert.Equal(reply, await ReadAllAsync(clientFlow, reply.Length));
            Assert.Equal(1, runtime.Status.Generation);
            Assert.True(lane.IsOpen);

            await runtime.CloseAsync().WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Equal(Ts1RuntimeState.Closed, runtime.Status.State);
        }
        finally
        {
            gate.TrySetResult();
        }
    }

    private sealed class ObservingCarrierFactory(
        ITs1CarrierFactory inner,
        Action<ITs1CarrierConnection> onConnected) : ITs1CarrierFactory
    {
        public Ts1CarrierKind Kind => inner.Kind;

        public ValueTask<bool> IsHealthyAsync(CancellationToken cancellationToken) =>
            inner.IsHealthyAsync(cancellationToken);

        public async ValueTask<ITs1CarrierConnection> ConnectAsync(
            Ts1CarrierConnectContext context, CancellationToken cancellationToken)
        {
            ITs1CarrierConnection connection = await inner.ConnectAsync(context, cancellationToken);
            onConnected(connection);
            return connection;
        }
    }

    private static async Task<Ts1Flow> AcceptWhenPendingAsync(Ts1Session session, uint flowId)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        while (true)
        {
            timeout.Token.ThrowIfCancellationRequested();
            if (session.PendingAcceptFlowIds.Contains(flowId))
            {
                try
                {
                    return await session.AcceptFlowAsync(flowId, cancellationToken: timeout.Token);
                }
                catch (Ts1SessionException)
                {
                    // An open retry can arrive between observing the pending id and accepting it.
                }
            }
            await Task.Delay(5, timeout.Token);
        }
    }

    private static byte[] Pattern(int length, int salt)
    {
        var bytes = new byte[length];
        for (int i = 0; i < bytes.Length; i++) bytes[i] = (byte)((i * 17) + salt);
        return bytes;
    }

    private static async Task WriteAllAsync(Ts1Flow flow, byte[] data)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        int written = 0;
        while (written < data.Length)
        {
            int count = await flow.WriteAsync(data.AsMemory(written), timeout.Token);
            if (count == 0)
            {
                await Task.Delay(5, timeout.Token);
                continue;
            }
            written += count;
        }
    }

    private static async Task<byte[]> ReadAllAsync(Ts1Flow flow, int count)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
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
            read += n;
        }
        return data;
    }
}