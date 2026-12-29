using System.Net.Http;
using System.Threading.Channels;
using TsubasaSharp.Auth;
using TsubasaSharp.Session;
using TsubasaSharp.TS1;
using TsubasaSharp.V1.HttpLane.Bond;

namespace TsubasaSharp.HttpLane.Hosting.Tests;

public sealed class HttpLaneBondGroupTests
{
    private sealed record CapturedSession(Ts1Session Session, HttpLaneServerLane Lane);

    [Theory]
    [InlineData(2)]
    [InlineData(4)]
    [InlineData(8)]
    public async Task Grouped_lanes_form_one_session_and_exchange_reliable_bytes_over_h2_loopback(int laneCount)
    {
        var captured = new TaskCompletionSource<CapturedSession>(TaskCreationOptions.RunContinuationsAsynchronously);
        var accepted = Channel.CreateUnbounded<Ts1Flow>();
        int handlerCalls = 0;
        HttpLaneSessionHandler handler = async (session, lane, cancellationToken) =>
        {
            Interlocked.Increment(ref handlerCalls);
            captured.TrySetResult(new CapturedSession(session, lane));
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
        await using BondHostingTestHost host = await BondHostingTestHost.StartAsync(handler, laneCount, sessionOptions);
        string groupId = HttpLaneGroupAdmission.NewGroupId();
        string capability = HttpLaneGroupAdmission.NewCapability();
        var children = new ITs1CarrierFactory[laneCount];
        for (int lane = 0; lane < laneCount; lane++)
        {
            HttpLaneClientOptions options = host.ClientOptions();
            options = new HttpLaneClientOptions
            {
                Endpoint = options.Endpoint,
                BearerToken = options.BearerToken,
                AllowInsecureLoopback = true,
                MaxPacketSize = options.MaxPacketSize,
                OutboundQueueCapacity = options.OutboundQueueCapacity,
                Group = HttpLaneGroupAdmission.Create(groupId, capability, lane, laneCount),
            };
            children[lane] = new HttpLaneCarrierFactory(options);
        }
        var bondFactory = new BondCarrierFactory(
            children,
            new BondCarrierOptions { LaneCount = laneCount, InboundWindowPackets = 64 },
            allowUnverifiedCarrierTest: true);
        await using var runtime = new Ts1SessionRuntime(
            new ITs1CarrierFactory[] { bondFactory },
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

        await runtime.StartAsync().WaitAsync(TimeSpan.FromSeconds(15));
        Assert.True(runtime.Status.State == Ts1RuntimeState.Connected, $"state={runtime.Status.State} lastError={runtime.Status.LastError}");
        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, runtime.Status.CurrentCarrier);
        Ts1Session clientSession = Assert.IsType<Ts1Session>(runtime.CurrentSession);
        CapturedSession server = await captured.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await HostingTestWait.UntilAsync(() => host.Server.ActiveSessions == 1);
        Assert.Equal(1, Volatile.Read(ref handlerCalls));
        Assert.NotNull(server.Lane.Group);
        Assert.Equal(groupId, server.Lane.Group!.GroupId);
        Assert.Equal(0, server.Lane.Group.LaneIndex);
        Assert.Equal(laneCount, server.Lane.Group.LaneCount);
        Assert.Equal(0, host.Server.PendingGroups);

        Ts1Flow clientFlow = await runtime.OpenReliableBytesAsync().WaitAsync(TimeSpan.FromSeconds(5));
        Ts1Flow serverFlow = await AcceptedForAsync(accepted, clientFlow.FlowId);
        await clientFlow.WaitUntilEstablishedAsync().WaitAsync(TimeSpan.FromSeconds(5));
        byte[] request = Pattern(32768 + laneCount * 113, 17);
        byte[] response = Pattern(24576 + laneCount * 79, 43);
        await Task.WhenAll(WriteAllAsync(clientFlow, request), WriteAllAsync(serverFlow, response));
        Assert.Equal(request, await ReadAllAsync(serverFlow, request.Length));
        Assert.Equal(response, await ReadAllAsync(clientFlow, response.Length));
        Assert.Equal(1, Volatile.Read(ref handlerCalls));

        // Aborting one child lane must close the one logical carrier, not just that HTTP request.
        server.Lane.Abort();
        await HostingTestWait.UntilAsync(() => server.Session.IsClosed);
        await HostingTestWait.UntilAsync(() => clientSession.IsClosed);
        // Ts1SessionRuntime may replace the whole failed carrier under its existing bounded reconnect policy,
        // forming a fresh group and a second handler session. That is not a per-packet reconnect: both
        // server and client sessions for the first logical carrier are closed by the single child abort.
        int firstSessionHandlerCalls = Volatile.Read(ref handlerCalls);
        Assert.InRange(firstSessionHandlerCalls, 1, 2);
    }

    [Fact]
    public async Task Grouped_host_requires_matching_capability_distinct_indexes_and_a_complete_group()
    {
        int handlerCalls = 0;
        HttpLaneSessionHandler handler = async (session, lane, cancellationToken) =>
        {
            Interlocked.Increment(ref handlerCalls);
            try { await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken); }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
        };
        await using BondHostingTestHost host = await BondHostingTestHost.StartAsync(handler, 2, formationTimeout: TimeSpan.FromMilliseconds(400));

        // Wrong capability for the second member invalidates the pending group and both lanes.
        string groupOne = HttpLaneGroupAdmission.NewGroupId();
        string capOne = HttpLaneGroupAdmission.NewCapability();
        HttpLaneClient first = await ConnectLaneAsync(host, host.ClientOptions(), HttpLaneGroupAdmission.Create(groupOne, capOne, 0, 2));
        HttpLaneClient? bad = await TryConnectLaneAsync(host, host.ClientOptions(), HttpLaneGroupAdmission.Create(groupOne, HttpLaneGroupAdmission.NewCapability(), 1, 2));
        await first.WaitForClosedAsync().WaitAsync(TimeSpan.FromSeconds(5));
        if (bad is not null) await bad.WaitForClosedAsync().WaitAsync(TimeSpan.FromSeconds(5));
        await HostingTestWait.UntilAsync(() => host.Server.PendingGroups == 0 && host.Server.ActiveSessions == 0);
        await first.DisposeAsync();
        if (bad is not null) await bad.DisposeAsync();
        Assert.Equal(0, Volatile.Read(ref handlerCalls));

        // Duplicate index is not silently accepted as a second lane.
        string groupTwo = HttpLaneGroupAdmission.NewGroupId();
        string capTwo = HttpLaneGroupAdmission.NewCapability();
        HttpLaneClient duplicateFirst = await ConnectLaneAsync(host, host.ClientOptions(), HttpLaneGroupAdmission.Create(groupTwo, capTwo, 0, 2));
        HttpLaneClient? duplicate = await TryConnectLaneAsync(host, host.ClientOptions(), HttpLaneGroupAdmission.Create(groupTwo, capTwo, 0, 2));
        await duplicateFirst.WaitForClosedAsync().WaitAsync(TimeSpan.FromSeconds(5));
        if (duplicate is not null) await duplicate.WaitForClosedAsync().WaitAsync(TimeSpan.FromSeconds(5));
        await HostingTestWait.UntilAsync(() => host.Server.PendingGroups == 0 && host.Server.ActiveSessions == 0);
        await duplicateFirst.DisposeAsync();
        if (duplicate is not null) await duplicate.DisposeAsync();
        Assert.Equal(0, Volatile.Read(ref handlerCalls));

        // A valid presentation with only one of two lanes times out and never creates a session.
        string groupThree = HttpLaneGroupAdmission.NewGroupId();
        string capThree = HttpLaneGroupAdmission.NewCapability();
        HttpLaneClient incomplete = await ConnectLaneAsync(host, host.ClientOptions(), HttpLaneGroupAdmission.Create(groupThree, capThree, 0, 2));
        await HostingTestWait.UntilAsync(() => host.Server.PendingGroups == 1);
        Assert.Equal(0, host.Server.ActiveSessions);
        await incomplete.WaitForClosedAsync().WaitAsync(TimeSpan.FromSeconds(5));
        await HostingTestWait.UntilAsync(() => host.Server.PendingGroups == 0 && host.Server.ActiveSessions == 0);
        await incomplete.DisposeAsync();
        Assert.Equal(0, Volatile.Read(ref handlerCalls));
    }

    [Fact]
    public async Task Grouped_host_does_not_combine_members_across_bearer_principals()
    {
        int handlerCalls = 0;
        HttpLaneSessionHandler handler = async (session, lane, cancellationToken) =>
        {
            Interlocked.Increment(ref handlerCalls);
            try { await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken); }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
        };
        await using BondHostingTestHost host = await BondHostingTestHost.StartAsync(handler, 2, formationTimeout: TimeSpan.FromMilliseconds(450));
        using IssuedBearerToken other = await host.Tokens.IssueAsync("second principal");
        string groupId = HttpLaneGroupAdmission.NewGroupId();
        string capability = HttpLaneGroupAdmission.NewCapability();
        HttpLaneClient first = await ConnectLaneAsync(host, host.ClientOptions(), HttpLaneGroupAdmission.Create(groupId, capability, 0, 2));
        HttpLaneClient second = await ConnectLaneAsync(host, host.ClientOptions(other.RevealSecret()), HttpLaneGroupAdmission.Create(groupId, capability, 1, 2));
        await HostingTestWait.UntilAsync(() => host.Server.PendingGroups == 2);
        Assert.Equal(0, host.Server.ActiveSessions);
        await Task.WhenAll(first.WaitForClosedAsync(), second.WaitForClosedAsync()).WaitAsync(TimeSpan.FromSeconds(5));
        await HostingTestWait.UntilAsync(() => host.Server.PendingGroups == 0 && host.Server.ActiveSessions == 0);
        await first.DisposeAsync();
        await second.DisposeAsync();
        Assert.Equal(0, Volatile.Read(ref handlerCalls));
    }

    [Fact]
    public async Task Ordinary_single_lane_host_rejects_grouped_requests_unless_explicitly_grouped()
    {
        await using HostingTestHost host = await HostingTestHost.StartAsync((session, lane, cancellationToken) => ValueTask.CompletedTask);
        var group = HttpLaneGroupAdmission.Create(HttpLaneGroupAdmission.NewGroupId(), HttpLaneGroupAdmission.NewCapability(), 0, 2);
        var options = new HttpLaneClientOptions
        {
            Endpoint = host.Endpoint,
            BearerToken = host.Token,
            AllowInsecureLoopback = true,
            MaxPacketSize = 16384,
            OutboundQueueCapacity = 32,
            Group = group,
        };
        HttpLaneRejectedException exception = await Assert.ThrowsAsync<HttpLaneRejectedException>(
            async () => await HttpLaneClient.ConnectAsync(options).AsTask().WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.Equal(400, exception.StatusCode);
        Assert.Equal(0, host.Sessions.ActiveSessions);
    }

    private static async Task<HttpLaneClient> ConnectLaneAsync(BondHostingTestHost host, HttpLaneClientOptions options, HttpLaneGroupAdmission group)
    {
        options = new HttpLaneClientOptions
        {
            Endpoint = options.Endpoint,
            BearerToken = options.BearerToken,
            AllowInsecureLoopback = true,
            MaxPacketSize = options.MaxPacketSize,
            OutboundQueueCapacity = options.OutboundQueueCapacity,
            Group = group,
        };
        return await HttpLaneClient.ConnectAsync(options).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
    }

    private static async Task<HttpLaneClient?> TryConnectLaneAsync(BondHostingTestHost host, HttpLaneClientOptions options, HttpLaneGroupAdmission group)
    {
        try
        {
            return await ConnectLaneAsync(host, options, group);
        }
        catch (HttpLaneRejectedException)
        {
            return null;
        }
        catch (HttpRequestException)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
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
            Assert.InRange(count, 1, data.Length - written);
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
            Assert.InRange(n, 1, count - read);
            read += n;
        }
        return data;
    }
}
