using System.Net.Http;
using System.Collections.Concurrent;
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

    [Fact]
    public async Task Grouped_host_rejects_an_ungrouped_authenticated_lane_before_creating_pending_state()
    {
        int handlerCalls = 0;
        HttpLaneSessionHandler handler = (session, lane, cancellationToken) =>
        {
            Interlocked.Increment(ref handlerCalls);
            return ValueTask.CompletedTask;
        };
        await using BondHostingTestHost host = await BondHostingTestHost.StartAsync(handler, 2, formationTimeout: TimeSpan.FromMilliseconds(500));
        HttpLaneRejectedException exception = await Assert.ThrowsAsync<HttpLaneRejectedException>(
            async () => await HttpLaneClient.ConnectAsync(host.ClientOptions()).AsTask().WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.Equal(400, exception.StatusCode);
        await HostingTestWait.UntilAsync(() => host.Server.PendingGroups == 0 && host.Server.ActiveSessions == 0);
        Assert.Equal(0, Volatile.Read(ref handlerCalls));
    }

    [Fact]
    public async Task Pending_group_capacity_rejection_preserves_the_existing_group_and_cleanup_is_reusable()
    {
        var formed = new TaskCompletionSource<CapturedSession>(TaskCreationOptions.RunContinuationsAsynchronously);
        int handlerCalls = 0;
        HttpLaneSessionHandler handler = async (session, lane, cancellationToken) =>
        {
            Interlocked.Increment(ref handlerCalls);
            formed.TrySetResult(new CapturedSession(session, lane));
            try { await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken); }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
        };
        var sessionOptions = new Ts1SessionOptions { PingIdleMs = 600_000, PingTimeoutMs = 600_000 };
        await using BondHostingTestHost host = await BondHostingTestHost.StartAsync(
            handler, 2, sessionOptions, formationTimeout: TimeSpan.FromSeconds(5), maxPendingGroups: 1);

        string groupA = HttpLaneGroupAdmission.NewGroupId();
        string capA = HttpLaneGroupAdmission.NewCapability();
        HttpLaneClient a0 = await ConnectLaneAsync(host, host.ClientOptions(), HttpLaneGroupAdmission.Create(groupA, capA, 0, 2));
        await HostingTestWait.UntilAsync(() => host.Server.PendingGroups == 1);

        // A second group cannot be admitted while the first occupies the single pending-group slot. The excess
        // child is closed, but the already pending valid group remains intact.
        string groupB = HttpLaneGroupAdmission.NewGroupId();
        string capB = HttpLaneGroupAdmission.NewCapability();
        HttpLaneClient? excess = await TryConnectLaneAsync(host, host.ClientOptions(), HttpLaneGroupAdmission.Create(groupB, capB, 0, 2));
        if (excess is not null)
        {
            await excess.WaitForClosedAsync().WaitAsync(TimeSpan.FromSeconds(5));
            await excess.DisposeAsync();
        }
        await HostingTestWait.UntilAsync(() => host.Server.PendingGroups == 1 && host.Server.ActiveSessions == 0);
        Assert.Equal(0, Volatile.Read(ref handlerCalls));

        HttpLaneClient a1 = await ConnectLaneAsync(host, host.ClientOptions(), HttpLaneGroupAdmission.Create(groupA, capA, 1, 2));
        CapturedSession first = await formed.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await HostingTestWait.UntilAsync(() => host.Server.ActiveSessions == 1 && host.Server.PendingGroups == 0);
        Assert.Equal(1, Volatile.Read(ref handlerCalls));

        await a0.DisposeAsync();
        await a1.DisposeAsync();
        await HostingTestWait.UntilAsync(() => first.Session.IsClosed);
        await HostingTestWait.UntilAsync(() => host.Server.ActiveSessions == 0 && host.Server.PendingGroups == 0);

        // The capacity and pending-key state are reusable after both failed excess admission and normal close.
        formed = new TaskCompletionSource<CapturedSession>(TaskCreationOptions.RunContinuationsAsynchronously);
        string groupC = HttpLaneGroupAdmission.NewGroupId();
        string capC = HttpLaneGroupAdmission.NewCapability();
        HttpLaneClient c0 = await ConnectLaneAsync(host, host.ClientOptions(), HttpLaneGroupAdmission.Create(groupC, capC, 0, 2));
        HttpLaneClient c1 = await ConnectLaneAsync(host, host.ClientOptions(), HttpLaneGroupAdmission.Create(groupC, capC, 1, 2));
        CapturedSession second = await formed.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await HostingTestWait.UntilAsync(() => host.Server.ActiveSessions == 1 && host.Server.PendingGroups == 0);
        Assert.Equal(2, Volatile.Read(ref handlerCalls));
        Assert.NotSame(first.Session, second.Session);
        await c0.DisposeAsync();
        await c1.DisposeAsync();
        await HostingTestWait.UntilAsync(() => second.Session.IsClosed);
        await HostingTestWait.UntilAsync(() => host.Server.ActiveSessions == 0 && host.Server.PendingGroups == 0);
    }

    [Fact]
    public async Task Concurrent_group_formation_keeps_distinct_sessions_isolated_and_abort_closes_only_one_group()
    {
        const int groupCount = 4;
        var formed = new ConcurrentDictionary<string, CapturedSession>(StringComparer.Ordinal);
        int handlerCalls = 0;
        HttpLaneSessionHandler handler = async (session, lane, cancellationToken) =>
        {
            Interlocked.Increment(ref handlerCalls);
            formed.TryAdd(lane.Group!.GroupId, new CapturedSession(session, lane));
            try { await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken); }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
        };
        var sessionOptions = new Ts1SessionOptions { PingIdleMs = 600_000, PingTimeoutMs = 600_000 };
        await using BondHostingTestHost host = await BondHostingTestHost.StartAsync(
            handler, 2, sessionOptions, formationTimeout: TimeSpan.FromSeconds(5), maxPendingGroups: 16);
        var groupIds = new string[groupCount];
        var capabilities = new string[groupCount];
        var lanes = new HttpLaneClient[groupCount][];
        for (int group = 0; group < groupCount; group++)
        {
            groupIds[group] = HttpLaneGroupAdmission.NewGroupId();
            capabilities[group] = HttpLaneGroupAdmission.NewCapability();
            lanes[group] = new HttpLaneClient[2];
        }

        // Interleave first members of four groups to exercise concurrent pending-group bookkeeping.
        for (int group = 0; group < groupCount; group++)
            lanes[group][0] = await ConnectLaneAsync(host, host.ClientOptions(),
                HttpLaneGroupAdmission.Create(groupIds[group], capabilities[group], 0, 2));
        await HostingTestWait.UntilAsync(() => host.Server.PendingGroups == groupCount);
        Assert.Equal(0, host.Server.ActiveSessions);

        for (int group = 0; group < groupCount; group++)
            lanes[group][1] = await ConnectLaneAsync(host, host.ClientOptions(),
                HttpLaneGroupAdmission.Create(groupIds[group], capabilities[group], 1, 2));
        await HostingTestWait.UntilAsync(() => host.Server.ActiveSessions == groupCount && formed.Count == groupCount);
        await HostingTestWait.UntilAsync(() => host.Server.PendingGroups == 0);
        Assert.Equal(groupCount, Volatile.Read(ref handlerCalls));
        Assert.Equal(groupCount, formed.Values.Select(captured => captured.Session).Distinct().Count());
        Assert.Equal(groupCount, formed.Values.Select(captured => captured.Lane).Distinct().Count());
        Assert.All(groupIds, id => Assert.True(formed.ContainsKey(id)));

        formed[groupIds[0]].Lane.Abort();
        await HostingTestWait.UntilAsync(() => formed[groupIds[0]].Session.IsClosed);
        await HostingTestWait.UntilAsync(() => host.Server.ActiveSessions == groupCount - 1);
        for (int group = 1; group < groupCount; group++)
            Assert.False(formed[groupIds[group]].Session.IsClosed);

        for (int group = 0; group < groupCount; group++)
            for (int lane = 0; lane < 2; lane++)
                await lanes[group][lane].DisposeAsync();
        await HostingTestWait.UntilAsync(() => host.Server.ActiveSessions == 0 && host.Server.PendingGroups == 0);
        Assert.Equal(groupCount, Volatile.Read(ref handlerCalls));
    }

    [Fact]
    public async Task Cancelling_an_incomplete_member_releases_pending_state_and_a_fresh_group_can_still_form()
    {
        int handlerCalls = 0;
        HttpLaneSessionHandler handler = async (session, lane, cancellationToken) =>
        {
            Interlocked.Increment(ref handlerCalls);
            try { await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken); }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
        };
        var sessionOptions = new Ts1SessionOptions { PingIdleMs = 600_000, PingTimeoutMs = 600_000 };
        await using BondHostingTestHost host = await BondHostingTestHost.StartAsync(
            handler, 2, sessionOptions, formationTimeout: TimeSpan.FromSeconds(5));

        string cancelledGroup = HttpLaneGroupAdmission.NewGroupId();
        string cancelledCapability = HttpLaneGroupAdmission.NewCapability();
        HttpLaneClient cancelled = await ConnectLaneAsync(host, host.ClientOptions(),
            HttpLaneGroupAdmission.Create(cancelledGroup, cancelledCapability, 0, 2));
        await HostingTestWait.UntilAsync(() => host.Server.PendingGroups == 1);
        await cancelled.DisposeAsync();
        await HostingTestWait.UntilAsync(() => host.Server.PendingGroups == 0 && host.Server.ActiveSessions == 0);
        Assert.Equal(0, Volatile.Read(ref handlerCalls));

        string freshGroup = HttpLaneGroupAdmission.NewGroupId();
        string freshCapability = HttpLaneGroupAdmission.NewCapability();
        HttpLaneClient first = await ConnectLaneAsync(host, host.ClientOptions(),
            HttpLaneGroupAdmission.Create(freshGroup, freshCapability, 0, 2));
        HttpLaneClient second = await ConnectLaneAsync(host, host.ClientOptions(),
            HttpLaneGroupAdmission.Create(freshGroup, freshCapability, 1, 2));
        await HostingTestWait.UntilAsync(() => host.Server.ActiveSessions == 1 && Volatile.Read(ref handlerCalls) == 1);
        Assert.Equal(0, host.Server.PendingGroups);
        await first.DisposeAsync();
        await second.DisposeAsync();
        await HostingTestWait.UntilAsync(() => host.Server.ActiveSessions == 0 && host.Server.PendingGroups == 0);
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
