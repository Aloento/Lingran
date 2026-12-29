using TsubasaSharp.Session;
using TsubasaSharp.TS1;
using TsubasaSharp.TS1.Wire;

namespace TsubasaSharp.HttpLane.Bond.Tests;

internal sealed class BondSessionHarness : IAsyncDisposable
{
    private BondSessionHarness(
        TestChildCarrier[] clientChildren,
        TestChildCarrier[] serverChildren,
        TestCarrierFactory[] clientFactories,
        BondCarrierConnection clientBond,
        BondCarrierConnection serverBond,
        Ts1Session client,
        Ts1Session server)
    {
        ClientChildren = clientChildren;
        ServerChildren = serverChildren;
        ClientFactories = clientFactories;
        ClientBond = clientBond;
        ServerBond = serverBond;
        Client = client;
        Server = server;
    }

    public TestChildCarrier[] ClientChildren { get; }
    public TestChildCarrier[] ServerChildren { get; }
    public TestCarrierFactory[] ClientFactories { get; }
    public BondCarrierConnection ClientBond { get; }
    public BondCarrierConnection ServerBond { get; }
    public Ts1Session Client { get; }
    public Ts1Session Server { get; }

    public static Ts1SessionOptions FastOptions() => new()
    {
        PingIdleMs = 600_000,
        PingTimeoutMs = 600_000,
        OpenTimeoutMs = 60_000,
        AcceptTimeoutMs = 60_000,
        FinishTimeoutMs = 60_000,
        DrainTimeoutMs = 60_000,
    };

    public static Task<BondSessionHarness> CreateAsync(int laneCount, int inboundWindow = 64)
        => CreateAsync(laneCount, new BondCarrierOptions
        {
            LaneCount = laneCount,
            InboundWindowPackets = inboundWindow,
        });

    public static async Task<BondSessionHarness> CreateAsync(
        int laneCount,
        BondCarrierOptions bondOptions,
        TimeProvider? serverTimeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(bondOptions);
        if (bondOptions.LaneCount != laneCount)
            throw new ArgumentException("The option lane count must match the harness lane count.", nameof(bondOptions));
        bondOptions.Validate();
        BondCarrierOptions CopyOptions() => new()
        {
            LaneCount = bondOptions.LaneCount,
            InboundWindowPackets = bondOptions.InboundWindowPackets,
            InboundWindowBytes = bondOptions.InboundWindowBytes,
            GapExpiryMs = bondOptions.GapExpiryMs,
            RetireFailedLanes = bondOptions.RetireFailedLanes,
        };

        var clientChildren = new TestChildCarrier[laneCount];
        var serverChildren = new TestChildCarrier[laneCount];
        var clientFactories = new TestCarrierFactory[laneCount];
        for (int i = 0; i < laneCount; i++)
        {
            clientChildren[i] = new TestChildCarrier(autoRelease: true);
            serverChildren[i] = new TestChildCarrier(autoRelease: true);
            clientChildren[i].Peer = serverChildren[i];
            serverChildren[i].Peer = clientChildren[i];
            TestChildCarrier lane = clientChildren[i];
            clientFactories[i] = new TestCarrierFactory(
                (_, _) => ValueTask.FromResult<ITs1CarrierConnection>(lane));
        }

        var factoryOptions = CopyOptions();
        var clientFactory = new BondCarrierFactory(clientFactories, factoryOptions);
        var context = new Ts1CarrierConnectContext(Generation: 1, AttemptNumber: 1);
        var clientBond = (BondCarrierConnection)await clientFactory.ConnectAsync(context);
        var serverBond = new BondCarrierConnection(
            serverChildren.Cast<ITs1CarrierConnection>().ToArray(),
            CopyOptions(),
            serverTimeProvider ?? TimeProvider.System);
        Ts1SessionOptions options = FastOptions();
        Ts1Session server = Ts1ServerSession.Create(serverBond, options, tickIntervalMs: 10);
        Ts1Session client = new(clientBond, options, tickIntervalMs: 10);
        return new BondSessionHarness(
            clientChildren, serverChildren, clientFactories, clientBond, serverBond, client, server);
    }

    public async Task<(Ts1Flow Client, Ts1Flow Server)> OpenReliableFlowAsync()
    {
        return await OpenReliableFlowAsync(Client, Server);
    }

    public static async Task<(Ts1Flow Client, Ts1Flow Server)> OpenReliableFlowAsync(
        Ts1Session clientSession, Ts1Session serverSession)
    {
        Task<Ts1Flow> opening = clientSession.OpenReliableBytesAsync();
        Ts1Flow serverFlow = await AcceptReliableFlowAsync(serverSession, opening);
        Ts1Flow clientFlow = await opening.WaitAsync(TestWait.Timeout);
        await clientFlow.WaitUntilEstablishedAsync().WaitAsync(TestWait.Timeout);
        await serverFlow.WaitUntilEstablishedAsync().WaitAsync(TestWait.Timeout);
        return (clientFlow, serverFlow);
    }

    public static async Task<Ts1Flow> AcceptReliableFlowAsync(Ts1Session serverSession, Task<Ts1Flow>? opening = null)
    {
        using var deadline = new CancellationTokenSource(TestWait.Timeout);
        while (true)
        {
            if (opening is { IsFaulted: true }) await opening;
            if (opening is { IsCanceled: true }) await opening;
            Ts1PendingFlow[] pending = serverSession.PendingAcceptFlows
                .Where(flow => flow.Kind == FlowKind.ReliableBytes).ToArray();
            foreach (Ts1PendingFlow candidate in pending)
            {
                Ts1Flow? accepted = await serverSession.TryAcceptFlowAsync(candidate.FlowId, candidate.Kind)
                    .WaitAsync(TestWait.Timeout);
                if (accepted is not null) return accepted;
            }

            try
            {
                await Task.Delay(5, deadline.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (deadline.IsCancellationRequested)
            {
                throw new TimeoutException("Timed out waiting for a reliable-bytes flow to accept.");
            }
        }
    }

    public static async Task WriteAllAsync(Ts1Flow flow, ReadOnlyMemory<byte> payload)
    {
        using var deadline = new CancellationTokenSource(TestWait.Timeout);
        int offset = 0;
        while (offset < payload.Length)
        {
            int written = await flow.WriteAsync(payload.Slice(offset), deadline.Token).ConfigureAwait(false);
            if (written < 0) throw new InvalidOperationException($"Flow write returned {written}.");
            if (written == 0)
            {
                await WaitForProgressAsync(deadline.Token, "Flow write accepts no bytes yet.");
                continue;
            }
            offset += written;
        }
    }

    public static async Task<byte[]> ReadExactAsync(Ts1Flow flow, int length)
    {
        using var deadline = new CancellationTokenSource(TestWait.Timeout);
        byte[] buffer = new byte[length];
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await flow.ReadAsync(buffer.AsMemory(offset), deadline.Token).ConfigureAwait(false);
            if (read < 0) throw new InvalidOperationException($"Flow read returned {read}.");
            if (read == 0)
            {
                await WaitForProgressAsync(deadline.Token, "Flow read returns no bytes yet.");
                continue;
            }
            offset += read;
        }

        return buffer;
    }

    private static async Task WaitForProgressAsync(CancellationToken cancellationToken, string timeoutMessage)
    {
        try
        {
            await Task.Delay(1, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException(timeoutMessage);
        }
    }

    public static async Task CloseFlowGracefullyAsync(Ts1Flow clientFlow, Ts1Flow serverFlow)
    {
        Task clientClosed = clientFlow.WaitUntilClosedAsync();
        Task serverClosed = serverFlow.WaitUntilClosedAsync();
        await clientFlow.FinishAsync();
        await serverFlow.FinishAsync();
        await Task.WhenAll(clientClosed, serverClosed).WaitAsync(TestWait.Timeout);
        Assert.True(clientFlow.ClosedNormally);
        Assert.True(serverFlow.ClosedNormally);
    }

    public async ValueTask DisposeAsync()
    {
        await SafeDisposeSessionAsync(Client).ConfigureAwait(false);
        await SafeDisposeSessionAsync(Server).ConfigureAwait(false);
        await SafeDisposeBondAsync(ClientBond).ConfigureAwait(false);
        await SafeDisposeBondAsync(ServerBond).ConfigureAwait(false);
    }

    private static async Task SafeDisposeSessionAsync(Ts1Session session)
    {
        try
        {
            await session.DisposeAsync().AsTask().WaitAsync(TestWait.Timeout).ConfigureAwait(false);
        }
        catch
        {
        }
    }

    private static async Task SafeDisposeBondAsync(BondCarrierConnection bond)
    {
        try
        {
            await bond.DisposeAsync().AsTask().WaitAsync(TestWait.Timeout).ConfigureAwait(false);
        }
        catch
        {
        }
    }
}
