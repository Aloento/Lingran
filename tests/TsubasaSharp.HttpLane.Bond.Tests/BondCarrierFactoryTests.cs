using TsubasaSharp.Session;
using TsubasaSharp.TS1;

namespace TsubasaSharp.HttpLane.Bond.Tests;

public sealed class BondCarrierFactoryTests
{
    [Fact]
    public async Task Connect_OpensExactlyConfiguredLanes_AttachesOnce_AndExposesAggregateEvidence()
    {
        const int lanes = 4;
        var children = new TestChildCarrier[lanes];
        var factories = new ITs1CarrierFactory[lanes];
        for (int i = 0; i < lanes; i++)
        {
            children[i] = new TestChildCarrier(mps: 512 + (i * 128));
            TestChildCarrier returned = children[i];
            factories[i] = new TestCarrierFactory((_, _) => ValueTask.FromResult<ITs1CarrierConnection>(returned));
        }

        var factory = new BondCarrierFactory(factories, new BondCarrierOptions { LaneCount = lanes });
        var context = new Ts1CarrierConnectContext(Generation: 7, AttemptNumber: 3);
        ITs1CarrierConnection connection = await factory.ConnectAsync(context);
        BondCarrierConnection bond = Assert.IsType<BondCarrierConnection>(connection);

        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, factory.Kind);
        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, bond.Kind);
        Assert.Equal(512, bond.Mps);
        Assert.True(bond.Security.IsProductionReady);
        Assert.Equal(Ts1TransportSecurity.VerifiedTls13, bond.Security.Transport);
        Assert.Equal(512, bond.GetTxAllowanceBytes());
        Assert.All(factories.Cast<TestCarrierFactory>(), f => Assert.Equal(1, f.ConnectCalls));
        Assert.All(factories.Cast<TestCarrierFactory>(), f => Assert.Equal(new[] { context }, f.Contexts));
        Assert.All(children, c => Assert.Equal(1, c.AttachCalls));

        await bond.DisposeAsync().AsTask().WaitAsync(TestWait.Timeout);
        Assert.All(children, c => Assert.Equal(1, c.DisposeCalls));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(4)]
    [InlineData(8)]
    public async Task Connection_AcceptsOnlyTheFourFixedLaneCounts(int lanes)
    {
        TestChildCarrier[] children = Enumerable.Range(0, lanes)
            .Select(_ => new TestChildCarrier()).ToArray();
        var bond = new BondCarrierConnection(children, new BondCarrierOptions { LaneCount = lanes });
        Assert.Equal(lanes, children.Length);
        Assert.Equal(Ts1CarrierKind.T1TlsHttp2, bond.Kind);
        Assert.True(bond.Security.IsProductionReady);
        await bond.DisposeAsync();
        Assert.All(children, c => Assert.Equal(1, c.DisposeCalls));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(3)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(9)]
    [InlineData(-1)]
    public void Options_RejectUnsupportedLaneCounts(int lanes)
    {
        TestChildCarrier[] children = Enumerable.Range(0, Math.Max(0, lanes))
            .Select(_ => new TestChildCarrier()).ToArray();
        Assert.Throws<ArgumentOutOfRangeException>(
            () => new BondCarrierConnection(children, new BondCarrierOptions { LaneCount = lanes }));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(65537)]
    public void Options_RejectUnboundedOrZeroInboundWindow(int window)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new BondCarrierConnection(new[] { new TestChildCarrier() },
                new BondCarrierOptions { LaneCount = 1, InboundWindowPackets = window }));
    }

    [Fact]
    public void Constructors_RequireExactLaneCounts_AndT1ChildFactories()
    {
        Assert.Throws<ArgumentException>(() =>
            new BondCarrierConnection(new[] { new TestChildCarrier() }, new BondCarrierOptions { LaneCount = 2 }));
        var wrongKind = new TestCarrierFactory(
            (_, _) => ValueTask.FromResult<ITs1CarrierConnection>(new TestChildCarrier()),
            Ts1CarrierKind.QuicHttp3);
        Assert.Throws<ArgumentException>(() =>
            new BondCarrierFactory(new ITs1CarrierFactory[] { wrongKind }, new BondCarrierOptions { LaneCount = 1 }));
        Assert.Throws<ArgumentException>(() =>
            new BondCarrierFactory(new ITs1CarrierFactory[] { null! }, new BondCarrierOptions { LaneCount = 1 }));
        Assert.Throws<ArgumentException>(() =>
            new BondCarrierFactory(Array.Empty<ITs1CarrierFactory>(), new BondCarrierOptions { LaneCount = 1 }));
    }

    [Fact]
    public async Task Connection_AggregatesSecurityEvidenceAsIntersection()
    {
        var trusted = new TestChildCarrier();
        var unknown = new TestChildCarrier
        {
            Security = new Ts1CarrierSecurityEvidence(
                Ts1TransportSecurity.Unknown, Authenticated: true, UsedZeroRtt: false),
        };
        var bond = new BondCarrierConnection(
            new[] { trusted, unknown }, new BondCarrierOptions { LaneCount = 2 });
        Assert.Equal(Ts1TransportSecurity.Unknown, bond.Security.Transport);
        Assert.True(bond.Security.Authenticated);
        Assert.False(bond.Security.UsedZeroRtt);
        Assert.False(bond.Security.IsProductionReady);
        await bond.DisposeAsync();
    }

    [Fact]
    public async Task Factory_RejectsUnverifiedChild_AndDisposesIt()
    {
        var unverified = new TestChildCarrier
        {
            Security = new Ts1CarrierSecurityEvidence(
                Ts1TransportSecurity.Unknown, Authenticated: true, UsedZeroRtt: false),
        };
        var factory = new BondCarrierFactory(
            new ITs1CarrierFactory[]
            {
                new TestCarrierFactory((_, _) => ValueTask.FromResult<ITs1CarrierConnection>(unverified)),
            },
            new BondCarrierOptions { LaneCount = 1 });
        Ts1CarrierConnectException failure = await Assert.ThrowsAsync<Ts1CarrierConnectException>(
            async () => await factory.ConnectAsync(new Ts1CarrierConnectContext(1, 1)));
        Assert.Equal(Ts1CarrierConnectFailure.SecurityPolicy, failure.Failure);
        Assert.True(failure.IsFatal);
        Assert.Equal(1, unverified.DisposeCalls);
    }

    [Fact]
    public async Task Health_RequiresEveryLane_AndChildExceptionsAreUnhealthy()
    {
        var factories = new TestCarrierFactory[2];
        for (int i = 0; i < factories.Length; i++)
        {
            factories[i] = new TestCarrierFactory(
                (_, _) => ValueTask.FromResult<ITs1CarrierConnection>(new TestChildCarrier()));
        }

        var factory = new BondCarrierFactory(factories, new BondCarrierOptions { LaneCount = 2 });
        Assert.True(await factory.IsHealthyAsync());
        factories[1].Healthy = false;
        Assert.False(await factory.IsHealthyAsync());
        factories[1].Healthy = true;
        factories[0].ThrowOnHealth = true;
        Assert.False(await factory.IsHealthyAsync());
        factories[0].ThrowOnHealth = false;
        Assert.True(await factory.IsHealthyAsync());

        using var canceled = new CancellationTokenSource();
        canceled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => factory.IsHealthyAsync(canceled.Token).AsTask());
        Assert.All(factories, f => Assert.True(f.HealthCalls >= 3));
    }

    [Fact]
    public async Task Factory_OneLaneFailure_CancelsSiblings_AndDisposesCreatedLanes()
    {
        var returned = new[] { new TestChildCarrier(), new TestChildCarrier() };
        var canceled = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var factories = new ITs1CarrierFactory[4];
        for (int i = 0; i < returned.Length; i++)
        {
            TestChildCarrier child = returned[i];
            factories[i] = new TestCarrierFactory((_, _) => ValueTask.FromResult<ITs1CarrierConnection>(child));
        }

        factories[2] = new TestCarrierFactory(async (_, token) =>
        {
            try
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                canceled.TrySetResult(true);
                throw;
            }

            throw new InvalidOperationException("The waiting lane should only end through cancellation.");
        });
        factories[3] = new TestCarrierFactory(async (_, _) =>
        {
            await Task.Yield();
            throw new Ts1CarrierConnectException(
                Ts1CarrierConnectFailure.AuthenticationFailed, "Injected lane authentication failure.");
        });

        var factory = new BondCarrierFactory(factories, new BondCarrierOptions { LaneCount = 4 });
        Ts1CarrierConnectException failure = await Assert.ThrowsAsync<Ts1CarrierConnectException>(
            async () => await factory.ConnectAsync(new Ts1CarrierConnectContext(2, 1)));
        Assert.Equal(Ts1CarrierConnectFailure.AuthenticationFailed, failure.Failure);
        Assert.True(failure.IsFatal);
        await canceled.Task.WaitAsync(TestWait.Timeout);
        await TestWait.UntilAsync(() => returned.All(c => c.DisposeCalls == 1), "all created lane children disposed");
        Assert.All(factories.Cast<TestCarrierFactory>(), f => Assert.Equal(1, f.ConnectCalls));
    }

    [Fact]
    public async Task Factory_OuterCancellation_CancelsAndDisposesPartialLanes()
    {
        var successful = new TestChildCarrier();
        var started = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var factories = new ITs1CarrierFactory[]
        {
            new TestCarrierFactory((_, _) => ValueTask.FromResult<ITs1CarrierConnection>(successful)),
            new TestCarrierFactory(async (_, token) =>
            {
                started.TrySetResult(true);
                await gate.Task.WaitAsync(token).ConfigureAwait(false);
                throw new InvalidOperationException("The gate never opened.");
            }),
        };
        var factory = new BondCarrierFactory(factories, new BondCarrierOptions { LaneCount = 2 });
        using var cancellation = new CancellationTokenSource();
        Task<ITs1CarrierConnection> connect = factory.ConnectAsync(new Ts1CarrierConnectContext(9, 1), cancellation.Token).AsTask();
        await started.Task.WaitAsync(TestWait.Timeout);
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => connect);
        await TestWait.UntilAsync(() => successful.DisposeCalls == 1, "successful partial lane disposed after cancellation");
    }
}
