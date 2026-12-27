using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using TsubasaSharp.FakeTcp;
using Xunit;

namespace TsubasaSharp.DatagramCarrier.Tests;

public sealed class FakeTcpDatagramCarrierListenerTests
{

    private sealed class SinkListenerWire : IFakeTcpListenerWire
    {
        private readonly TestListenerWire _inner = new();
        private Action<DatagramTcpDatagram>? _sink;

        public AddressFamily AddressFamily => _inner.AddressFamily;
        public IPEndPoint LocalEndPoint => _inner.LocalEndPoint;
        public int Port => _inner.Port;
        public int PeerCount => _inner.PeerCount;
        public ValueTask<DatagramTcpDatagram?> ReceiveAsync(CancellationToken cancellationToken) => _inner.ReceiveAsync(cancellationToken);
        public bool Send(IPEndPoint remote, ReadOnlyMemory<byte> datagram) => _inner.Send(remote, datagram);
        public bool SetUsesCap312(IPEndPoint remote, bool value) => _inner.SetUsesCap312(remote, value);
        public bool ClosePeer(IPEndPoint remote) => _inner.ClosePeer(remote);
        public bool IsPeerEstablished(IPEndPoint remote) => _inner.IsPeerEstablished(remote);
        public void Close() => _inner.Close();

        public bool TryInstallDatagramSink(Action<DatagramTcpDatagram> sink, Action<Exception?> closed)
        {
            _sink = sink;
            return true;
        }

        public void Push(IPEndPoint remote, ReadOnlySpan<byte> payload, bool push = true)
        {
            DatagramTcpDatagram datagram = remote.AddressFamily == AddressFamily.InterNetworkV6
                ? new DatagramTcpDatagram(new Ipv6EndPoint(Ipv6Address.FromIPAddress(remote.Address), (ushort)remote.Port), payload.ToArray(), push)
                : new DatagramTcpDatagram(new Ipv4EndPoint(Ipv4Address.FromIPAddress(remote.Address), (ushort)remote.Port), payload.ToArray(), push);
            if (_sink is null)
                _inner.Push(remote, payload, push);
            else
                _sink(datagram);
        }
    }

    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);
    private static readonly IPEndPoint RemoteA = new(IPAddress.Loopback, 51001);
    private static readonly IPEndPoint RemoteB = new(IPAddress.Loopback, 51002);

    private static ChannelReader<byte[]> Subscribe(FakeTcpDatagramCarrier carrier)
    {
        Channel<byte[]> channel = Channel.CreateUnbounded<byte[]>();
        carrier.DatagramReceived += payload => channel.Writer.TryWrite(payload.ToArray());
        return channel.Reader;
    }

    private static async Task<byte[]> ReadAsync(ChannelReader<byte[]> reader)
    {
        return await reader.ReadAsync().AsTask().WaitAsync(Timeout);
    }

    [Fact]
    public async Task Pump_DemuxesByRemoteEndpoint_AndAcceptReturnsOneCarrierPerFlow()
    {
        TestListenerWire wire = new();
        await using FakeTcpDatagramCarrierListener listener = FakeTcpDatagramCarrierListener.CreateForTest(wire);
        wire.Push(RemoteA, new byte[] { 1, 1 });
        wire.Push(RemoteB, new byte[] { 2, 2 });
        wire.Push(RemoteA, new byte[] { 3, 3 });
        FakeTcpDatagramCarrier a = await listener.AcceptAsync().AsTask().WaitAsync(Timeout);
        Assert.Equal("faketcp-ipv4", a.Name);
        Assert.Equal(RemoteA, a.RemoteEndPoint);
        Assert.Equal(wire.LocalEndPoint, a.LocalEndPoint);
        Assert.Equal(AddressFamily.InterNetwork, a.AddressFamily);
        ChannelReader<byte[]> readerA = Subscribe(a);
        Assert.Equal(new byte[] { 1, 1 }, await ReadAsync(readerA));
        Assert.Equal(new byte[] { 3, 3 }, await ReadAsync(readerA));
        FakeTcpDatagramCarrier b = await listener.AcceptAsync().AsTask().WaitAsync(Timeout);
        Assert.Equal(RemoteB, b.RemoteEndPoint);
        ChannelReader<byte[]> readerB = Subscribe(b);
        Assert.Equal(new byte[] { 2, 2 }, await ReadAsync(readerB));
        await TestWait.UntilAsync(() => listener.ActiveFlows == 2, "two active flows");
        Assert.Equal(wire.Port, listener.Port);
        Assert.Equal(wire.LocalEndPoint, listener.LocalEndPoint);
        Assert.Equal(wire.PeerCount, listener.PeerCount);
        await a.DisposeAsync();
        await b.DisposeAsync();
        await TestWait.UntilAsync(() => listener.ActiveFlows == 0, "flows detached");
    }

    [Fact]
    public async Task Accept_FirstDatagramWaitsForCarrierSubscriber()
    {
        TestListenerWire wire = new();
        await using FakeTcpDatagramCarrierListener listener = FakeTcpDatagramCarrierListener.CreateForTest(wire);
        wire.Push(RemoteA, new byte[] { 7, 8, 9 });
        FakeTcpDatagramCarrier carrier = await listener.AcceptAsync().AsTask().WaitAsync(Timeout);
        await Task.Delay(60);
        ChannelReader<byte[]> reader = Subscribe(carrier);
        Assert.Equal(new byte[] { 7, 8, 9 }, await ReadAsync(reader));
        await carrier.DisposeAsync();
    }

    [Fact]
    public async Task IPv6Flow_IsNamedAndPropagatedFromWire()
    {
        IPEndPoint remote = new(IPAddress.IPv6Loopback, 52001);
        TestListenerWire wire = new()
        {
            AddressFamily = AddressFamily.InterNetworkV6,
            LocalEndPoint = new IPEndPoint(IPAddress.IPv6Loopback, 43001),
        };
        await using FakeTcpDatagramCarrierListener listener = FakeTcpDatagramCarrierListener.CreateForTest(wire);
        wire.Push(remote, new byte[] { 6, 6 });
        FakeTcpDatagramCarrier carrier = await listener.AcceptAsync().AsTask().WaitAsync(Timeout);
        Assert.Equal("faketcp-ipv6", carrier.Name);
        Assert.Equal(AddressFamily.InterNetworkV6, carrier.AddressFamily);
        Assert.Equal(AddressFamily.InterNetworkV6, listener.AddressFamily);
        Assert.Equal(remote, carrier.RemoteEndPoint);
        Assert.Equal(new byte[] { 6, 6 }, await ReadAsync(Subscribe(carrier)));
        await carrier.DisposeAsync();
    }

    [Fact]
    public async Task QueueOverflow_DropsNewestAndCountsIt()
    {
        TestListenerWire wire = new();
        await using FakeTcpDatagramCarrierListener listener = FakeTcpDatagramCarrierListener.CreateForTest(wire, flowQueueCapacity: 2);
        wire.Push(RemoteA, new byte[] { 1 });
        wire.Push(RemoteA, new byte[] { 2 });
        wire.Push(RemoteA, new byte[] { 3 });
        await TestWait.UntilAsync(() => listener.DroppedDatagrams == 1, "one dropped datagram");
        FakeTcpDatagramCarrier carrier = await listener.AcceptAsync().AsTask().WaitAsync(Timeout);
        ChannelReader<byte[]> reader = Subscribe(carrier);
        Assert.Equal(new byte[] { 1 }, await ReadAsync(reader));
        Assert.Equal(new byte[] { 2 }, await ReadAsync(reader));
        await Task.Delay(60);
        Assert.False(reader.TryRead(out _));
        Assert.Equal(1, listener.DroppedDatagrams);
        Assert.Equal(2, listener.FlowQueueCapacity);
        await carrier.DisposeAsync();
    }

    [Fact]
    public async Task InitialCap312_IsAppliedWhenCarrierIsCreated_AndSetterUsesRemoteEndpoint()
    {
        TestListenerWire wire = new();
        await using FakeTcpDatagramCarrierListener listener = FakeTcpDatagramCarrierListener.CreateForTest(wire, usesCap312: true);
        wire.Push(RemoteA, new byte[] { 1 });
        FakeTcpDatagramCarrier carrier = await listener.AcceptAsync().AsTask().WaitAsync(Timeout);
        Assert.True(carrier.UsesCap312);
        Assert.Contains(wire.Cap312Calls, call => call.Remote.Equals(RemoteA) && call.Value);
        carrier.UsesCap312 = false;
        Assert.False(carrier.UsesCap312);
        Assert.Contains(wire.Cap312Calls, call => call.Remote.Equals(RemoteA) && !call.Value);
        await carrier.DisposeAsync();
    }

    [Fact]
    public async Task CarrierDispose_DetachesOnlyItsFlow_SendsToItUseClosePeer_AndOtherFlowRemainsUsable()
    {
        TestListenerWire wire = new();
        await using FakeTcpDatagramCarrierListener listener = FakeTcpDatagramCarrierListener.CreateForTest(wire);
        wire.Push(RemoteA, new byte[] { 1 });
        wire.Push(RemoteB, new byte[] { 2 });
        FakeTcpDatagramCarrier a = await listener.AcceptAsync().AsTask().WaitAsync(Timeout);
        FakeTcpDatagramCarrier b = await listener.AcceptAsync().AsTask().WaitAsync(Timeout);
        Assert.Equal(new byte[] { 1 }, await ReadAsync(Subscribe(a)));
        Assert.Equal(new byte[] { 2 }, await ReadAsync(Subscribe(b)));
        TaskCompletionSource<bool> closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        Exception? error = new InvalidOperationException("not called");
        a.Closed += ex => { error = ex; closed.TrySetResult(true); };
        await a.SendAsync(new byte[] { 9, 9 });
        Assert.Equal(RemoteA, wire.Sent[^1].RemoteEndPoint);
        Assert.Equal(new byte[] { 9, 9 }, wire.Sent[^1].Payload);
        await a.DisposeAsync();
        await closed.Task.WaitAsync(Timeout);
        Assert.Null(error);
        Assert.False(a.IsOpen);
        Assert.Contains(wire.ClosedPeers, peer => peer.Equals(RemoteA));
        Assert.DoesNotContain(wire.ClosedPeers, peer => peer.Equals(RemoteB));
        Assert.True(b.IsOpen);
        await TestWait.UntilAsync(() => listener.ActiveFlows == 1, "one remaining flow");
        // Subscribe before pushing so a fast listener pump cannot deliver to only the
        // earlier reader and race ahead of the newly installed handler.
        ChannelReader<byte[]> readerB = Subscribe(b);
        wire.Push(RemoteB, new byte[] { 3 });
        Assert.Equal(new byte[] { 3 }, await ReadAsync(readerB));
        await b.DisposeAsync();
        await TestWait.UntilAsync(() => listener.ActiveFlows == 0, "all flows removed");
    }

    [Fact]
    public async Task ListenerDispose_AbortsActiveAndQueuedFlows_WithNull_AndRejectsFutureAccepts()
    {
        TestListenerWire wire = new();
        FakeTcpDatagramCarrierListener listener = FakeTcpDatagramCarrierListener.CreateForTest(wire);
        wire.Push(RemoteA, new byte[] { 1 });
        wire.Push(RemoteB, new byte[] { 2 });
        FakeTcpDatagramCarrier a = await listener.AcceptAsync().AsTask().WaitAsync(Timeout);
        Assert.Equal(new byte[] { 1 }, await ReadAsync(Subscribe(a)));
        TaskCompletionSource<bool> closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        Exception? error = new InvalidOperationException("not called");
        a.Closed += ex => { error = ex; closed.TrySetResult(true); };
        await listener.DisposeAsync();
        await closed.Task.WaitAsync(Timeout);
        Assert.Null(error);
        Assert.False(a.IsOpen);
        Assert.False(listener.IsOpen);
        Assert.Equal(0, listener.ActiveFlows);
        Assert.Equal(1, wire.CloseCalls);
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await listener.AcceptAsync());
        await listener.DisposeAsync();
        Assert.Equal(1, wire.CloseCalls);
        await a.DisposeAsync();
    }

    [Fact]
    public async Task ListenerReceiveFailure_ClosesActiveCarrierWithFault_AndFutureAcceptThrowsIOException()
    {
        InvalidOperationException boom = new("listener wire failed");
        TestListenerWire wire = new();
        FakeTcpDatagramCarrierListener listener = FakeTcpDatagramCarrierListener.CreateForTest(wire);
        wire.Push(RemoteA, new byte[] { 1 });
        FakeTcpDatagramCarrier carrier = await listener.AcceptAsync().AsTask().WaitAsync(Timeout);
        Assert.Equal(new byte[] { 1 }, await ReadAsync(Subscribe(carrier)));
        TaskCompletionSource<bool> closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        Exception? seen = null;
        carrier.Closed += ex => { seen = ex; closed.TrySetResult(true); };
        wire.Fail(boom);
        await closed.Task.WaitAsync(Timeout);
        Assert.IsType<IOException>(seen);
        Assert.Same(boom, seen!.InnerException);
        Assert.False(carrier.IsOpen);
        await TestWait.UntilAsync(() => !listener.IsOpen, "listener closed after wire failure");
        IOException acceptError = await Assert.ThrowsAsync<IOException>(async () => await listener.AcceptAsync());
        Assert.Same(boom, acceptError.InnerException);
        await listener.DisposeAsync();
        await carrier.DisposeAsync();
    }

    [Fact]
    public async Task AcceptCancellation_OnlyCancelsThatWait_ListenerStillWorks()
    {
        TestListenerWire wire = new();
        await using FakeTcpDatagramCarrierListener listener = FakeTcpDatagramCarrierListener.CreateForTest(wire);
        using CancellationTokenSource cts = new();
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await listener.AcceptAsync(cts.Token));
        Assert.True(listener.IsOpen);
        wire.Push(RemoteA, new byte[] { 4 });
        FakeTcpDatagramCarrier carrier = await listener.AcceptAsync().AsTask().WaitAsync(Timeout);
        Assert.Equal(new byte[] { 4 }, await ReadAsync(Subscribe(carrier)));
        await carrier.DisposeAsync();
    }

    [Fact]
    public async Task AfterCarrierDispose_NewDatagramFromSamePeerCreatesFreshFlow()
    {
        TestListenerWire wire = new();
        await using FakeTcpDatagramCarrierListener listener = FakeTcpDatagramCarrierListener.CreateForTest(wire);
        wire.Push(RemoteA, new byte[] { 1 });
        FakeTcpDatagramCarrier first = await listener.AcceptAsync().AsTask().WaitAsync(Timeout);
        Assert.Equal(new byte[] { 1 }, await ReadAsync(Subscribe(first)));
        await first.DisposeAsync();
        await TestWait.UntilAsync(() => listener.ActiveFlows == 0, "first flow detached");
        wire.Push(RemoteA, new byte[] { 2 });
        FakeTcpDatagramCarrier second = await listener.AcceptAsync().AsTask().WaitAsync(Timeout);
        Assert.NotSame(first, second);
        Assert.Equal(new byte[] { 2 }, await ReadAsync(Subscribe(second)));
        await second.DisposeAsync();
    }

    [Fact]
    public void Bind_ValidatesFlowQueueCapacityAndConflictingSynGateBeforeOpeningRawSocket()
    {
        byte[] psk = new byte[32];
        FakeTcpSynGate gate1 = new(psk);
        FakeTcpSynGate gate2 = new(psk);
        Assert.Throws<ArgumentNullException>(() => FakeTcpDatagramCarrierListener.Bind(12345, 1, null!));
        Assert.Throws<ArgumentOutOfRangeException>(() => FakeTcpDatagramCarrierListener.Bind(
            12345, 1, gate1, new FakeTcpDatagramCarrierListenerOptions { FlowQueueCapacity = 0 }));
        Assert.Throws<ArgumentException>(() => FakeTcpDatagramCarrierListener.Bind(
            12345,
            1,
            gate1,
            new FakeTcpDatagramCarrierListenerOptions
            {
                Listener = new DatagramTcpListenerOptions { SynGate = gate2 },
            },
            IPAddress.Loopback));
    }

    [Fact]
    public async Task PeerClosed_AbortsActiveFlowWithIOException_AndRemovesIt()
    {
        TestListenerWire wire = new();
        await using FakeTcpDatagramCarrierListener listener = FakeTcpDatagramCarrierListener.CreateForTest(wire);
        wire.Push(RemoteA, new byte[] { 1 });
        FakeTcpDatagramCarrier carrier = await listener.AcceptAsync().AsTask().WaitAsync(Timeout);
        Assert.Equal(new byte[] { 1 }, await ReadAsync(Subscribe(carrier)));
        TaskCompletionSource<bool> closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        Exception? seen = null;
        carrier.Closed += ex => { seen = ex; closed.TrySetResult(true); };
        Assert.Equal(1, listener.ActiveFlows);
        listener.NotifyPeerClosed(RemoteA);
        await closed.Task.WaitAsync(Timeout);
        Assert.IsType<IOException>(seen);
        Assert.IsType<IOException>(seen!.InnerException);
        Assert.False(carrier.IsOpen);
        Assert.Equal(0, listener.ActiveFlows);
        Assert.DoesNotContain(wire.ClosedPeers, peer => peer.Equals(RemoteA));
        await carrier.DisposeAsync();
    }

    [Fact]
    public async Task DatagramAfterPeerGone_IsDroppedInsteadOfCreatingGhostFlow()
    {
        TestListenerWire wire = new() { IsPeerEstablishedHandler = _ => false };
        await using FakeTcpDatagramCarrierListener listener = FakeTcpDatagramCarrierListener.CreateForTest(wire);
        wire.Push(RemoteA, new byte[] { 1 });
        await TestWait.UntilAsync(() => listener.DroppedDatagrams == 1, "stale datagram drop");
        Assert.Equal(0, listener.ActiveFlows);
        using CancellationTokenSource cts = new(TimeSpan.FromMilliseconds(80));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => await listener.AcceptAsync(cts.Token));
        Assert.Equal(0, listener.ActiveFlows);
    }

    [Fact]
    public async Task ServerSendFailure_FaultsFlowAndCarrierClosedGetsIOException()
    {
        TestListenerWire wire = new() { SendResult = false };
        await using FakeTcpDatagramCarrierListener listener = FakeTcpDatagramCarrierListener.CreateForTest(wire);
        wire.Push(RemoteA, new byte[] { 1 });
        FakeTcpDatagramCarrier carrier = await listener.AcceptAsync().AsTask().WaitAsync(Timeout);
        TaskCompletionSource<bool> closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        Exception? seen = null;
        carrier.Closed += ex => { seen = ex; closed.TrySetResult(true); };
        await Assert.ThrowsAsync<IOException>(async () => await carrier.SendAsync(new byte[] { 2 }));
        await closed.Task.WaitAsync(Timeout);
        Assert.IsType<IOException>(seen);
        Assert.False(carrier.IsOpen);
        await carrier.DisposeAsync();
    }

    [Fact]
    public async Task DirectSinkWire_DeliversWithoutListenerPump_AndAcceptsFlow()
    {
        SinkListenerWire wire = new();
        FakeTcpDatagramCarrierListener listener = FakeTcpDatagramCarrierListener.CreateForTest(wire);
        wire.Push(RemoteA, new byte[] { 1, 1 });
        FakeTcpDatagramCarrier carrier = await listener.AcceptAsync().AsTask().WaitAsync(Timeout);
        ChannelReader<byte[]> reader = Subscribe(carrier);
        Assert.Equal(new byte[] { 1, 1 }, await ReadAsync(reader));
        wire.Push(RemoteA, new byte[] { 2, 2 });
        Assert.Equal(new byte[] { 2, 2 }, await ReadAsync(reader));
        Assert.False(listener.PumpCompletion.IsCompleted);
        await carrier.DisposeAsync();
        await listener.DisposeAsync();
        Assert.True(listener.PumpCompletion.IsCompleted);
    }

    [Fact]
    public async Task DirectSinkWire_InlineCarrier_DeliversBufferedAndNewPayloadsOnTheCallingThread()
    {
        SinkListenerWire wire = new();
        FakeTcpDatagramCarrierListener listener = FakeTcpDatagramCarrierListener.CreateForTest(wire);
        wire.Push(RemoteA, new byte[] { 1 });
        wire.Push(RemoteA, new byte[] { 2 });
        FakeTcpDatagramCarrier carrier = await listener.AcceptAsync().AsTask().WaitAsync(Timeout);
        List<byte[]> received = new();
        int callbackThread = 0;
        int subscribeThread = Environment.CurrentManagedThreadId;
        carrier.DatagramReceived += payload =>
        {
            callbackThread = Environment.CurrentManagedThreadId;
            received.Add(payload.ToArray());
        };
        Assert.Equal(subscribeThread, callbackThread);
        Assert.Equal(2, received.Count);
        Assert.Equal(new byte[] { 1 }, received[0]);
        Assert.Equal(new byte[] { 2 }, received[1]);

        int pushedOn = 0;
        int deliveredOn = 0;
        int countAfterPush = 0;
        Thread pusher = new(() =>
        {
            pushedOn = Environment.CurrentManagedThreadId;
            wire.Push(RemoteA, new byte[] { 3 });
            countAfterPush = received.Count;
            deliveredOn = callbackThread;
        });
        pusher.Start();
        Assert.True(pusher.Join(Timeout));
        Assert.Equal(pushedOn, deliveredOn);
        Assert.Equal(3, countAfterPush);
        Assert.Equal(new byte[] { 3 }, received[2]);
        await carrier.DisposeAsync();
        await listener.DisposeAsync();
    }

}
