using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using TsubasaSharp.FakeTcp;
using TsubasaSharp.Transport;
using Xunit;

namespace TsubasaSharp.DatagramCarrier.Tests;

public sealed class FakeTcpDatagramCarrierTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Properties_ComeFromWireFamily_AndCarrierImplementsTransportContract(bool ipv6)
    {
        TestCarrierWire wire = new()
        {
            AddressFamily = ipv6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork,
            LocalEndPoint = new IPEndPoint(ipv6 ? IPAddress.IPv6Loopback : IPAddress.Loopback, 1234),
            RemoteEndPoint = new IPEndPoint(ipv6 ? IPAddress.IPv6Loopback : IPAddress.Loopback, 4321),
        };
        FakeTcpDatagramCarrier carrier = new(wire);
        ITransportDatagramCarrier asInterface = carrier;
        Assert.Same(carrier, asInterface);
        Assert.Equal(ipv6 ? "faketcp-ipv6" : "faketcp-ipv4", carrier.Name);
        Assert.Equal(wire.AddressFamily, carrier.AddressFamily);
        Assert.Equal(wire.LocalEndPoint, carrier.LocalEndPoint);
        Assert.Equal(wire.RemoteEndPoint, carrier.RemoteEndPoint);
        Assert.True(carrier.IsOpen);
        await carrier.DisposeAsync();
        Assert.False(carrier.IsOpen);
    }

    [Fact]
    public async Task DatagramReceived_BuffersUntilSubscriber_ThenDeliversInOrderWithStableOwnedMemory()
    {
        TestCarrierWire wire = new();
        wire.Push(new byte[] { 1, 2, 3 });
        wire.Push(new byte[] { 4, 5, 6 });
        FakeTcpDatagramCarrier carrier = new(wire);
        await Task.Delay(60);
        List<ReadOnlyMemory<byte>> received = new();
        TaskCompletionSource<bool> both = new(TaskCreationOptions.RunContinuationsAsynchronously);
        carrier.DatagramReceived += payload =>
        {
            lock (received)
            {
                received.Add(payload);
                if (received.Count == 2) both.TrySetResult(true);
            }
        };
        await both.Task.WaitAsync(Timeout);
        Assert.Equal(new byte[] { 1, 2, 3 }, received[0].ToArray());
        Assert.Equal(new byte[] { 4, 5, 6 }, received[1].ToArray());
        wire.Push(new byte[] { 7 });
        await TestWait.UntilAsync(() => received.Count == 3, "third datagram");
        Assert.Equal(new byte[] { 1, 2, 3 }, received[0].ToArray());
        await carrier.DisposeAsync();
    }

    [Fact]
    public async Task DatagramReceived_CallbacksAreSerializedAndNotReentrant()
    {
        TestCarrierWire wire = new();
        FakeTcpDatagramCarrier carrier = new(wire);
        using ManualResetEventSlim releaseFirst = new(false);
        TaskCompletionSource<bool> firstStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource<bool> secondStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
        int active = 0;
        int maxActive = 0;
        object gate = new();
        carrier.DatagramReceived += payload =>
        {
            lock (gate)
            {
                active++;
                if (active > maxActive) maxActive = active;
            }
            try
            {
                if (payload.Span[0] == 1)
                {
                    firstStarted.TrySetResult(true);
                    Assert.True(releaseFirst.Wait(Timeout));
                }
                else
                {
                    secondStarted.TrySetResult(true);
                }
            }
            finally
            {
                lock (gate) active--;
            }
        };
        wire.Push(new byte[] { 1 });
        wire.Push(new byte[] { 2 });
        await firstStarted.Task.WaitAsync(Timeout);
        await Task.Delay(80);
        Assert.False(secondStarted.Task.IsCompleted);
        releaseFirst.Set();
        await secondStarted.Task.WaitAsync(Timeout);
        Assert.Equal(1, maxActive);
        await carrier.DisposeAsync();
    }

    [Fact]
    public async Task TrySend_UsesInlineWireSend_AndRefusesClosedOrDeferredWires()
    {
        TestCarrierWire wire = new();
        FakeTcpDatagramCarrier carrier = new(wire);
        ISynchronousDatagramCarrier sync = carrier;
        Assert.True(sync.TrySend(new byte[] { 4, 5 }));
        Assert.Equal(new byte[] { 4, 5 }, Assert.Single(wire.Sent));
        wire.SendHandler = async (_, token) => await Task.Delay(1, token);
        Assert.False(sync.TrySend(new byte[] { 6 }));
        Assert.Single(wire.Sent);
        wire.SendHandler = null;
        await carrier.DisposeAsync();
        Assert.False(sync.TrySend(new byte[] { 7 }));
        Assert.Single(wire.Sent);
    }

    [Fact]
    public async Task SendAsync_ForwardsOneDatagramPerCall()
    {
        TestCarrierWire wire = new();
        FakeTcpDatagramCarrier carrier = new(wire);
        await carrier.SendAsync(new byte[] { 9, 8, 7 });
        await carrier.SendAsync(new byte[] { 6 });
        Assert.Equal(2, wire.Sent.Count);
        Assert.Equal(new byte[] { 9, 8, 7 }, wire.Sent[0]);
        Assert.Equal(new byte[] { 6 }, wire.Sent[1]);
        await carrier.DisposeAsync();
    }

    [Fact]
    public async Task SendAsync_SerializesConcurrentCalls()
    {
        TestCarrierWire wire = new();
        TaskCompletionSource<bool> firstEntered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource<bool> release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        object gate = new();
        int calls = 0;
        int active = 0;
        int maxActive = 0;
        wire.SendHandler = async (datagram, cancellationToken) =>
        {
            lock (gate)
            {
                calls++;
                active++;
                if (active > maxActive) maxActive = active;
            }
            try
            {
                if (datagram.Span[0] == 1)
                {
                    firstEntered.TrySetResult(true);
                    await release.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
                }
            }
            finally
            {
                lock (gate) active--;
            }
        };
        FakeTcpDatagramCarrier carrier = new(wire);
        Task first = carrier.SendAsync(new byte[] { 1 }).AsTask();
        await firstEntered.Task.WaitAsync(Timeout);
        Task second = carrier.SendAsync(new byte[] { 2 }).AsTask();
        await Task.Delay(80);
        Assert.Equal(1, Volatile.Read(ref calls));
        Assert.False(second.IsCompleted);
        release.TrySetResult(true);
        await Task.WhenAll(first, second).WaitAsync(Timeout);
        Assert.Equal(2, Volatile.Read(ref calls));
        Assert.Equal(1, Volatile.Read(ref maxActive));
        Assert.Equal(2, wire.Sent.Count);
        await carrier.DisposeAsync();
    }

    [Theory]
    [InlineData(false, 65495, 65496)]
    [InlineData(true, 65475, 65476)]
    public async Task SendAsync_ValidatesEmptyPayloadAndFamilyMaximum(bool ipv6, int maxPayload, int tooLarge)
    {
        TestCarrierWire wire = new()
        {
            AddressFamily = ipv6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork,
            LocalEndPoint = new IPEndPoint(ipv6 ? IPAddress.IPv6Loopback : IPAddress.Loopback, 1111),
            RemoteEndPoint = new IPEndPoint(ipv6 ? IPAddress.IPv6Loopback : IPAddress.Loopback, 2222),
        };
        FakeTcpDatagramCarrier carrier = new(wire);
        await Assert.ThrowsAsync<ArgumentException>(async () => await carrier.SendAsync(ReadOnlyMemory<byte>.Empty));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(async () => await carrier.SendAsync(new byte[tooLarge]));
        byte[] largest = new byte[maxPayload];
        await carrier.SendAsync(largest);
        Assert.Equal(maxPayload, wire.Sent[0].Length);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await carrier.SendAsync(new byte[] { 1 }, new CancellationToken(canceled: true)));
        await carrier.DisposeAsync();
    }

    [Fact]
    public async Task SendAsync_AfterLocalDispose_ThrowsObjectDisposed()
    {
        TestCarrierWire wire = new();
        FakeTcpDatagramCarrier carrier = new(wire);
        await carrier.DisposeAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await carrier.SendAsync(new byte[] { 1 }));
        Assert.Equal(1, wire.CloseCalls);
    }

    [Fact]
    public async Task DisposeAsync_IsIdempotent_FiresClosedOnceWithNull_AndLateSubscribersGetImmediateNotification()
    {
        TestCarrierWire wire = new();
        FakeTcpDatagramCarrier carrier = new(wire);
        int closedCount = 0;
        Exception? closedError = new InvalidOperationException("not called");
        TaskCompletionSource<bool> closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        carrier.Closed += error =>
        {
            Interlocked.Increment(ref closedCount);
            closedError = error;
            closed.TrySetResult(true);
        };
        Task first = carrier.DisposeAsync().AsTask();
        Task second = carrier.DisposeAsync().AsTask();
        await Task.WhenAll(first, second).WaitAsync(Timeout);
        await closed.Task.WaitAsync(Timeout);
        Assert.Equal(1, Volatile.Read(ref closedCount));
        Assert.Null(closedError);
        Assert.False(carrier.IsOpen);
        Assert.Equal(1, wire.CloseCalls);
        int lateCount = 0;
        Exception? lateError = new InvalidOperationException("not called");
        carrier.Closed += error => { lateCount++; lateError = error; };
        Assert.Equal(1, lateCount);
        Assert.Null(lateError);
        await carrier.DisposeAsync();
        Assert.Equal(1, Volatile.Read(ref closedCount));
    }

    [Fact]
    public async Task RemoteCompletion_DeliversBufferedDatagramsThenClosedNull()
    {
        TestCarrierWire wire = new();
        wire.Push(new byte[] { 1 });
        wire.Push(new byte[] { 2 });
        wire.Complete();
        FakeTcpDatagramCarrier carrier = new(wire);
        // Let the receive pump observe both queued datagrams and the wire EOF before any
        // subscriber exists; graceful closure must wait until those early datagrams drain.
        await Task.Delay(TimeSpan.FromMilliseconds(80));
        List<byte> delivered = new();
        TaskCompletionSource<bool> closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        Exception? error = new InvalidOperationException("not called");
        carrier.DatagramReceived += payload => delivered.Add(payload.Span[0]);
        carrier.Closed += ex => { error = ex; closed.TrySetResult(true); };
        carrier.DatagramReceived += _ => { };
        await closed.Task.WaitAsync(Timeout);
        Assert.Null(error);
        Assert.Equal(new byte[] { 1, 2 }, delivered.ToArray());
        Assert.False(carrier.IsOpen);
        Assert.Equal(1, wire.CloseCalls);
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await carrier.SendAsync(new byte[] { 3 }));
    }

    [Fact]
    public async Task SubscriberRemovalAndReattach_DoesNotLoseNextBufferedDatagram()
    {
        TestCarrierWire wire = new();
        FakeTcpDatagramCarrier carrier = new(wire);
        Channel<byte[]> first = Channel.CreateUnbounded<byte[]>();
        Action<ReadOnlyMemory<byte>> firstHandler = payload => first.Writer.TryWrite(payload.ToArray());
        carrier.DatagramReceived += firstHandler;
        wire.Push(new byte[] { 1 });
        byte[] got = await first.Reader.ReadAsync().AsTask().WaitAsync(Timeout);
        Assert.Equal(new byte[] { 1 }, got);
        carrier.DatagramReceived -= firstHandler;
        wire.Push(new byte[] { 2 });
        await Task.Delay(60);
        Channel<byte[]> second = Channel.CreateUnbounded<byte[]>();
        carrier.DatagramReceived += payload => second.Writer.TryWrite(payload.ToArray());
        got = await second.Reader.ReadAsync().AsTask().WaitAsync(Timeout);
        Assert.Equal(new byte[] { 2 }, got);
        await carrier.DisposeAsync();
    }

    [Fact]
    public async Task UnexpectedWireFailure_PropagatesToClosed_AndLateSubscriberReceivesItImmediately()
    {
        InvalidOperationException boom = new("wire failed");
        TestCarrierWire wire = new() { ReceiveError = boom };
        FakeTcpDatagramCarrier carrier = new(wire);
        await carrier.PumpCompletion.WaitAsync(Timeout);
        Assert.False(carrier.IsOpen);
        int count = 0;
        Exception? seen = null;
        carrier.Closed += error => { count++; seen = error; };
        Assert.Equal(1, count);
        Assert.Same(boom, seen);
        carrier.Closed += _ => count++;
        Assert.Equal(2, count);
        Assert.Equal(1, wire.CloseCalls);
        await carrier.DisposeAsync();
        Assert.Equal(2, count);
    }

    [Fact]
    public async Task DatagramCallbackFailure_ClosesOnceWithSameException()
    {
        InvalidOperationException boom = new("subscriber failed");
        TestCarrierWire wire = new();
        FakeTcpDatagramCarrier carrier = new(wire);
        TaskCompletionSource<bool> closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        Exception? seen = null;
        carrier.DatagramReceived += _ => throw boom;
        carrier.Closed += error => { seen = error; closed.TrySetResult(true); };
        wire.Push(new byte[] { 1 });
        await closed.Task.WaitAsync(Timeout);
        Assert.Same(boom, seen);
        Assert.False(carrier.IsOpen);
        Assert.True(carrier.PumpCompletion.IsCompleted);
        await carrier.DisposeAsync();
    }

    [Fact]
    public async Task UsesCap312_IsForwardedToWire_AndDoesNotChangeAfterClosure()
    {
        TestCarrierWire wire = new();
        FakeTcpDatagramCarrier carrier = new(wire, usesCap312: true);
        Assert.Equal(new[] { true }, wire.Cap312Calls.ToArray());
        Assert.True(carrier.UsesCap312);
        carrier.UsesCap312 = false;
        Assert.False(carrier.UsesCap312);
        Assert.Equal(new[] { true, false }, wire.Cap312Calls.ToArray());
        carrier.UsesCap312 = true;
        Assert.Equal(new[] { true, false, true }, wire.Cap312Calls.ToArray());
        await carrier.DisposeAsync();
        int before = wire.Cap312Calls.Count;
        carrier.UsesCap312 = false;
        Assert.True(carrier.UsesCap312);
        Assert.Equal(before, wire.Cap312Calls.Count);
    }

    [Fact]
    public async Task ConnectAsync_ValidatesArgumentsAndPreCancellationBeforeDialing()
    {
        byte[] psk = new byte[32];
        IPEndPoint server = new(IPAddress.Loopback, 12345);
        await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await FakeTcpDatagramCarrier.ConnectAsync(null!, psk));
        await Assert.ThrowsAsync<ArgumentException>(async () =>
            await FakeTcpDatagramCarrier.ConnectAsync(server, ReadOnlyMemory<byte>.Empty));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(async () =>
            await FakeTcpDatagramCarrier.ConnectAsync(new IPEndPoint(IPAddress.Loopback, 0), psk));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(async () =>
            await FakeTcpDatagramCarrier.ConnectAsync(server, psk, new FakeTcpDatagramCarrierOptions { DialTimeout = TimeSpan.Zero }));
        await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await FakeTcpDatagramCarrier.ConnectAsync(server, psk, new FakeTcpDatagramCarrierOptions
            {
                Connection = new DatagramTcpConnectionOptions { TimeProvider = null! },
            }));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await FakeTcpDatagramCarrier.ConnectAsync(server, psk, cancellationToken: new CancellationToken(canceled: true)));
    }
}
