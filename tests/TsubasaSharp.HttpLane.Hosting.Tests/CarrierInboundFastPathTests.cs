using System.Runtime.InteropServices;
using TsubasaSharp.Session;

namespace TsubasaSharp.HttpLane.Hosting.Tests;

public sealed class CarrierInboundFastPathTests
{
    [Fact]
    public void AttachedObserver_ConsumesBorrowedFrameDirectly_AndReentrantOffersStaySerialized()
    {
        byte[] first = [1, 2, 3, 4];
        byte[] second = [9, 8, 7];
        var order = new List<byte[]>();
        var faults = new List<Ts1CarrierClosure>();
        int calls = 0;
        int closed = 0;
        bool nestedReturned = false;
        CarrierInboundDispatcher? dispatcher = null;
        var observer = new Observer(
            packet =>
            {
                if (calls == 0)
                {
                    // The attached fast path forwards the lane's borrowed memory, not a pooled copy.
                    Assert.True(MemoryMarshal.TryGetArray(packet, out ArraySegment<byte> segment));
                    Assert.Same(first, segment.Array);
                    Assert.Equal(0, segment.Offset);
                    Assert.Equal(first.Length, segment.Count);
                    Assert.Equal(first, packet.ToArray());
                    dispatcher!.OfferPacket(second);
                    nestedReturned = true;
                    // A reentrant offer must queue behind this callback, never invoke the observer recursively.
                    Assert.Equal(0, calls);
                }
                else
                {
                    Assert.Equal(1, calls);
                    Assert.Equal(second, packet.ToArray());
                }
                order.Add(packet.ToArray());
                calls++;
            },
            _ => closed++);
        dispatcher = new CarrierInboundDispatcher(4, faults.Add);
        dispatcher.Attach(observer);

        dispatcher.OfferPacket(first);

        Assert.True(nestedReturned);
        Assert.Equal(2, calls);
        Assert.Equal(first, order[0]);
        Assert.Equal(second, order[1]);
        Assert.Empty(faults);
        Assert.Equal(0, closed);
        dispatcher.Close(new Ts1CarrierClosure(Ts1CarrierCloseReason.PeerClose), dropPending: false);
        Assert.Equal(1, closed);
    }

    [Fact]
    public void DirectObserverThrow_FaultsClosesOnce_AndDropsFurtherOffers()
    {
        var faults = new List<Ts1CarrierClosure>();
        int calls = 0;
        int closed = 0;
        var observer = new Observer(
            _ =>
            {
                calls++;
                throw new InvalidOperationException("synthetic observer failure");
            },
            _ => closed++);
        var dispatcher = new CarrierInboundDispatcher(4, faults.Add);
        dispatcher.Attach(observer);

        dispatcher.OfferPacket(new byte[] { 1, 2, 3 });
        dispatcher.OfferPacket(new byte[] { 4, 5, 6 });
        dispatcher.Close(new Ts1CarrierClosure(Ts1CarrierCloseReason.PeerClose), dropPending: false);

        Assert.Equal(1, calls);
        Assert.Equal(1, closed);
        Ts1CarrierClosure fault = Assert.Single(faults);
        Assert.Equal(Ts1CarrierCloseReason.ProtocolError, fault.Reason);
        Assert.Contains("observer threw", fault.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public void PreAttachOffer_CopiesOutOfTheBorrowedBuffer_ThenAttachDrainsIt()
    {
        byte[] borrowed = [7, 8, 9];
        byte[]? received = null;
        int closed = 0;
        var dispatcher = new CarrierInboundDispatcher(4, static _ => { });
        dispatcher.OfferPacket(borrowed);
        borrowed[0] = 99;
        dispatcher.Attach(new Observer(packet => received = packet.ToArray(), _ => closed++));

        Assert.Equal(new byte[] { 7, 8, 9 }, received);
        Assert.Equal(0, closed);
    }

    private sealed class Observer(Action<ReadOnlyMemory<byte>> onPacket, Action<Ts1CarrierClosure> onClosed) : ITs1CarrierObserver
    {
        public void OnPacket(ReadOnlyMemory<byte> packet) => onPacket(packet);
        public void OnClosed(Ts1CarrierClosure closure) => onClosed(closure);
    }
}
