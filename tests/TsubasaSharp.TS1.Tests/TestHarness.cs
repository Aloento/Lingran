using TsubasaSharp.TS1;
using TsubasaSharp.TS1.Wire;
using Xunit;

namespace TsubasaSharp.TS1.Tests;

internal sealed class TestClock : ITs1Clock
{
    public long NowMs { get; set; } = 1_000_000;
    public void Advance(long ms) => NowMs += ms;
}

internal sealed class LoopbackCarrier : ITs1Carrier
{
    public LoopbackCarrier(int mps) => Mps = mps;

    public int Mps { get; }
    public int Allowance { get; set; } = int.MaxValue;
    public LoopbackCarrier? Peer { get; set; }
    public Queue<byte[]> Inbox { get; } = new();
    public List<byte[]> Sent { get; } = new();
    public bool Closed { get; set; }
    public bool BlockWait { get; set; }

    public int GetTxAllowanceBytes() => Allowance;

    public ValueTask<Ts1CarrierSendResult> SendPacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        if (Closed)
        {
            return ValueTask.FromResult(Ts1CarrierSendResult.Closed);
        }

        if (packet.Length > Allowance)
        {
            throw new InvalidOperationException("Test sent a packet exceeding the carrier allowance.");
        }

        byte[] copy = packet.ToArray();
        Sent.Add(copy);
        Peer?.Inbox.Enqueue(copy);
        return ValueTask.FromResult(Ts1CarrierSendResult.Accepted);
    }

    public ValueTask WaitForTxAllowanceAsync(CancellationToken cancellationToken = default)
    {
        if (BlockWait)
        {
            return ValueTask.FromCanceled(new CancellationToken(true));
        }

        return ValueTask.CompletedTask;
    }

    public int DeliverTo(FabricSession session, int maxPackets = int.MaxValue, Func<int, bool>? drop = null)
    {
        int delivered = 0;
        while (Inbox.Count > 0 && delivered < maxPackets)
        {
            byte[] packet = Inbox.Dequeue();
            if (drop is not null && drop(delivered))
            {
                continue;
            }

            session.OnPacketReceived(packet);
            delivered++;
        }

        return delivered;
    }

    public void ClearInbox() => Inbox.Clear();
}

internal sealed class Harness
{
    public const int DefaultMps = 256;
    public static readonly FlowReceiveParameters ReliableRx = new(512, 8, 64, 4, 0, 0);
    public static readonly FlowReceiveParameters UnreliableRx = new(0, 0, 0, 0, 2048, 500);

    public Harness(int mps = DefaultMps, Func<Ts1SessionOptions, Ts1SessionOptions>? configure = null,
        FlowReceiveParameters? reliableRx = null, FlowReceiveParameters? unreliableRx = null)
    {
        Mps = mps;
        Clock = new TestClock();
        CarrierA = new LoopbackCarrier(mps);
        CarrierB = new LoopbackCarrier(mps);
        CarrierA.Peer = CarrierB;
        CarrierB.Peer = CarrierA;

        Ts1SessionOptions a = new Ts1SessionOptions
        {
            IsInitiator = true,
            ReliableReceiveParameters = reliableRx ?? ReliableRx,
            UnreliableReceiveParameters = unreliableRx ?? UnreliableRx,
        };
        Ts1SessionOptions b = a with { IsInitiator = false };
        if (configure is not null)
        {
            a = configure(a);
            b = configure(b);
        }

        A = new FabricSession(CarrierA, a, Clock);
        B = new FabricSession(CarrierB, b, Clock);
    }

    public int Mps { get; }
    public TestClock Clock { get; }
    public LoopbackCarrier CarrierA { get; }
    public LoopbackCarrier CarrierB { get; }
    public FabricSession A { get; }
    public FabricSession B { get; }

    public async Task PumpAsync(int rounds = 2)
    {
        for (int i = 0; i < rounds; i++)
        {
            await A.PumpAsync();
            CarrierB.DeliverTo(B);
            await B.PumpAsync();
            CarrierA.DeliverTo(A);
        }
    }

    public async Task<(ReliableBytesFlow Local, ReliableBytesFlow Remote)> OpenReliableBytesAsync(uint? flowId = null, FlowReceiveParameters? rx = null)
    {
        uint id = flowId ?? 0;
        ReliableBytesFlow local = A.OpenReliableBytes(flowId: id, receiveParameters: rx);
        await PumpAsync();
        if (!B.PendingAcceptFlowIds.Contains(id))
        {
            throw new InvalidOperationException("Responder did not observe the OPEN.");
        }

        Flow remote = B.AcceptFlow(id, rx);
        await PumpAsync();
        return (local, Assert.IsType<ReliableBytesFlow>(remote));
    }

    public async Task<(ReliableIpPacketsFlow Local, ReliableIpPacketsFlow Remote)> OpenReliableIpAsync(uint? flowId = null)
    {
        uint id = flowId ?? 0;
        ReliableIpPacketsFlow local = A.OpenReliableIpPackets(flowId: id);
        await PumpAsync();
        Flow remote = B.AcceptFlow(id);
        await PumpAsync();
        return (local, Assert.IsType<ReliableIpPacketsFlow>(remote));
    }

    public async Task<(UnreliableMessageFlow Local, UnreliableMessageFlow Remote)> OpenUnreliableAsync(uint? flowId = null, bool accept = true)
    {
        uint id = flowId ?? 0;
        UnreliableMessageFlow local = A.OpenUnreliableMessages(flowId: id);
        await PumpAsync();
        Flow remote = accept ? B.AcceptFlow(id) : throw new InvalidOperationException();
        await PumpAsync();
        return (local, Assert.IsType<UnreliableMessageFlow>(remote));
    }
}
