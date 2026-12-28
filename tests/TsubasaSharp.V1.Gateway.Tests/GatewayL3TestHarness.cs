using System.Net;
using System.Net.Sockets;
using TsubasaSharp.TS1;
using TsubasaSharp.TS1.Wire;
using Xunit;

namespace TsubasaSharp.V1.Gateway.Tests;

internal sealed class GatewayTestClock : ITs1Clock
{
    public long NowMs { get; set; } = 1_000_000;
    public void Advance(long ms) => NowMs += ms;
}

internal sealed class GatewayLoopbackCarrier : ITs1Carrier
{
    public GatewayLoopbackCarrier(int mps) => Mps = mps;
    public int Mps { get; }
    public int Allowance { get; set; } = int.MaxValue;
    public GatewayLoopbackCarrier? Peer { get; set; }
    public Queue<byte[]> Inbox { get; } = new();
    public List<byte[]> Sent { get; } = [];
    public bool Closed { get; set; }

    public int GetTxAllowanceBytes() => Allowance;

    public ValueTask<Ts1CarrierSendResult> SendPacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        if (Closed) return ValueTask.FromResult(Ts1CarrierSendResult.Closed);
        if (packet.Length > Allowance) throw new InvalidOperationException("Test carrier allowance exceeded.");
        byte[] copy = packet.ToArray();
        Sent.Add(copy);
        Peer?.Inbox.Enqueue(copy);
        return ValueTask.FromResult(Ts1CarrierSendResult.Accepted);
    }

    public ValueTask WaitForTxAllowanceAsync(CancellationToken cancellationToken = default) => ValueTask.CompletedTask;

    public int DeliverTo(FabricSession session, int maxPackets = int.MaxValue)
    {
        int delivered = 0;
        while (Inbox.Count > 0 && delivered < maxPackets)
        {
            session.OnPacketReceived(Inbox.Dequeue());
            delivered++;
        }
        return delivered;
    }
}

internal sealed class Ts1TestPair
{
    public static readonly FlowReceiveParameters ReliableRx = new(65536, 64, 1280, 8, 0, 0);
    public static readonly FlowReceiveParameters UnreliableRx = new(0, 0, 0, 0, 2048, 500);

    public Ts1TestPair(int mps = 1500, FlowReceiveParameters? reliableRx = null)
    {
        Mps = mps;
        Clock = new GatewayTestClock();
        CarrierA = new GatewayLoopbackCarrier(mps);
        CarrierB = new GatewayLoopbackCarrier(mps);
        CarrierA.Peer = CarrierB;
        CarrierB.Peer = CarrierA;
        Ts1SessionOptions a = new()
        {
            IsInitiator = true,
            ReliableReceiveParameters = reliableRx ?? ReliableRx,
            UnreliableReceiveParameters = UnreliableRx,
        };
        Ts1SessionOptions b = a with { IsInitiator = false };
        A = new FabricSession(CarrierA, a, Clock);
        B = new FabricSession(CarrierB, b, Clock);
    }

    public int Mps { get; }
    public GatewayTestClock Clock { get; }
    public GatewayLoopbackCarrier CarrierA { get; }
    public GatewayLoopbackCarrier CarrierB { get; }
    public FabricSession A { get; }
    public FabricSession B { get; }

    /// <summary>Synthetic two-session transport: all bytes stay inside this object; no socket exists.</summary>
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
}

internal sealed class GatewayTestPolicy : IGatewayL3Policy
{
    public bool AllowIpv4 { get; set; } = true;
    public bool AllowIpv6 { get; set; } = true;
    public bool AllowDestination { get; set; } = true;
    public bool AllowClient { get; set; } = true;

    public bool IsAddressFamilyEnabled(AddressFamily family) => family switch
    {
        AddressFamily.InterNetwork => AllowIpv4,
        AddressFamily.InterNetworkV6 => AllowIpv6,
        _ => false,
    };

    public bool IsDestinationAllowed(IPAddress destination, GatewayIpProtocol protocol) => AllowDestination;
    public bool IsClientAddressAllowed(IPAddress address) => AllowClient;
}

internal sealed class RecordingL3Sink : IGatewayL3PacketSink
{
    public List<byte[]> Packets { get; } = [];
    public int Calls { get; private set; }
    public Exception? ThrowOnWrite { get; set; }

    public ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        Calls++;
        if (ThrowOnWrite is { } exception) return ValueTask.FromException(exception);
        Packets.Add(packet.ToArray());
        return ValueTask.CompletedTask;
    }
}

internal sealed class L3Scenario
{
    public static readonly IPAddress ClientV4 = IPAddress.Parse("10.111.222.7");
    public static readonly IPAddress RemoteV4 = IPAddress.Parse("198.51.100.20");
    public static readonly IPAddress ClientV6 = IPAddress.Parse("2001:db8:1111::7");
    public static readonly IPAddress RemoteV6 = IPAddress.Parse("2001:db8:2222::20");
    public static readonly GatewayL3FlowBinding BindingV4 = new("client-a", ClientV4, 40000, RemoteV4, 443, GatewayIpProtocol.Tcp);
    public static readonly GatewayL3FlowBinding BindingV6 = new("client-a", ClientV6, 40001, RemoteV6, 8443, GatewayIpProtocol.Tcp);

    public L3Scenario(GatewayL3Options? options = null)
    {
        Pair = new Ts1TestPair();
        Sink = new RecordingL3Sink();
        Policy = new GatewayTestPolicy();
        Adapter = new GatewayL3Adapter(Pair.B, Policy, Sink, options ?? new GatewayL3Options());
    }

    public Ts1TestPair Pair { get; }
    public FabricSession Client => Pair.A;
    public FabricSession Server => Pair.B;
    public RecordingL3Sink Sink { get; }
    public GatewayTestPolicy Policy { get; }
    public GatewayL3Adapter Adapter { get; }

    /// <summary>TS1 reserves even ids for initiator-opened flows; tests keep small logical ids.</summary>
    public static uint FlowId(uint logicalId) => checked(logicalId * 2u);

    public async Task<ReliableIpPacketsFlow> OpenPendingAsync(uint flowId)
    {
        ReliableIpPacketsFlow flow = Client.OpenReliableIpPackets(flowId: FlowId(flowId));
        await Pair.PumpAsync();
        return flow;
    }

    public async Task<(ReliableIpPacketsFlow Client, ReliableIpPacketsFlow Server)> OpenAcceptedAsync(
        uint flowId = 1, GatewayL3FlowBinding? binding = null, FlowReceiveParameters? serverRx = null)
    {
        ReliableIpPacketsFlow clientFlow = await OpenPendingAsync(flowId);
        GatewayL3AcceptOutcome outcome = Adapter.TryAcceptInboundFlow(FlowId(flowId), binding ?? BindingV4, serverRx);
        Assert.Equal(GatewayL3AcceptOutcome.Accepted, outcome);
        await Pair.PumpAsync();
        Assert.True(Server.TryGetFlow(FlowId(flowId), out Flow? serverFlow));
        return (clientFlow, Assert.IsType<ReliableIpPacketsFlow>(serverFlow));
    }

    public GatewayL3AcceptOutcome TryAccept(uint flowId, GatewayL3FlowBinding? binding = null, FlowReceiveParameters? serverRx = null)
        => Adapter.TryAcceptInboundFlow(FlowId(flowId), binding ?? BindingV4, serverRx);

    public bool HasPendingAccept(uint flowId) => Server.PendingAcceptFlowIds.Contains(FlowId(flowId));

    public bool FinishFlow(uint flowId) => Adapter.FinishFlow(FlowId(flowId));

    public bool ResetFlow(uint flowId, Ts1ErrorCode reason = Ts1ErrorCode.Cancelled) => Adapter.ResetFlow(FlowId(flowId), reason);

    public async Task<int> DeliverFromClientAsync(ReliableIpPacketsFlow clientFlow, byte[] packet)
    {
        Assert.True(clientFlow.TrySendPacket(packet));
        await Pair.PumpAsync();
        return await Adapter.PumpAsync();
    }
}
