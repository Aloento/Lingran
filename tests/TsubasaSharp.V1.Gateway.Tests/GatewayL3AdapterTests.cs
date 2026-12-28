using System.Net;
using TsubasaSharp.TS1;
using TsubasaSharp.TS1.Wire;
using Xunit;
using static TsubasaSharp.V1.Gateway.GatewayL3CounterNames;

namespace TsubasaSharp.V1.Gateway.Tests;

public class GatewayL3AdapterTests
{
    private static GatewayL3FlowBinding V4Binding(ushort clientPort, ushort remotePort = 443, string clientId = "client-a")
        => new(clientId, L3Scenario.ClientV4, clientPort, L3Scenario.RemoteV4, remotePort, GatewayIpProtocol.Tcp);

    private static void AssertCounter(L3Scenario scenario, string name, long expected)
        => Assert.Equal(expected, scenario.Adapter.GetCounter(name));

    [Fact]
    public async Task AcceptedFlow_ValidatesAndForwardsTcpToSink()
    {
        var s = new L3Scenario();
        var (client, _) = await s.OpenAcceptedAsync();

        Assert.Equal(1, s.Adapter.BoundFlowCount);
        Assert.Empty(s.Server.PendingAcceptFlowIds);
        AssertCounter(s, FlowsAccepted, 1);
        byte[] packet = TestPackets.TcpV4(L3Scenario.ClientV4, L3Scenario.RemoteV4, 40000, 443, [1, 2, 3]);
        Assert.Equal(1, await s.DeliverFromClientAsync(client, packet));

        byte[] forwarded = Assert.Single(s.Sink.Packets);
        Assert.Equal(packet, forwarded);
        AssertCounter(s, L3PacketsIn, 1);
        AssertCounter(s, L3PacketsOut, 0);
        Assert.Equal(0, await s.Adapter.PumpAsync());
        Assert.Equal(1, s.Sink.Calls);
    }

    [Fact]
    public async Task RouteFromTun_ReplyReachesOwningFlowOnly()
    {
        var s = new L3Scenario();
        var (client, _) = await s.OpenAcceptedAsync();
        byte[] reply = TestPackets.TcpV4(L3Scenario.RemoteV4, L3Scenario.ClientV4, 443, 40000, [4, 5]);

        Assert.Equal(GatewayL3RouteOutcome.Sent, s.Adapter.RouteFromTun(reply));
        AssertCounter(s, L3PacketsOut, 1);
        await s.Pair.PumpAsync();

        Assert.True(client.TryReceivePacket(out byte[]? received));
        Assert.Equal(reply, received);
        Assert.False(client.TryReceivePacket(out _));
        Assert.Empty(s.Sink.Packets);
    }

    [Fact]
    public async Task Pump_DropsMalformedAndPolicyPacketsWithoutClosingTheFlow()
    {
        var s = new L3Scenario();
        var (client, server) = await s.OpenAcceptedAsync();
        byte[] valid = TestPackets.TcpV4(L3Scenario.ClientV4, L3Scenario.RemoteV4, 40000, 443, [6, 7]);
        byte[] malformed = (byte[])valid.Clone();
        malformed[36] ^= 1;

        Assert.True(client.TrySendPacket(malformed));
        await s.Pair.PumpAsync();
        Assert.Equal(0, await s.Adapter.PumpAsync());
        Assert.Equal(0, s.Sink.Calls);
        AssertCounter(s, EgressDropMalformed, 1);
        Assert.Equal(1, s.Adapter.BoundFlowCount);

        s.Policy.AllowDestination = false;
        Assert.True(client.TrySendPacket(valid));
        await s.Pair.PumpAsync();
        Assert.Equal(0, await s.Adapter.PumpAsync());
        AssertCounter(s, EgressDropPolicy, 1);
        Assert.Equal(FlowPhase.Established, server.State);
        Assert.Equal(1, s.Adapter.BoundFlowCount);

        s.Policy.AllowDestination = true;
        Assert.True(client.TrySendPacket(valid));
        await s.Pair.PumpAsync();
        Assert.Equal(1, await s.Adapter.PumpAsync());
        Assert.Equal(valid, Assert.Single(s.Sink.Packets));
        AssertCounter(s, L3PacketsIn, 1);
        Assert.Equal(FlowPhase.Established, server.State);
    }

    [Fact]
    public async Task Pump_BindingMismatchResetsOnlyThatFlowAndRemovesBothRoutes()
    {
        var s = new L3Scenario();
        var (client, server) = await s.OpenAcceptedAsync();
        byte[] wrongTuple = TestPackets.TcpV4(L3Scenario.ClientV4, L3Scenario.RemoteV4, 40001, 443);

        Assert.Equal(0, await s.DeliverFromClientAsync(client, wrongTuple));
        AssertCounter(s, EgressDropBindingMismatch, 1);
        AssertCounter(s, FlowsResetByAdapter, 1);
        Assert.Equal(FlowPhase.Closed, server.State);
        Assert.Equal(0, s.Adapter.BoundFlowCount);
        Assert.Equal(0, s.Sink.Calls);

        byte[] reply = TestPackets.TcpV4(L3Scenario.RemoteV4, L3Scenario.ClientV4, 443, 40000);
        Assert.Equal(GatewayL3RouteOutcome.DroppedUnroutable, s.Adapter.RouteFromTun(reply));
    }

    [Fact]
    public async Task RouteFromTun_RejectsMalformedWrongDirectionUnknownTupleAndPolicyBeforeAdmission()
    {
        var s = new L3Scenario();
        var (client, _) = await s.OpenAcceptedAsync();
        byte[] malformed = [1, 2, 3];
        Assert.Equal(GatewayL3RouteOutcome.DroppedMalformed, s.Adapter.RouteFromTun(malformed));
        AssertCounter(s, IngressDropMalformed, 1);

        byte[] forward = TestPackets.TcpV4(L3Scenario.ClientV4, L3Scenario.RemoteV4, 40000, 443);
        Assert.Equal(GatewayL3RouteOutcome.DroppedUnroutable, s.Adapter.RouteFromTun(forward));
        byte[] unknown = TestPackets.TcpV4(L3Scenario.RemoteV4, L3Scenario.ClientV4, 999, 40000);
        Assert.Equal(GatewayL3RouteOutcome.DroppedUnroutable, s.Adapter.RouteFromTun(unknown));
        AssertCounter(s, IngressDropUnroutable, 2);

        byte[] reply = TestPackets.TcpV4(L3Scenario.RemoteV4, L3Scenario.ClientV4, 443, 40000, [8, 9]);
        s.Policy.AllowDestination = false;
        Assert.Equal(GatewayL3RouteOutcome.DroppedPolicy, s.Adapter.RouteFromTun(reply));
        AssertCounter(s, IngressDropPolicy, 1);
        s.Policy.AllowDestination = true;
        Assert.Equal(GatewayL3RouteOutcome.Sent, s.Adapter.RouteFromTun(reply));
        await s.Pair.PumpAsync();
        Assert.True(client.TryReceivePacket(out byte[]? got));
        Assert.Equal(reply, got);
        AssertCounter(s, L3PacketsOut, 1);
    }

    [Fact]
    public async Task Accept_RefusesConflictPolicyInvalidProtocolAndDisabledIpv6()
    {
        var s = new L3Scenario();
        await s.OpenAcceptedAsync(1);

        await s.OpenPendingAsync(2);
        Assert.Equal(GatewayL3AcceptOutcome.BindingConflict, s.TryAccept(2, L3Scenario.BindingV4));
        AssertCounter(s, FlowOpenRefusedConflict, 1);
        Assert.False(s.HasPendingAccept(2));

        s.Policy.AllowDestination = false;
        await s.OpenPendingAsync(3);
        Assert.Equal(GatewayL3AcceptOutcome.PolicyDenied, s.TryAccept(3, V4Binding(40003)));
        AssertCounter(s, FlowOpenRefusedPolicy, 1);
        s.Policy.AllowDestination = true;

        await s.OpenPendingAsync(4);
        var udpBinding = new GatewayL3FlowBinding("client-a", L3Scenario.ClientV4, 40004, L3Scenario.RemoteV4, 443, GatewayIpProtocol.Udp);
        Assert.Equal(GatewayL3AcceptOutcome.InvalidBinding, s.TryAccept(4, udpBinding));
        AssertCounter(s, FlowOpenRefusedInvalid, 1);

        s.Policy.AllowIpv6 = false;
        await s.OpenPendingAsync(5);
        Assert.Equal(GatewayL3AcceptOutcome.PolicyDenied, s.TryAccept(5, L3Scenario.BindingV6));
        AssertCounter(s, FlowOpenRefusedPolicy, 2);
        s.Policy.AllowIpv6 = true;

        Assert.Equal(1, s.Adapter.BoundFlowCount);
        await s.OpenPendingAsync(6);
        Assert.Equal(GatewayL3AcceptOutcome.Accepted, s.TryAccept(6, V4Binding(40006)));
        Assert.Equal(2, s.Adapter.BoundFlowCount);
    }

    [Fact]
    public async Task Accept_ReclaimsClosedFlowsBeforeCheckingTupleConflictsAndLimits()
    {
        var s = new L3Scenario(new GatewayL3Options { MaxBoundFlows = 1 });
        var (_, server) = await s.OpenAcceptedAsync(1);
        server.Reset(Ts1ErrorCode.Refused);
        Assert.Equal(FlowPhase.Closed, server.State);

        await s.OpenPendingAsync(2);
        Assert.Equal(GatewayL3AcceptOutcome.Accepted, s.TryAccept(2, L3Scenario.BindingV4));
        Assert.Equal(1, s.Adapter.BoundFlowCount);
        AssertCounter(s, FlowsClosedError, 1);
        Assert.Equal(0, s.Adapter.GetCounter(FlowOpenRefusedConflict));
        Assert.Equal(0, s.Adapter.GetCounter(FlowOpenRefusedLimit));

        await s.Pair.PumpAsync();
        byte[] packet = TestPackets.TcpV4(L3Scenario.ClientV4, L3Scenario.RemoteV4, 40000, 443, [1]);
        Assert.True(s.Client.TryGetFlow(L3Scenario.FlowId(2), out Flow? clientFlow));
        Assert.True(((ReliableIpPacketsFlow)clientFlow!).TrySendPacket(packet));
        await s.Pair.PumpAsync();
        Assert.Equal(1, await s.Adapter.PumpAsync());
        Assert.Equal(packet, Assert.Single(s.Sink.Packets));
    }

    [Fact]
    public async Task Accept_EnforcesGlobalAndPerClientFlowLimits()
    {
        var global = new L3Scenario(new GatewayL3Options { MaxBoundFlows = 1, MaxBoundFlowsPerClient = 8 });
        await global.OpenAcceptedAsync(1);
        await global.OpenPendingAsync(2);
        Assert.Equal(GatewayL3AcceptOutcome.FlowLimit, global.TryAccept(2, V4Binding(40001)));
        AssertCounter(global, FlowOpenRefusedLimit, 1);
        Assert.Equal(1, global.Adapter.BoundFlowCount);

        var perClient = new L3Scenario(new GatewayL3Options { MaxBoundFlows = 8, MaxBoundFlowsPerClient = 1 });
        await perClient.OpenAcceptedAsync(1);
        await perClient.OpenPendingAsync(2);
        Assert.Equal(GatewayL3AcceptOutcome.FlowLimit, perClient.TryAccept(2, V4Binding(40002)));
        AssertCounter(perClient, FlowOpenRefusedLimit, 1);
        await perClient.OpenPendingAsync(3);
        var other = new GatewayL3FlowBinding("client-b", L3Scenario.ClientV4, 40003, L3Scenario.RemoteV4, 443, GatewayIpProtocol.Tcp);
        Assert.Equal(GatewayL3AcceptOutcome.Accepted, perClient.TryAccept(3, other));
        Assert.Equal(2, perClient.Adapter.BoundFlowCount);
    }

    [Fact]
    public async Task Accept_NeedsPendingReliableIpPacketsFlowAndDoesNotConsumeWrongKinds()
    {
        var s = new L3Scenario();
        Assert.Equal(GatewayL3AcceptOutcome.NotPending, s.TryAccept(99, L3Scenario.BindingV4));
        AssertCounter(s, FlowOpenRefusedInvalid, 0);

        s.Client.OpenReliableBytes(flowId: 400);
        await s.Pair.PumpAsync();
        Assert.Contains(400u, s.Server.PendingAcceptFlowIds);
        Assert.Equal(GatewayL3AcceptOutcome.WrongKind, s.Adapter.TryAcceptInboundFlow(400, L3Scenario.BindingV4));
        Assert.Contains(400u, s.Server.PendingAcceptFlowIds);
        Assert.True(s.Server.TryGetFlow(400, out Flow? pendingBytes));
        Assert.Equal(FlowPhase.AcceptPending, pendingBytes!.State);
        s.Server.RefuseFlow(400);
        await s.Pair.PumpAsync();

        await s.OpenAcceptedAsync(1);
        Assert.Equal(GatewayL3AcceptOutcome.NotPending, s.TryAccept(1, L3Scenario.BindingV4));
        Assert.Equal(1, s.Adapter.BoundFlowCount);
    }

    [Fact]
    public async Task Pump_AppliesConfiguredMtuAndKeepsConnectionForPacketsWithinLimit()
    {
        var s = new L3Scenario(new GatewayL3Options { Mtu = 1200 });
        var (client, _) = await s.OpenAcceptedAsync();
        byte[] tooLarge = TestPackets.TcpV4(L3Scenario.ClientV4, L3Scenario.RemoteV4, 40000, 443, new byte[1200 - 20 - 20 + 1]);
        byte[] fits = TestPackets.TcpV4(L3Scenario.ClientV4, L3Scenario.RemoteV4, 40000, 443, new byte[1200 - 20 - 20]);

        Assert.True(client.TrySendPacket(tooLarge));
        await s.Pair.PumpAsync();
        Assert.Equal(0, await s.Adapter.PumpAsync());
        AssertCounter(s, EgressDropTooLarge, 1);
        Assert.Equal(1, s.Adapter.BoundFlowCount);
        Assert.Equal(0, s.Sink.Calls);

        Assert.True(client.TrySendPacket(fits));
        await s.Pair.PumpAsync();
        Assert.Equal(1, await s.Adapter.PumpAsync());
        Assert.Equal(fits, Assert.Single(s.Sink.Packets));
    }

    [Fact]
    public async Task Ipv6_IsRejectedExplicitlyBelow1280AndAcceptedAt1280()
    {
        var small = new L3Scenario(new GatewayL3Options { Mtu = 1000 });
        await small.OpenPendingAsync(1);
        Assert.Equal(GatewayL3AcceptOutcome.PolicyDenied, small.TryAccept(1, L3Scenario.BindingV6));
        AssertCounter(small, FlowOpenRefusedPolicy, 1);
        Assert.Equal(0, small.Adapter.BoundFlowCount);
        Assert.False(small.HasPendingAccept(1));
        byte[] v6 = TestPackets.TcpV6(L3Scenario.ClientV6, L3Scenario.RemoteV6, 40001, 8443, [1, 2]);
        Assert.Equal(GatewayL3RouteOutcome.DroppedUnroutable, small.Adapter.RouteFromTun(v6));
        Assert.Equal(0, small.Sink.Calls);

        var smallReceiveSymbol = new L3Scenario(new GatewayL3Options { Mtu = 1500 });
        await smallReceiveSymbol.OpenPendingAsync(1);
        FlowReceiveParameters rxWithSmallSymbol = Ts1TestPair.ReliableRx with { SymbolSize = 1000 };
        Assert.Equal(GatewayL3AcceptOutcome.PolicyDenied,
            smallReceiveSymbol.TryAccept(1, L3Scenario.BindingV6, rxWithSmallSymbol));
        AssertCounter(smallReceiveSymbol, FlowOpenRefusedPolicy, 1);
        Assert.Equal(0, smallReceiveSymbol.Adapter.BoundFlowCount);

        var working = new L3Scenario(new GatewayL3Options { Mtu = 1280 });
        var (workingClient, _) = await working.OpenAcceptedAsync(1, L3Scenario.BindingV6);
        Assert.Equal(1, await working.DeliverFromClientAsync(workingClient, v6));
        Assert.Equal(v6, Assert.Single(working.Sink.Packets));
    }

    [Fact]
    public async Task RouteFromTun_UsesPeerReceiveSymbolSizeAsMtuCap()
    {
        var s = new L3Scenario(new GatewayL3Options { Mtu = 1500 });
        var (client, _) = await s.OpenAcceptedAsync();
        byte[] tooLarge = TestPackets.TcpV4(L3Scenario.RemoteV4, L3Scenario.ClientV4, 443, 40000, new byte[1280 - 40 + 1]);
        Assert.Equal(GatewayL3RouteOutcome.DroppedTooLarge, s.Adapter.RouteFromTun(tooLarge));
        AssertCounter(s, IngressDropTooLarge, 1);

        byte[] fits = TestPackets.TcpV4(L3Scenario.RemoteV4, L3Scenario.ClientV4, 443, 40000, new byte[1280 - 40]);
        Assert.Equal(GatewayL3RouteOutcome.Sent, s.Adapter.RouteFromTun(fits));
        await s.Pair.PumpAsync();
        Assert.True(client.TryReceivePacket(out byte[]? got));
        Assert.Equal(fits, got);
    }

    [Fact]
    public async Task Pump_EnforcesPerPumpBudget()
    {
        var s = new L3Scenario(new GatewayL3Options { MaxPacketsPerPump = 2, MaxPacketsPerFlowPerPump = 8 });
        var (client, _) = await s.OpenAcceptedAsync();
        for (int i = 0; i < 3; i++)
            Assert.True(client.TrySendPacket(TestPackets.TcpV4(L3Scenario.ClientV4, L3Scenario.RemoteV4, 40000, 443, [(byte)i])));
        await s.Pair.PumpAsync(4);

        Assert.Equal(2, await s.Adapter.PumpAsync());
        Assert.Equal(2, s.Sink.Packets.Count);
        Assert.Equal(1, await s.Adapter.PumpAsync());
        Assert.Equal(3, s.Sink.Packets.Count);
        Assert.Equal(0, await s.Adapter.PumpAsync());
    }

    [Fact]
    public async Task Pump_EnforcesPerFlowBudgetAndRoundRobinsAcrossFlows()
    {
        var s = new L3Scenario(new GatewayL3Options { MaxPacketsPerPump = 1, MaxPacketsPerFlowPerPump = 1 });
        var (clientOne, _) = await s.OpenAcceptedAsync(1, V4Binding(40000));
        var (clientTwo, _) = await s.OpenAcceptedAsync(2, V4Binding(40001));
        Assert.True(clientOne.TrySendPacket(TestPackets.TcpV4(L3Scenario.ClientV4, L3Scenario.RemoteV4, 40000, 443, [1])));
        Assert.True(clientOne.TrySendPacket(TestPackets.TcpV4(L3Scenario.ClientV4, L3Scenario.RemoteV4, 40000, 443, [2])));
        Assert.True(clientTwo.TrySendPacket(TestPackets.TcpV4(L3Scenario.ClientV4, L3Scenario.RemoteV4, 40001, 443, [3])));
        Assert.True(clientTwo.TrySendPacket(TestPackets.TcpV4(L3Scenario.ClientV4, L3Scenario.RemoteV4, 40001, 443, [4])));
        await s.Pair.PumpAsync(4);

        int total = 0;
        for (int i = 0; i < 3; i++) total += await s.Adapter.PumpAsync();
        Assert.Equal(3, total);
        Assert.Equal(1, await s.Adapter.PumpAsync());
        Assert.Equal(4, total + 1);
        Assert.Equal(4, s.Sink.Packets.Count);
        Assert.Equal(0, await s.Adapter.PumpAsync());
    }

    [Fact]
    public async Task SinkFailure_FailsClosedResetsFlowsAndRejectsFurtherInjection()
    {
        var s = new L3Scenario();
        var (client, server) = await s.OpenAcceptedAsync();
        var failure = new IOException("synthetic sink failure");
        s.Sink.ThrowOnWrite = failure;
        byte[] packet = TestPackets.TcpV4(L3Scenario.ClientV4, L3Scenario.RemoteV4, 40000, 443);
        Assert.True(client.TrySendPacket(packet));
        await s.Pair.PumpAsync();

        IOException caught = await Assert.ThrowsAsync<IOException>(async () => await s.Adapter.PumpAsync());
        Assert.Same(failure, caught);
        Assert.True(s.Adapter.IsFaulted);
        Assert.Equal("sink_write_failed", s.Adapter.FaultReason);
        Assert.Equal(0, s.Adapter.BoundFlowCount);
        Assert.Equal(FlowPhase.Closed, server.State);
        AssertCounter(s, SinkWriteFailures, 1);
        AssertCounter(s, AdapterFailClosed, 1);
        AssertCounter(s, L3PacketsIn, 0);

        byte[] reply = TestPackets.TcpV4(L3Scenario.RemoteV4, L3Scenario.ClientV4, 443, 40000);
        Assert.Equal(GatewayL3RouteOutcome.Faulted, s.Adapter.RouteFromTun(reply));
        AssertCounter(s, IngressDropFaulted, 1);
        Assert.Equal(0, await s.Adapter.PumpAsync());
        Assert.Equal(GatewayL3AcceptOutcome.Faulted, s.TryAccept(2, L3Scenario.BindingV4));
        s.Adapter.FailClosed();
        AssertCounter(s, AdapterFailClosed, 1);
    }

    [Fact]
    public async Task ManualFailClosed_IsStickyAndResetsAcceptedFlows()
    {
        var s = new L3Scenario();
        var (_, server) = await s.OpenAcceptedAsync();
        s.Adapter.FailClosed();
        Assert.True(s.Adapter.IsFaulted);
        Assert.Equal("fail_closed", s.Adapter.FaultReason);
        Assert.Equal(FlowPhase.Closed, server.State);
        Assert.Equal(0, s.Adapter.BoundFlowCount);
        AssertCounter(s, AdapterFailClosed, 1);
        Assert.Equal(0, await s.Adapter.PumpAsync());
        s.Adapter.FailClosed();
        AssertCounter(s, AdapterFailClosed, 1);
        Assert.Equal(GatewayL3AcceptOutcome.Faulted, s.TryAccept(1, L3Scenario.BindingV4));
    }

    [Fact]
    public async Task PeerFin_AllowsDrainThenExplicitLocalFinishClosesAndReleasesRoutes()
    {
        var s = new L3Scenario();
        var (client, server) = await s.OpenAcceptedAsync();
        byte[] packet = TestPackets.TcpV4(L3Scenario.ClientV4, L3Scenario.RemoteV4, 40000, 443, [10, 11]);
        Assert.True(client.TrySendPacket(packet));
        client.Finish();
        await s.Pair.PumpAsync(4);

        Assert.True(server.PeerFinReceived);
        Assert.Equal(1, await s.Adapter.PumpAsync());
        Assert.Equal(packet, Assert.Single(s.Sink.Packets));
        Assert.True(s.FinishFlow(1));
        await s.Pair.PumpAsync(3);
        Assert.Equal(FlowPhase.Closed, server.State);
        Assert.True(server.ClosedNormally);

        Assert.Equal(0, await s.Adapter.PumpAsync());
        AssertCounter(s, FlowsClosedNormal, 1);
        Assert.Equal(0, s.Adapter.BoundFlowCount);
        byte[] reply = TestPackets.TcpV4(L3Scenario.RemoteV4, L3Scenario.ClientV4, 443, 40000);
        Assert.Equal(GatewayL3RouteOutcome.DroppedUnroutable, s.Adapter.RouteFromTun(reply));
        Assert.False(s.FinishFlow(1));
    }

    [Fact]
    public async Task FinishFlow_AfterQueuedReplyPreservesDataThenClosesNormally()
    {
        var s = new L3Scenario();
        var (client, server) = await s.OpenAcceptedAsync();
        byte[] reply = TestPackets.TcpV4(L3Scenario.RemoteV4, L3Scenario.ClientV4, 443, 40000, [1, 2, 3]);

        Assert.Equal(GatewayL3RouteOutcome.Sent, s.Adapter.RouteFromTun(reply));
        Assert.True(server.PendingSendUnits > 0);
        Assert.True(server.PendingSendBytes > 0);
        Assert.True(s.FinishFlow(1));
        Assert.True(server.LocalFinSent);

        await s.Pair.PumpAsync(4);
        Assert.True(client.TryReceivePacket(out byte[]? received));
        Assert.Equal(reply, received);
        await s.Pair.PumpAsync(4);
        Assert.Equal(0, server.PendingSendUnits);
        Assert.Equal(0, server.PendingSendBytes);
        Assert.True(client.PeerFinReceived);

        client.Finish();
        await s.Pair.PumpAsync(4);
        Assert.Equal(FlowPhase.Closed, server.State);
        Assert.True(server.ClosedNormally);
        Assert.Equal(0, await s.Adapter.PumpAsync());
        AssertCounter(s, FlowsClosedNormal, 1);
        Assert.Equal(0, s.Adapter.BoundFlowCount);
    }

    [Fact]
    public void GatewayL3Adapter_ExposesModelNeutralAttachmentSeam()
    {
        var s = new L3Scenario();
        IGatewayFlowAttachment attachment = s.Adapter;
        Assert.Equal(GatewayFlowAttachmentModel.ReliableIpPacketsToTun, attachment.Model);
        Assert.False(attachment.IsFaulted);
        Assert.NotEqual(GatewayFlowAttachmentModel.ReliableIpPacketsToTun, GatewayFlowAttachmentModel.ReliableBytesToTcp);
    }

    [Fact]
    public async Task ResetFlow_RemovesRoutesImmediatelyAndCountsAdapterReset()
    {
        var s = new L3Scenario();
        var (_, server) = await s.OpenAcceptedAsync();
        Assert.True(s.ResetFlow(1, Ts1ErrorCode.Refused));
        Assert.Equal(FlowPhase.Closed, server.State);
        Assert.Equal(0, s.Adapter.BoundFlowCount);
        AssertCounter(s, FlowsResetByAdapter, 1);
        byte[] reply = TestPackets.TcpV4(L3Scenario.RemoteV4, L3Scenario.ClientV4, 443, 40000);
        Assert.Equal(GatewayL3RouteOutcome.DroppedUnroutable, s.Adapter.RouteFromTun(reply));
        Assert.False(s.ResetFlow(1));
        await s.Pair.PumpAsync();
        Assert.Equal(0, await s.Adapter.PumpAsync());
    }

    [Fact]
    public async Task SessionClose_FaultsAdapterAndCountsFaultedInput()
    {
        var s = new L3Scenario();
        var (_, _) = await s.OpenAcceptedAsync();
        s.Server.Close();
        byte[] reply = TestPackets.TcpV4(L3Scenario.RemoteV4, L3Scenario.ClientV4, 443, 40000);
        Assert.Equal(GatewayL3RouteOutcome.Faulted, s.Adapter.RouteFromTun(reply));
        Assert.True(s.Adapter.IsFaulted);
        Assert.Equal("session_closed", s.Adapter.FaultReason);
        Assert.Equal(0, s.Adapter.BoundFlowCount);
        AssertCounter(s, AdapterFailClosed, 1);
        Assert.True(s.Adapter.GetCounter(FlowsClosedError) > 0);
    }
}
