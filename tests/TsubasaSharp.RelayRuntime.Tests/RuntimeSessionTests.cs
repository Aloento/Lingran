using System.Net;
using TsubasaSharp.RelayPaths;
using Xunit;

namespace TsubasaSharp.RelayRuntime.Tests;

public sealed class RuntimeSessionTests
{
    [Fact]
    public void StreamFrameCarriesInnerPacketAndLearnsServerPath()
    {
        using var pair = new RuntimePair();
        Assert.True(pair.Client.SendStreamPacket([1, 2, 3], TimeSpan.Zero, 0));
        RelayDatagram sent = Assert.Single(pair.Network.TakeQueued());
        Assert.Equal(0, sent.Path);
        Assert.Equal(RuntimePair.C0, sent.Local);
        Assert.Equal(RuntimePair.S0, sent.Destination);

        RelayReceiveResult received = pair.Server.Receive(sent.Wire.Span, sent.Local, sent.Destination, TimeSpan.Zero);
        Assert.True(received.Accepted);
        Assert.Equal(RelayPathMovement.New, received.PathUpdate.Movement);
        Assert.True(received.PathUpdate.AdvancedHigh);
        Assert.Equal([1, 2, 3], received.StreamPayload);
        Assert.Equal(0u, received.StreamToken);
        Assert.False(received.StreamIsShort);
        Assert.Equal(RuntimePair.C0, pair.Server.Snapshot(0).Remote);
        Assert.True(pair.Server.Snapshot(0).HasAuthenticated);
        Assert.Equal(1UL, pair.Server.Snapshot(0).Receive.Packets);
        Assert.Equal(0UL, pair.Server.Snapshot(0).SentPackets);
    }

    [Fact]
    public void ProbeReceivesAuthenticatedPathReport()
    {
        using var pair = new RuntimePair();
        RelayTickResult tick = pair.Client.Tick(TimeSpan.FromSeconds(1));
        Assert.Equal(1, tick.DatagramsSent);
        RelayDatagram probe = Assert.Single(pair.Network.TakeQueued());
        Assert.Equal(0, probe.Path);
        RelayReceiveResult atServer = pair.Server.Receive(probe.Wire.Span, probe.Local, probe.Destination, TimeSpan.FromSeconds(1));
        Assert.True(atServer.Accepted);
        Assert.True(atServer.WantsReport);
        Assert.True(atServer.ReplySent);
        RelayDatagram report = Assert.Single(pair.Network.TakeQueued());

        RelayReceiveResult atClient = pair.Client.Receive(report.Wire.Span, report.Local, report.Destination, TimeSpan.FromSeconds(1));
        Assert.True(atClient.Accepted);
        PathReportReceivedEvent reportEvent = Assert.Single(atClient.ControlEvents.OfType<PathReportReceivedEvent>());
        Assert.Equal(0, reportEvent.Report.Path);
        Assert.Equal(1UL, reportEvent.Report.Packets);
        Assert.Equal(1UL, pair.Client.Snapshot(0).PeerReport?.Packets);
        Assert.Equal(TimeSpan.FromSeconds(1), pair.Client.Snapshot(0).LastPeerReportAt);
        Assert.False(pair.Client.Controller.ReportsOwedMask != 0);
    }

    [Fact]
    public void AllDeclarationFamiliesDispatchSemanticallyAndAreAcknowledged()
    {
        using var pair = new RuntimePair();
        byte[] proof = [0x11, 0x22, 0x33, 0x44];
        Assert.True(pair.Client.DeclareCarry(2, TimeSpan.Zero, alone: true, few: true));
        Assert.True(pair.Client.DeclarePorts([42000, 42001, 42002], TimeSpan.Zero));
        RelayAddressPrefix v4 = new(IPAddress.Parse("10.0.0.0"), 24);
        RelayAddressPrefix v6 = new(IPAddress.Parse("2001:db8::"), 32);
        Assert.True(pair.Client.DeclareAddresses([v4, v6], TimeSpan.Zero));
        Assert.True(pair.Client.DeclarePlace(proof, TimeSpan.Zero));
        Assert.True(pair.Client.DeclareEvery(500_000, TimeSpan.Zero));
        Assert.Equal(1, pair.Client.Tick(TimeSpan.Zero).DatagramsSent);

        RelayDatagram sent = Assert.Single(pair.Network.TakeQueued());
        RelayReceiveResult serverResult = pair.Server.Receive(sent.Wire.Span, sent.Local, sent.Destination, TimeSpan.Zero);
        Assert.True(serverResult.Accepted);
        PeerCarryEvent carry = Assert.Single(serverResult.Events.OfType<PeerCarryEvent>());
        Assert.Equal(2, carry.Declaration.PathLimit);
        Assert.True(carry.Declaration.Alone);
        Assert.True(carry.Declaration.Few);
        PeerPortsEvent ports = Assert.Single(serverResult.Events.OfType<PeerPortsEvent>());
        Assert.Equal([42000, 42001, 42002], ports.Ports);
        List<PeerAddressesEvent> addresses = serverResult.Events.OfType<PeerAddressesEvent>().ToList();
        Assert.Equal(2, addresses.Count);
        Assert.False(addresses[0].IsIPv6);
        Assert.Equal(v4, Assert.Single(addresses[0].Addresses));
        Assert.True(addresses[1].IsIPv6);
        Assert.Equal(v6, Assert.Single(addresses[1].Addresses));
        PeerPlaceEvent place = Assert.Single(serverResult.Events.OfType<PeerPlaceEvent>());
        Assert.Equal(proof, place.Proof);
        PeerEveryEvent every = Assert.Single(serverResult.Events.OfType<PeerEveryEvent>());
        Assert.Equal(500_000, every.Microseconds);
        Assert.Equal(2, pair.Server.EffectivePathLimit);
        Assert.Equal(500_000, pair.Server.PeerReportIntervalMicroseconds);
        Assert.Equal([42000, 42001, 42002], pair.Server.PeerPorts);
        Assert.Equal(2, pair.Server.PeerAddresses?.Count);

        RelayDatagram seenReply = Assert.Single(pair.Network.TakeQueued());
        Assert.True(pair.Network.Deliver(seenReply, TimeSpan.Zero));
        pair.Network.Pump(TimeSpan.Zero);
        Assert.True(pair.Client.Controller.IsDeclarationAcknowledged(RelayFieldTag.Carry));
        Assert.True(pair.Client.Controller.IsDeclarationAcknowledged(RelayFieldTag.Ports));
        Assert.True(pair.Client.Controller.IsDeclarationAcknowledged(RelayFieldTag.Addresses4));
        Assert.True(pair.Client.Controller.IsDeclarationAcknowledged(RelayFieldTag.Addresses6));
        Assert.True(pair.Client.Controller.IsDeclarationAcknowledged(RelayFieldTag.Place));
        Assert.True(pair.Client.Controller.IsDeclarationAcknowledged(RelayFieldTag.Every));
    }

    [Fact]
    public void WantHopsAnswersFromProviderAndClientShiftsChain()
    {
        using var pair = new RuntimePair();
        HopStatus remote0 = new(0, TimeSpan.FromMilliseconds(20), 0.01, 100_000, 1000, 1400);
        HopStatus remote1 = new(1, TimeSpan.FromMilliseconds(50), 0.02, 90_000, 900, 1300);
        HopStatus own = new(0, TimeSpan.FromMilliseconds(3), 0.0, 200_000, 1100, 1500);
        pair.Client.SetOwnHop(own);
        pair.Server.SetHopsProvider(() => [remote0, remote1]);
        Assert.True(pair.Client.AskHops(TimeSpan.Zero));
        Assert.Equal(1, pair.Client.Tick(TimeSpan.Zero).DatagramsSent);
        RelayDatagram wantHops = Assert.Single(pair.Network.TakeQueued());
        Assert.True(pair.Network.Deliver(wantHops, TimeSpan.Zero));
        pair.Network.Pump(TimeSpan.Zero);

        Assert.Equal(2, pair.Client.HopChain.CachedCount);
        IReadOnlyList<HopStatus> hops = pair.Client.Hops;
        Assert.Equal(3, hops.Count);
        Assert.Equal(0, hops[0].Hop);
        Assert.Equal(own.RoundTrip, hops[0].RoundTrip);
        Assert.Equal(1, hops[1].Hop);
        Assert.Equal(remote0.RoundTrip, hops[1].RoundTrip);
        Assert.Equal(2, hops[2].Hop);
        Assert.Equal(remote1.RoundTrip, hops[2].RoundTrip);
        Assert.False(pair.Client.Controller.HopsOutstanding);
    }

    [Fact]
    public void CarryLimitAndActivePathLimitShapeSelection()
    {
        using var pair = new RuntimePair();
        pair.Client.ConfigurePath(1, RuntimePair.C1, RuntimePair.S0, TimeSpan.Zero);
        pair.Client.ConfigurePath(2, RuntimePair.C0, RuntimePair.S0, TimeSpan.Zero);
        pair.Client.ActivePathLimit = 2;
        Assert.Equal([0, 1, 0, 1], Enumerable.Range(0, 4).Select(_ => pair.Client.SelectPath()).ToArray());
        Assert.True(pair.Client.DeclareCarry(3, TimeSpan.Zero));
        Assert.Equal(3, pair.Client.ActivePathLimit);
        Assert.Equal([1, 2, 0, 1], Enumerable.Range(0, 4).Select(_ => pair.Client.SelectPath()).ToArray());
        Assert.True(pair.Client.SendStreamPacket([5], TimeSpan.Zero));
        Assert.Single(pair.Network.TakeQueued());
    }

    [Fact]
    public void AuthenticatedNewerCounterLearnsRoamsAndOlderOrForgedCannotMove()
    {
        using var pair = new RuntimePair();
        RelayEndpoint c2 = new(IPAddress.Parse("127.0.0.2"), 41002);
        RelayEndpoint c3 = new(IPAddress.Parse("127.0.0.3"), 41003);
        pair.Network.Bind(c2, (packet, now) => pair.Client.Receive(packet.Wire.Span, packet.Remote, packet.Local, now, packet.SourceSocket));
        pair.Network.Bind(c3, (packet, now) => pair.Client.Receive(packet.Wire.Span, packet.Remote, packet.Local, now, packet.SourceSocket));
        pair.Client.ConfigurePath(1, RuntimePair.C1, RuntimePair.S0, TimeSpan.Zero);
        Assert.True(pair.Client.SendStreamPacket([1], TimeSpan.Zero, 1));
        RelayDatagram old = Assert.Single(pair.Network.TakeQueued());
        pair.Client.ConfigurePath(1, c2, RuntimePair.S0, TimeSpan.Zero);
        Assert.True(pair.Client.SendStreamPacket([2], TimeSpan.Zero, 1));
        RelayDatagram fresh = Assert.Single(pair.Network.TakeQueued());

        RelayReceiveResult first = pair.Server.Receive(fresh.Wire.Span, c2, RuntimePair.S0, TimeSpan.Zero);
        Assert.True(first.Accepted);
        Assert.Equal(RelayPathMovement.New, first.PathUpdate.Movement);
        Assert.Equal(c2, pair.Server.Snapshot(1).Remote);
        RelayPathRuntimeSnapshot beforeOld = pair.Server.Snapshot(1);
        RelayReceiveResult older = pair.Server.Receive(old.Wire.Span, RuntimePair.C1, RuntimePair.S0, TimeSpan.Zero);
        Assert.True(older.Accepted);
        Assert.False(older.PathUpdate.AdvancedHigh);
        Assert.Equal(RelayPathMovement.None, older.PathUpdate.Movement);
        Assert.Equal(c2, pair.Server.Snapshot(1).Remote);
        Assert.Equal(beforeOld.LastMovement, pair.Server.Snapshot(1).LastMovement);

        RelayReceiveResult replay = pair.Server.Receive(fresh.Wire.Span, c2, RuntimePair.S0, TimeSpan.Zero);
        Assert.Equal(RelayReceiveError.ReplayDuplicate, replay.Error);
        RelayPathRuntimeSnapshot beforeForged = pair.Server.Snapshot(1);
        byte[] tampered = fresh.Wire.ToArray();
        tampered[^1] ^= 0x01;
        RelayReceiveResult forged = pair.Server.Receive(tampered, c3, RuntimePair.S0, TimeSpan.Zero);
        Assert.Equal(RelayReceiveError.AuthenticationFailed, forged.Error);
        Assert.Equal(beforeForged, pair.Server.Snapshot(1));

        pair.Client.ConfigurePath(1, c3, RuntimePair.S0, TimeSpan.Zero);
        Assert.True(pair.Client.SendStreamPacket([3], TimeSpan.Zero, 1));
        RelayDatagram newest = Assert.Single(pair.Network.TakeQueued());
        RelayReceiveResult far = pair.Server.Receive(newest.Wire.Span, c3, RuntimePair.S0, TimeSpan.Zero);
        Assert.True(far.Accepted);
        Assert.Equal(RelayPathMovement.Far, far.PathUpdate.Movement);
        Assert.Equal(c3, pair.Server.Snapshot(1).Remote);

        pair.Server.Tick(TimeSpan.FromSeconds(1));
        List<RelayDatagram> replies = pair.Network.TakeQueued();
        RelayDatagram reply = Assert.Single(replies, candidate => candidate.Path == 1);
        Assert.Equal(c3, reply.Destination);
        Assert.Equal(RuntimePair.S0, reply.Local);
        Assert.Contains(replies, candidate => candidate.Path == 0 && candidate.Destination == RuntimePair.C0);
    }

    [Fact]
    public void DeadPathIsExcludedThenProbedAndRevivedByReport()
    {
        var clientOptions = new RelayRuntimeOptions
        {
            SessionId = 7, MaxDatagramBytes = 1500, PathDeadAfter = TimeSpan.FromSeconds(2),
            ProbeEvery = TimeSpan.FromSeconds(1), ProbeIdlePaths = false,
        };
        var serverOptions = new RelayRuntimeOptions
        {
            SessionId = 7, Role = RelayRuntimeRole.Server, MaxDatagramBytes = 1500,
            PathDeadAfter = TimeSpan.FromSeconds(2), ProbeEvery = TimeSpan.FromSeconds(1), ProbeIdlePaths = false,
        };
        using var pair = new RuntimePair(clientOptions, serverOptions);
        pair.Client.ConfigurePath(1, RuntimePair.C1, RuntimePair.S0, TimeSpan.Zero);
        pair.Network.Drop = d => d.Path == 1;
        Assert.True(pair.Client.SendStreamPacket([9], TimeSpan.Zero, 1));
        Assert.Empty(pair.Network.TakeQueued());

        RelayTickResult deadTick = pair.Client.Tick(TimeSpan.FromSeconds(2));
        Assert.Contains(deadTick.Events.OfType<RelayDeadPathEvent>(), e => e.Path == 1);
        Assert.True(pair.Client.Snapshot(1).IsDead);
        Assert.False(pair.Client.SendStreamPacket([8], TimeSpan.FromSeconds(2), 1));
        Assert.DoesNotContain(Enumerable.Range(0, 4).Select(_ => pair.Client.SelectPath()), p => p == 1);
        Assert.Empty(pair.Network.TakeQueued());

        pair.Network.Drop = null;
        RelayTickResult probeTick = pair.Client.Tick(TimeSpan.FromSeconds(3));
        Assert.Equal(1, probeTick.DatagramsSent);
        RelayDatagram probe = Assert.Single(pair.Network.TakeQueued());
        Assert.Equal(1, probe.Path);
        Assert.True(pair.Network.Deliver(probe, TimeSpan.FromSeconds(3)));
        pair.Network.Pump(TimeSpan.FromSeconds(3));
        Assert.False(pair.Client.Snapshot(1).IsDead);
        Assert.NotNull(pair.Client.Snapshot(1).PeerReport);
        Assert.Equal(TimeSpan.FromSeconds(3), pair.Client.Snapshot(1).LastPeerReportAt);
        Assert.True(pair.Client.SendStreamPacket([7], TimeSpan.FromSeconds(3), 1));
    }

    [Fact]
    public void EveryDeclarationEnablesPeriodicReportAfterStreamArrival()
    {
        var clientOptions = new RelayRuntimeOptions
        {
            SessionId = 7, MaxDatagramBytes = 1500, ReportInterval = TimeSpan.FromMilliseconds(250),
            PathDeadAfter = TimeSpan.FromSeconds(4), ProbeEvery = TimeSpan.FromSeconds(1),
        };
        var serverOptions = new RelayRuntimeOptions
        {
            SessionId = 7, Role = RelayRuntimeRole.Server, MaxDatagramBytes = 1500,
            PathDeadAfter = TimeSpan.FromSeconds(4), ProbeEvery = TimeSpan.FromSeconds(1),
        };
        using var pair = new RuntimePair(clientOptions, serverOptions);
        Assert.Equal(1, pair.Client.Tick(TimeSpan.Zero).DatagramsSent);
        pair.Network.Pump(TimeSpan.Zero);
        Assert.True(pair.Client.Controller.IsDeclarationAcknowledged(RelayFieldTag.Every));
        Assert.Equal(250_000, pair.Server.PeerReportIntervalMicroseconds);
        Assert.Empty(pair.Network.TakeQueued());

        Assert.True(pair.Client.SendStreamPacket([4, 5, 6], TimeSpan.FromSeconds(1)));
        pair.Network.Pump(TimeSpan.FromSeconds(1));
        PathReport? report = pair.Client.Snapshot(0).PeerReport;
        Assert.NotNull(report);
        Assert.Equal(0, report.Value.Path);
        Assert.Equal(2UL, report.Value.Packets);
        Assert.Equal(TimeSpan.FromSeconds(1), pair.Client.Snapshot(0).LastPeerReportAt);
        Assert.NotNull(pair.Client.Snapshot(0).PeerReport);
    }

    [Fact]
    public void PlaceProofBindsOldAndNewSessionKeys()
    {
        using var proofSender = new RelaySessionCipher(10);
        proofSender.InstallKeys(0, RuntimePair.Key(11), RuntimePair.Key(22));
        using var oldCipher = new RelaySessionCipher(10);
        oldCipher.InstallKeys(0, RuntimePair.Key(33), RuntimePair.Key(11));
        byte[] proof = PlaceProof.Create(proofSender, 0, 20);
        Assert.True(PlaceProof.TryVerify(oldCipher, proof, 20, out uint oldId));
        Assert.Equal(10u, oldId);
        Assert.False(PlaceProof.TryVerify(oldCipher, proof, 20, out _)); // replay of a consumed old counter

        using var otherOld = new RelaySessionCipher(10);
        otherOld.InstallKeys(0, RuntimePair.Key(33), RuntimePair.Key(11));
        Assert.False(PlaceProof.TryVerify(otherOld, proof, 21, out uint rejectedOldId)); // names another heir
        Assert.Equal(0u, rejectedOldId); // nothing unauthenticated is returned as an old id
        Assert.False(PlaceProof.TryVerify(otherOld, proof, 20, out _)); // TryOpen admitted it, but caller should discard the mismatch
        Assert.False(PlaceProof.TryVerify(otherOld, proof, 20, out _)); // mismatch was consumed and no replay
        using var freshOld = new RelaySessionCipher(10);
        freshOld.InstallKeys(0, RuntimePair.Key(33), RuntimePair.Key(11));
        byte[] forged = proof.ToArray();
        forged[^1] ^= 0x01;
        Assert.False(PlaceProof.TryVerify(freshOld, forged, 20, out _));
    }

    [Fact]
    public void ShortHeadersRoundTripAndDisposedControlIsRejected()
    {
        var clientOptions = new RelayRuntimeOptions
        {
            SessionId = 7, MaxDatagramBytes = 1500, ShortHeaders = true,
            PathDeadAfter = TimeSpan.FromSeconds(4), ProbeEvery = TimeSpan.FromSeconds(1),
        };
        var serverOptions = new RelayRuntimeOptions
        {
            SessionId = 7, Role = RelayRuntimeRole.Server, MaxDatagramBytes = 1500, ShortHeaders = true,
            PathDeadAfter = TimeSpan.FromSeconds(4), ProbeEvery = TimeSpan.FromSeconds(1),
        };
        using var pair = new RuntimePair(clientOptions, serverOptions);
        Assert.True(pair.Client.SendStreamPacket([4, 5, 6], TimeSpan.Zero));
        pair.Network.Pump(TimeSpan.Zero);
        Assert.Equal(1UL, pair.Server.Snapshot(0).Receive.Packets);
        Assert.True(pair.Server.Snapshot(0).HasAuthenticated);
        Assert.Equal(8, pair.Client.Cipher.HeaderLength);
        Assert.Throws<ArgumentOutOfRangeException>(() => pair.Client.ActivePathLimit = 64);
        pair.Client.Dispose();
        Assert.Throws<ObjectDisposedException>(() => pair.Client.SendStreamPacket([1], TimeSpan.Zero));
        Assert.Throws<ObjectDisposedException>(() => pair.Client.WantReports(TimeSpan.FromSeconds(1), TimeSpan.Zero));
        Assert.Throws<ObjectDisposedException>(() => pair.Client.ActivePathLimit = 1);
    }

    [Fact]
    public void OuterFrameCodecRoundTripsFullShortAndMalformedStreamBodies()
    {
        byte[] full = RelayOuterFrameCodec.BuildStreamBody([1, 2, 3, 4], 0x01020304);
        Assert.Equal(0x0F, full[0]);
        Assert.True(RelayOuterFrameCodec.TryReadStreamPayload(full, out byte[] payload, out uint token, out bool shortForm));
        Assert.Equal([1, 2, 3, 4], payload);
        Assert.Equal(0x01020304u, token);
        Assert.False(shortForm);
        byte[] shortBody = RelayOuterFrameCodec.BuildStreamShortBody([9, 8], 7);
        Assert.True(RelayOuterFrameCodec.TryReadStreamPayload(shortBody, out payload, out token, out shortForm));
        Assert.Equal([9, 8], payload);
        Assert.Equal(7u, token);
        Assert.True(shortForm);
        byte[] truncated = full[..6];
        Assert.False(RelayOuterFrameCodec.TryReadStreamPayload(truncated, out _, out _, out _));
        byte[] lyingLength = full.ToArray();
        lyingLength[2] = 0xFF;
        Assert.False(RelayOuterFrameCodec.TryReadStreamPayload(lyingLength, out _, out _, out _));
        byte[] wanted = RelayOuterFrameCodec.WithWantReport(RelayOuterFrameCodec.BuildNoneBody());
        DecodedRelayFrame? split = RelayFrameFieldCodec.Split(wanted);
        Assert.NotNull(split);
        Assert.True(split.WantsReport);
        Assert.Equal(RelayWireConstants.FrameTypeNone, split.FrameType);
    }
}
