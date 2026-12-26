using Xunit;

namespace TsubasaSharp.UpstreamStreams.Tests;

/// <summary>Deterministic coverage for Cap310 expanded TALLY and AGAIN reports.</summary>
public sealed class StreamConnectionCap310Tests
{
    private static void ReceiveMember(StreamConnection connection, ulong pn)
    {
        connection.ReceivePacket(StreamPacket.Create(pn, pn - 1,
            new StreamFrame[] { new MemberFrame(0, 0) }).Encode());
    }

    private static void ReceivePing(StreamConnection connection, ulong pn, ulong below)
    {
        connection.ReceivePacket(StreamPacket.Create(pn, below,
            new StreamFrame[] { new PingFrame() }).Encode());
    }

    private static (TallyFrame Tally, AgainFrame? Again) LastReport(List<byte[]> sent)
    {
        StreamPacket packet = StreamPacket.Parse(sent[^1]);
        Assert.True(packet.IsReportOnly);
        TallyFrame tally = Assert.IsType<TallyFrame>(packet.ReportFrames[0]);
        AgainFrame? again = packet.ReportFrames.Count > 1
            ? Assert.IsType<AgainFrame>(packet.ReportFrames[1])
            : null;
        return (tally, again);
    }

    [Fact]
    public void Reads310_ExpandsTallyBeyond32AndSendsAgainAfterIt()
    {
        List<byte[]> sent = new();
        StreamConnection connection = new(new StreamConnectionOptions
        {
            Reads310 = true,
        }, packet => sent.Add(packet.ToArray()));

        for (ulong pn = 4; pn <= 82; pn += 2) ReceiveMember(connection, pn);

        StreamPacket report = StreamPacket.Parse(sent[^1]);
        Assert.Collection(report.ReportFrames,
            first => Assert.IsType<TallyFrame>(first),
            second => Assert.IsType<AgainFrame>(second));
        TallyFrame tally = Assert.IsType<TallyFrame>(report.ReportFrames[0]);
        Assert.Equal(40, tally.Stripes.Count);
        Assert.Equal(4UL, tally.Stripes[0].First);
        Assert.Equal(82UL, tally.Stripes[^1].First);
        Assert.False(tally.More);
        Assert.Equal(82UL, tally.Largest);
        // Forty arriving even packets from 4..82: packet 2 and the odd packets are missing,
        // so the observed loss is 42/82. This is higher than the follow-after-loss statistic,
        // which the AGAIN estimate floors at the path's own loss rate.
        AgainFrame again = Assert.IsType<AgainFrame>(report.ReportFrames[1]);
        Assert.Equal(512UL, again.Permille);
        Assert.Equal(0.0, connection.PeerLossAgainProbability); // this is our estimate, not the peer's.
    }

    [Fact]
    public void ExpandedTally_IsRoomBoundedAndOlderReadersStillGet32PlusMore()
    {
        List<byte[]> sent310 = new();
        StreamConnection narrow310 = new(new StreamConnectionOptions
        {
            MaxPacketSize = 200, Reads310 = true,
        }, packet => sent310.Add(packet.ToArray()));
        for (ulong pn = 4; pn <= 82; pn += 2) ReceiveMember(narrow310, pn);
        TallyFrame limited = Assert.IsType<TallyFrame>(StreamPacket.Parse(sent310[^1]).ReportFrames[0]);
        Assert.Equal(32, limited.Stripes.Count);
        Assert.True(limited.More);
        Assert.IsType<AgainFrame>(StreamPacket.Parse(sent310[^1]).ReportFrames[1]);

        List<byte[]> sentLegacy = new();
        StreamConnection legacy = new(new StreamConnectionOptions(),
            packet => sentLegacy.Add(packet.ToArray()));
        for (ulong pn = 4; pn <= 82; pn += 2) ReceiveMember(legacy, pn);
        StreamPacket oldReport = StreamPacket.Parse(sentLegacy[^1]);
        Assert.IsType<TallyFrame>(Assert.Single(oldReport.ReportFrames));
        TallyFrame oldTally = Assert.IsType<TallyFrame>(oldReport.ReportFrames[0]);
        Assert.Equal(32, oldTally.Stripes.Count);
        Assert.True(oldTally.More);

        List<byte[]> sent312 = new();
        StreamConnection reader312 = new(new StreamConnectionOptions
        {
            Reads312 = true,
        }, packet => sent312.Add(packet.ToArray()));
        for (ulong pn = 4; pn <= 82; pn += 2) ReceiveMember(reader312, pn);
        Assert.Equal(40, Assert.IsType<TallyFrame>(StreamPacket.Parse(sent312[^1]).ReportFrames[0]).Stripes.Count);
        Assert.IsType<AgainFrame>(StreamPacket.Parse(sent312[^1]).ReportFrames[1]);
    }

    [Fact]
    public void ExpandedTally_WaitsAnEighthOfAnRttBeforeExpandingAgain()
    {
        long now = 0;
        List<byte[]> sent = new();
        StreamConnection connection = new(new StreamConnectionOptions
        {
            Reads310 = true, NowMilliseconds = () => now,
        }, packet => sent.Add(packet.ToArray()));
        _ = connection.Open("paced-reports");
        now = 80;
        connection.ReceivePacket(StreamPacket.ReportOnly(
            new TallyFrame(1, 2, 2, Array.Empty<TallyStripe>())).Encode());

        // 33 receive stripes: the first expanded report is sent at once (80 ms RTT sample).
        for (ulong pn = 4; pn <= 68; pn += 2) ReceiveMember(connection, pn);
        Assert.Equal(33, Assert.IsType<TallyFrame>(StreamPacket.Parse(sent[^1]).ReportFrames[0]).Stripes.Count);

        // A new stripe inside the same RTT/8 interval leaves the report on its 32-entry budget.
        ReceiveMember(connection, 70);
        TallyFrame throttled = Assert.IsType<TallyFrame>(StreamPacket.Parse(sent[^1]).ReportFrames[0]);
        Assert.Equal(32, throttled.Stripes.Count);
        Assert.True(throttled.More);

        now = 100;
        ReceiveMember(connection, 72);
        TallyFrame expanded = Assert.IsType<TallyFrame>(StreamPacket.Parse(sent[^1]).ReportFrames[0]);
        Assert.Equal(35, expanded.Stripes.Count);
        Assert.False(expanded.More);
    }

    [Fact]
    public void Again_IsHigherForLossSpellsThanForIsolatedRandomLoss()
    {
        List<byte[]> spellSent = new();
        StreamConnection spell = new(new StreamConnectionOptions { Reads310 = true },
            packet => spellSent.Add(packet.ToArray()));
        ReceivePing(spell, 1, 0);
        ReceivePing(spell, 5, 4); // 2,3,4 lost as one contiguous spell; 5 arrives.
        AgainFrame spellAgain = Assert.IsType<AgainFrame>(LastReport(spellSent).Again);
        Assert.Equal(618UL, spellAgain.Permille);

        List<byte[]> randomSent = new();
        StreamConnection random = new(new StreamConnectionOptions { Reads310 = true },
            packet => randomSent.Add(packet.ToArray()));
        ReceivePing(random, 1, 0);
        ReceivePing(random, 3, 2); // isolated loss of 2, followed by delivery of 3.
        ReceivePing(random, 5, 4); // isolated loss of 4, followed by delivery of 5.
        AgainFrame randomAgain = Assert.IsType<AgainFrame>(LastReport(randomSent).Again);
        Assert.Equal(400UL, randomAgain.Permille);
        Assert.True(spellAgain.Permille > randomAgain.Permille);
    }

    [Fact]
    public void IncomingAgain_IsClampedIntoThePeerRepeatLossEstimate()
    {
        StreamConnection connection = new(new StreamConnectionOptions
        {
            Reads312 = true,
        }, _ => { });
        Assert.Equal(0.0, connection.PeerLossAgainProbability);
        connection.ReceivePacket(StreamPacket.ReportOnly(new AgainFrame(1500)).Encode());
        Assert.Equal(1.0, connection.PeerLossAgainProbability);
        connection.ReceivePacket(StreamPacket.ReportOnly(new AgainFrame(250)).Encode());
        Assert.Equal(0.25, connection.PeerLossAgainProbability);
        connection.ReceivePacket(StreamPacket.ReportOnly(new AgainFrame(0)).Encode());
        Assert.Equal(0.0, connection.PeerLossAgainProbability);
    }

    [Fact]
    public void PeerAgain_AddsBriefStripeTailRepairAfterASpellLossEstimate()
    {
        static (StreamConnection Connection, StreamChannel Channel, List<byte[]> Sent) Create()
        {
            List<byte[]> sent = new();
            long now = 0;
            StreamConnection connection = new(new StreamConnectionOptions
            {
                Reads312 = true,
                NowMilliseconds = () => now,
            }, packet => sent.Add(packet.ToArray()));
            StreamChannel channel = connection.Open("udp");
            connection.ReceivePacket(StreamPacket.ReportOnly(
                new TallyFrame(1, 2, 2, Array.Empty<TallyStripe>())).Encode());
            sent.Clear();
            return (connection, channel, sent);
        }

        (StreamConnection plain, StreamChannel plainChannel, List<byte[]> plainSent) = Create();
        plainChannel.SendDatagram(new byte[] { 1 });
        Assert.Single(plainSent); // No loss observed yet, so a one-symbol brief stripe needs no tail.
        Assert.Equal(0.0, plain.PeerLossAgainProbability);

        (StreamConnection repeated, StreamChannel repeatedChannel, List<byte[]> repeatedSent) = Create();
        repeated.ReceivePacket(StreamPacket.ReportOnly(new AgainFrame(1000)).Encode());
        Assert.Equal(1.0, repeated.PeerLossAgainProbability);
        repeatedChannel.SendDatagram(new byte[] { 1 });
        Assert.Equal(2, repeatedSent.Count);
        StreamPacket repairPacket = StreamPacket.Parse(repeatedSent[1]);
        WholeRepairFrame tail = Assert.Single(repairPacket.Frames.OfType<WholeRepairFrame>());
        Assert.True(tail.Brief);
        Assert.Equal(1UL, tail.K);
        Assert.Equal(2UL, tail.First); // the brief datagram packet number (OPEN was packet 1).
    }

    [Fact]
    public void Cap310Reader_StillUsesOrdinaryMemberAndDatagramForms()
    {
        List<byte[]> sent = new();
        StreamConnection connection = new(new StreamConnectionOptions
        {
            Reads310 = true,
        }, packet => sent.Add(packet.ToArray()));
        StreamChannel channel = connection.Open("udp");
        StreamPacket opened = StreamPacket.Parse(sent[^1]);
        Assert.False(Assert.Single(opened.Frames.OfType<MemberFrame>()).Brief);

        connection.ReceivePacket(StreamPacket.ReportOnly(
            new TallyFrame(1, 2, 2, Array.Empty<TallyStripe>())).Encode());
        sent.Clear();
        channel.SendDatagram(new byte[] { 7, 8, 9 });
        StreamPacket datagram = StreamPacket.Parse(sent[^1]);
        Assert.Single(datagram.Frames.OfType<DatagramFrame>());
        Assert.False(Assert.Single(datagram.Frames.OfType<MemberFrame>()).Brief);
    }
}
