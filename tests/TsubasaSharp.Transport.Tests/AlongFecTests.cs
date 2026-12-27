using System.Buffers.Binary;
using System.Net;
using Xunit;

namespace TsubasaSharp.Transport.Tests;

public sealed class AlongFecTests
{
    private static readonly DateTime T0 = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    [Fact]
    public void Geometry_CoversProtocolReachAndDeterministicSampledTurns()
    {
        Assert.Equal(new[] { 1, 2, 15, 16, 18, 30, 32, 60, 64, 120, 128, 240, 256, 480, 512, 960 },
            new[] { 1, 2, 15, 16, 17, 23, 24, 31, 32, 39, 40, 47, 48, 55, 56, 63 }.Select(AlongFecCodec.Reach));
        Assert.Equal(17, AlongFecCodec.EncodeReach(17));
        Assert.Equal(23, AlongFecCodec.EncodeReach(30));
        Assert.Equal(24, AlongFecCodec.EncodeReach(31));
        Assert.Equal(24, AlongFecCodec.EncodeReach(32));
        Assert.Equal(25, AlongFecCodec.EncodeReach(33));
        Assert.Equal(63, AlongFecCodec.EncodeReach(960));
        ushort how = AlongFecCodec.MakeHow(32, 2, 127);
        var (offsets, coefficients) = AlongFecCodec.Select(0x1234, how);
        Assert.Equal(40, offsets.Length);
        Assert.Equal(Enumerable.Range(0, 32), offsets.Take(32));
        for (int turn = 0; turn < 8; turn++)
        {
            int at = offsets[32 + turn];
            Assert.InRange(at, 32 + turn * 4, 35 + turn * 4);
        }
        Assert.Equal(offsets, AlongFecCodec.Select(0x1234, how).Offsets);
        Assert.Equal(coefficients, AlongFecCodec.Select(0x1234, how).Coefficients);
        Assert.All(coefficients, c => Assert.InRange(c, (byte)1, byte.MaxValue));
        Assert.NotEqual(offsets, AlongFecCodec.Select(0x1235, how).Offsets);
    }

    [Fact]
    public void Frames_EncodeCapAlongSourcesRepairsNacksAndCameReports()
    {
        byte[] inner = { 0x25, 1, 2, 3, 4, 5, 6, 7 };
        byte[] source = FrameCodec.BuildSource(0xABCDEF, inner);
        Assert.True(FrameCodec.TryParse(source, false, true, 0, 0, out ParsedFrame? parsed, alongAllowed: true));
        Assert.Equal(FrameKind.Source, parsed!.Kind);
        Assert.Equal(0xABCDEFu, parsed.SourceNumber);
        Assert.Equal(inner, parsed.Data);
        Assert.True(FrameCodec.TryParse(source, false, true, 0, 0, out parsed));
        Assert.Equal(FrameKind.Unknown, parsed!.Kind);

        byte[] coded = { 9, 8, 7, 6, 0, 0 };
        byte[] repair = FrameCodec.BuildRepair(0x1234, 0x4321, coded, padTo: 16);
        Assert.Equal(16, repair.Length);
        Assert.True(FrameCodec.TryParse(repair, false, true, 0, 0, out parsed, alongAllowed: true));
        Assert.Equal(FrameKind.Repair, parsed!.Kind);
        Assert.Equal((ushort)0x1234, parsed.RepairLast);
        Assert.Equal((ushort)0x4321, parsed.RepairHow);
        Assert.Equal(11, parsed.Coded.Length);
        Assert.Equal(coded, parsed.Coded[..6]);
        Assert.All(parsed.Coded[6..], b => Assert.Equal(0, b));

        AlongNackEntry[] entries = { new(0x1234, 100, 16, 3), new(0xABCD, 0xFFFE, 1, 1) };
        byte[] nack = FrameCodec.BuildAlongNack(entries);
        Assert.True(FrameCodec.TryParse(nack, false, true, 0, 0, out parsed, alongAllowed: true));
        Assert.Equal(FrameKind.Nack, parsed!.Kind);
        Assert.Equal(entries, parsed.AlongNacks);
        Assert.Empty(parsed.Nacks);
        Assert.True(FrameCodec.TryParse(nack, false, true, 0, 0, out parsed));
        Assert.Equal(FrameKind.Nack, parsed!.Kind);
        Assert.Empty(parsed.AlongNacks);
        Assert.Equal((ushort)1, parsed.Nacks[1].Have);

        byte[] came = FieldCodec.BuildReportWithCame(0, 100, 50, 4096, 12, 34, 0xFEDCBA9876543210UL, 0x0123456789ABCDEFUL);
        Assert.Equal(53, came.Length);
        Assert.True(FieldCodec.TryParseReport(came, out FieldReport report));
        Assert.False(FieldCodec.TryParseReport(came, out _, cameAllowed: false));
        Assert.True(report.HasCame);
        Assert.Equal(0xFEDCBA9876543210UL, report.Came);
        Assert.Equal(0x0123456789ABCDEFUL, report.CameOlder);
        Assert.True(FieldCodec.TryParseReport(FieldCodec.BuildReport(0, 100, 50, 4096, 12, 34), out report));
        Assert.False(report.HasCame);
        Assert.False(FieldCodec.TryParseReport(came[..37].Concat(new byte[3]).ToArray(), out _));
    }

    [Fact]
    public void CameBitmap_TracksThe128NewestCountersIncludingOutOfOrderAndGaps()
    {
        var state = new SessionPathState(0);
        state.NoteArrival(100);
        Assert.Equal(1UL, state.RecvCame);
        state.NoteArrival(99);
        Assert.Equal(3UL, state.RecvCame);
        state.NoteArrival(100);
        Assert.Equal(3UL, state.RecvCame);
        state.NoteArrival(103);
        Assert.Equal(0b11001UL, state.RecvCame);
        state.NoteArrival(102);
        Assert.Equal(0b11011UL, state.RecvCame);
        Assert.Equal(103UL, state.RecvHighCounter);

        var across = new SessionPathState(0);
        across.NoteArrival(200);
        across.NoteArrival(265);
        Assert.Equal(1UL, across.RecvCame);
        Assert.Equal(2UL, across.RecvCameOlder);
        across.NoteArrival(201);
        Assert.Equal(3UL, across.RecvCameOlder);
        var reset = new SessionPathState(0);
        reset.NoteArrival(100);
        reset.NoteArrival(228);
        Assert.Equal(1UL, reset.RecvCame);
        Assert.Equal(0UL, reset.RecvCameOlder);
    }

    [Fact]
    public void SenderRepairsRecoverALostSourceWithoutNack()
    {
        var sender = new AlongFecSender();
        var receiver = new AlongFecReceiver();
        var repairs = new List<AlongRepairItem>();
        var frames = new List<byte[]>();
        for (int i = 0; i < 12; i++)
        {
            byte[] inner = { (byte)0x25, 0, 0, (byte)i, (byte)(i * 7), (byte)(i * 13) };
            frames.Add(inner);
            List<AlongRepairItem> added = sender.AddSource(inner, T0, out uint number);
            Assert.Equal((uint)i, number);
            repairs.AddRange(added);
        }
        Assert.Equal(3, repairs.Count);
        var delivered = new List<byte[]>();
        const int lost = 5;
        for (int i = 0; i < frames.Count; i++)
            if (i != lost) receiver.HandleSource(receiver.ResolveSourceNumber((uint)i), frames[i], T0, delivered.Add);
        Assert.DoesNotContain(delivered, f => f.SequenceEqual(frames[lost]));
        foreach (AlongRepairItem repair in repairs) receiver.HandleRepair(repair.Last, repair.How, repair.Coded, T0, delivered.Add);
        Assert.Equal(1, delivered.Count(f => f.SequenceEqual(frames[lost])));
        Assert.Equal(frames.Count, delivered.Count);
    }

    [Fact]
    public void MissingSources_AreAskedForTwiceWithNewIdsAndAnsweredOnce()
    {
        var sender = new AlongFecSender();
        var receiver = new AlongFecReceiver();
        var repairs = new List<AlongRepairItem>();
        var frames = new List<byte[]>();
        for (int i = 0; i < 16; i++)
        {
            byte[] inner = { (byte)0x25, 0, 0, (byte)i, (byte)(i + 3) };
            frames.Add(inner);
            repairs.AddRange(sender.AddSource(inner, T0, out _));
        }
        var delivered = new List<byte[]>();
        for (int i = 0; i < 16; i++)
            if (i is not (10 or 11)) receiver.HandleSource(receiver.ResolveSourceNumber((uint)i), frames[i], T0, delivered.Add);
        // One repair covering both missing sources is underdetermined; two repairs can solve both.
        AlongRepairItem only = repairs.First(r => (ushort)(r.Last - 0) >= 11);
        receiver.HandleRepair(only.Last, only.How, only.Coded, T0, delivered.Add);
        Assert.Empty(receiver.Tick(T0.AddMilliseconds(11), TimeSpan.FromMilliseconds(80)));
        List<AlongNackEntry> first = receiver.Tick(T0.AddMilliseconds(12), TimeSpan.FromMilliseconds(80));
        Assert.Single(first);
        Assert.Equal((ushort)11, first[0].End);
        Assert.Equal((ushort)12, first[0].Have);
        Assert.Equal((byte)2, first[0].Try);
        Assert.Empty(receiver.Tick(T0.AddMilliseconds(31), TimeSpan.FromMilliseconds(80)));
        List<AlongNackEntry> second = receiver.Tick(T0.AddMilliseconds(32), TimeSpan.FromMilliseconds(80));
        Assert.Equal(first, second);
        Assert.Empty(receiver.Tick(T0.AddMilliseconds(33), TimeSpan.FromMilliseconds(80)));
        List<AlongNackEntry> next = receiver.Tick(T0.AddMilliseconds(172), TimeSpan.FromMilliseconds(80));
        Assert.Single(next);
        Assert.NotEqual(first[0].Generation, next[0].Generation);

        List<AlongRepairItem> answers = sender.AnswerNack(first, T0.AddMilliseconds(12));
        Assert.Equal(2, answers.Count);
        Assert.Empty(sender.AnswerNack(second, T0.AddMilliseconds(32)));
        foreach (AlongRepairItem answer in answers)
            receiver.HandleRepair(answer.Last, answer.How, answer.Coded, T0.AddMilliseconds(33), delivered.Add);
        Assert.Equal(1, delivered.Count(f => f.SequenceEqual(frames[10])));
        Assert.Equal(1, delivered.Count(f => f.SequenceEqual(frames[11])));
        Assert.Equal(16, delivered.Count);
        Assert.Empty(receiver.Tick(T0.AddMilliseconds(200), TimeSpan.FromMilliseconds(80)));
    }

    [Fact]
    public void Sender_UsesCameReportsToMeasureLossAndRetireOldFrames()
    {
        var sender = new AlongFecSender();
        for (int i = 0; i < 8; i++) sender.AddSource(new byte[] { 0x25, 0, 0, (byte)i }, T0, out _);
        sender.NoteFrameSent(0, 4);
        sender.NoteFrameSent(0, 5);
        var report = new FieldReport(0, (1UL << 63) | 5, 5, 100, 0, 0, true, 0b01, 0);
        List<AlongRepairItem> repairs = sender.ObserveReport(report, T0.AddMilliseconds(20));
        Assert.Equal(2, sender.Observed);
        Assert.Equal(0.5, sender.EstimatedLoss);
        Assert.NotEmpty(repairs);
        Assert.Empty(sender.ObserveReport(new FieldReport(0, (1UL << 63) | 5, 5, 100, 0, 0), T0.AddMilliseconds(40)));
        Assert.Empty(sender.ObserveReport(new FieldReport(0, (1UL << 63) | 5, 5, 100, 0, 0), T0.AddMilliseconds(60)));
    }

    [Fact]
    public void Sender_LongCleanRunReducesRepairOverhead()
    {
        var sender = new AlongFecSender();
        ulong counter = 0;
        int repairs = 0;
        for (int i = 0; i < 1000; i++)
        {
            DateTime now = T0.AddMilliseconds(i);
            List<AlongRepairItem> added = sender.AddSource(new byte[] { 0x25, 0, 0, (byte)i }, now, out _);
            repairs += added.Count;
            sender.NoteFrameSent(0, counter++);
            for (int j = 0; j < added.Count; j++) sender.NoteFrameSent(0, counter++);
            if (i % 20 == 19)
            {
                var report = new FieldReport(0, (1UL << 63) | (counter - 1), counter, counter * 100, 0, 0,
                    true, ulong.MaxValue, ulong.MaxValue);
                List<AlongRepairItem> more = sender.ObserveReport(report, now);
                repairs += more.Count;
                for (int j = 0; j < more.Count; j++) sender.NoteFrameSent(0, counter++);
            }
        }
        Assert.InRange(repairs, 1, 12);
        Assert.Equal(0.0, sender.EstimatedLoss);
        Assert.Equal(1000, sender.RetainedSources);
    }

    [Fact]
    public void Pair_DeliversPayloadRecoveredFromARepairWhenItsSourceWasDropped()
    {
        var options = new TransportOptions
        {
            Psk = TestSupport.Psk, UdpListenerEnabled = false, ReorderEnabled = false,
            RequireDeclaredSource = false, KeepaliveInterval = TimeSpan.FromMinutes(5), FecEnabled = true,
            PathMtuCalibrationEnabled = false, PathMtuDiscoveryEnabled = false
        };
        ulong caps = LatestCapabilities.Offered | LatestCapabilities.CapAlong;
        byte[] c2sKey = Enumerable.Repeat((byte)0x61, 32).ToArray();
        byte[] s2cKey = Enumerable.Repeat((byte)0x62, 32).ToArray();
        var c2s = new TransportNegotiatedSession(0x11223344, true, caps, c2sKey, s2cKey);
        var s2c = new TransportNegotiatedSession(0x11223344, false, caps, c2sKey, s2cKey);
        using LatestSession client = LatestSession.Adopt(c2s, options, T0, TimeSpan.FromMilliseconds(20));
        using LatestSession server = LatestSession.Adopt(s2c, options, T0, TimeSpan.FromMilliseconds(20));
        var received = new List<RawIpDatagram>();
        for (int i = 0; i < 4; i++)
        {
            byte[] packet = TestSupport.V4("10.0.0.1", "10.0.0.2", 37, (byte)(0x30 + i));
            List<byte[]> wires = client.SendRawIp(packet, T0.AddMilliseconds(i));
            if (i < 3)
            {
                Assert.Single(wires);
                server.HandleDatagram(wires[0], T0.AddMilliseconds(i + 1));
            }
            else
            {
                Assert.Equal(2, wires.Count);
                // Drop the fourth SOURCE; the REPAIR behind it stands in for that frame.
                server.HandleDatagram(wires[1], T0.AddMilliseconds(i + 1));
            }
            received.AddRange(server.TakeReady());
        }
        Assert.Equal(4, received.Count);
        Assert.Equal(TestSupport.V4("10.0.0.1", "10.0.0.2", 37, 0x33), received[3].Payload);
        Assert.Equal(IPAddress.Parse("10.0.0.1"), received[3].Source);
    }
}