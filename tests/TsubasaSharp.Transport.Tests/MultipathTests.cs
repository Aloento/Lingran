using System.Buffers.Binary;
using Xunit;

namespace TsubasaSharp.Transport.Tests;

public sealed class MultipathTests
{
    private static (PacketLayer sender, PacketLayer receiver) Layers()
    {
        var a = new PacketLayer(0x11223344, client: true, shortHeaders: true);
        var b = new PacketLayer(0x11223344, client: false, shortHeaders: true);
        byte[] c2s = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
        byte[] s2c = Enumerable.Range(101, 32).Select(i => (byte)i).ToArray();
        a.SetUpgradedKeys(c2s, s2c);
        b.SetUpgradedKeys(c2s, s2c);
        return (a, b);
    }

    [Fact]
    public void PacketLayer_HasIndependentSendAndReplaySpacesPerPath()
    {
        (PacketLayer sender, PacketLayer receiver) = Layers();
        byte[] first = sender.Seal(1, new byte[] { 1 }, 0);
        byte[] second = sender.Seal(1, new byte[] { 2 }, 1);
        byte[] third = sender.Seal(1, new byte[] { 3 }, 15);
        Assert.Equal(0, first[4] & 0x7f);
        Assert.Equal(1, second[4] & 0x7f);
        Assert.Equal(15, third[4] & 0x7f);
        Assert.Equal(1UL, sender.NextSendNumber(1, 0));
        Assert.Equal(1UL, sender.NextSendNumber(1, 1));
        Assert.Equal(1UL, sender.NextSendNumber(1, 15));
        Assert.Equal(0UL, sender.NextSendNumber(1, 2));

        Assert.Equal(OpenResult.Ok, receiver.TryOpen(first, out int phase, out ulong counter, out byte[]? plaintext, out byte path));
        Assert.Equal((1, 1UL << 63, (byte)0), (phase, counter, path));
        Assert.Equal(new byte[] { 1 }, plaintext);
        Assert.Equal(OpenResult.Ok, receiver.TryOpen(second, out _, out ulong counter1, out byte[]? secondPlain, out byte path1));
        Assert.Equal(((1UL << 63) | (1UL << 56), (byte)1), (counter1, path1));
        Assert.Equal(new byte[] { 2 }, secondPlain);
        Assert.Equal(OpenResult.Ok, receiver.TryOpen(third, out _, out _, out _, out byte path15));
        Assert.Equal((byte)15, path15);
        // Same number on another path is not a replay; the same datagram on its path is.
        Assert.Equal(OpenResult.Replay, receiver.TryOpen(second, out _, out _, out _, out _));
        Assert.Equal(OpenResult.Replay, receiver.TryOpen(first, out _, out _, out _, out _));

        byte[] outgoing = sender.Seal(1, new byte[] { 4 }, 1);
        Assert.Equal(2UL, sender.NextSendNumber(1, 1));
        Assert.Equal(OpenResult.Ok, receiver.TryOpen(outgoing, out _, out ulong ctr2, out byte[]? plain2, out byte p2));
        Assert.Equal(1UL, (ctr2 & PacketLayer.NumberMask));
        Assert.Equal((byte)1, p2);
        Assert.Equal(new byte[] { 4 }, plain2);
        sender.Dispose();
        receiver.Dispose();
    }

    [Fact]
    public void PacketLayer_FullHeaderAndShortHeader_CarryPathInTheSameTopByte()
    {
        byte[] c2s = new byte[32];
        byte[] s2c = new byte[32];
        Array.Fill(c2s, (byte)7); Array.Fill(s2c, (byte)9);
        var fullSender = new PacketLayer(7, client: true, shortHeaders: false);
        var fullReceiver = new PacketLayer(7, client: false, shortHeaders: false);
        fullSender.SetUpgradedKeys(c2s, s2c); fullReceiver.SetUpgradedKeys(c2s, s2c);
        byte[] full = fullSender.Seal(1, new byte[] { 5 }, 5);
        Assert.Equal((byte)5, PacketLayer.PathOf(full));
        Assert.Equal(OpenResult.Ok, fullReceiver.TryOpen(full, out _, out ulong counter, out byte[]? plain, out byte path));
        Assert.Equal(((1UL << 63) | (5UL << 56)), counter);
        Assert.Equal((byte)5, path);
        Assert.Equal(new byte[] { 5 }, plain);
        Assert.Equal((byte)255, PacketLayer.PathOf(new byte[4]));
        fullSender.Dispose(); fullReceiver.Dispose();
    }

    [Fact]
    public void Scheduler_SpreadsOverEqualGoodPaths_AndAvoidsALossyOne()
    {
        var paths = new SessionPaths();
        paths.Enable(1);
        DateTime t0 = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        FeedReports(paths, 0, t0);
        FeedReports(paths, 1, t0);
        var chosen = new HashSet<byte>();
        for (int i = 0; i < 20; i++) chosen.Add(paths.Pick(t0));
        Assert.Equal(new HashSet<byte> { 0, 1 }, chosen);

        // Path 1 reports 20% loss on its next delta; path 0 remains clean and accepted alone.
        paths.NoteSent(1, 5, 100, t0.AddMilliseconds(10));
        paths.NoteReportReceived(new FieldReport(1, (1UL << 63) | (1UL << 56) | 5, 5, 500, 0, 0), t0.AddMilliseconds(20));
        Assert.True(paths[1].Loss > 0.1);
        for (int i = 0; i < 10; i++) Assert.Equal(0, paths.Pick(t0.AddMilliseconds(30)));
    }

    [Fact]
    public void Scheduler_ProbesIdlePaths_MarksUnansweredDead_AndRevivesOnReport()
    {
        var paths = new SessionPaths();
        paths.Enable(3);
        DateTime t0 = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        List<byte> probes = paths.CollectProbes(t0);
        Assert.Contains((byte)0, probes);
        Assert.Contains((byte)3, probes);
        Assert.Empty(paths.CollectProbes(t0.AddMilliseconds(50)));
        // No answer: after the one-second question timeout the path is dead but probed again.
        List<byte> retry = paths.CollectProbes(t0.AddSeconds(1));
        Assert.Contains((byte)3, retry);
        Assert.True(paths[3].Dead);
        paths.NoteSent(3, 0, 90, t0.AddSeconds(1));
        paths.NoteReportReceived(new FieldReport(3, (1UL << 63) | (3UL << 56), 1, 90, 0, 0), t0.AddSeconds(1).AddMilliseconds(20));
        Assert.False(paths[3].Dead);
        Assert.True(paths[3].HasReport);
        Assert.NotNull(paths[3].Snapshot().RttMilliseconds);
    }

    [Fact]
    public void Scheduler_QuestionsBusyPath_WhenItsAuthenticatedAnswersStop()
    {
        var paths = new SessionPaths();
        DateTime t0 = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        FeedReports(paths, 0, t0); // last authenticated packet and report at t0 + 1 ms

        DateTime sending = t0.AddMilliseconds(100);
        paths.NoteSent(0, 5, 120, sending);
        Assert.DoesNotContain((byte)0, paths.CollectProbes(sending.AddMilliseconds(10)));

        DateTime stale = t0.AddMilliseconds(600);
        paths.NoteSent(0, 6, 120, stale); // traffic is still flowing; only reports stopped
        Assert.Contains((byte)0, paths.CollectProbes(stale.AddMilliseconds(10)));
        Assert.True(paths[0].ProbeOutstanding);
        Assert.Equal(0, paths[0].UnansweredProbes);

        // The busy-path question has the same one-second answer time as an idle probe.
        DateTime expired = stale.AddMilliseconds(1010);
        paths.NoteSent(0, 7, 120, expired);
        Assert.Contains((byte)0, paths.CollectProbes(expired));
        Assert.True(paths[0].Dead);
        Assert.Equal(1, paths[0].UnansweredProbes);

        paths.NoteReportReceived(new FieldReport(0, (1UL << 63) | 6, 7, 720, 0, 0), expired.AddMilliseconds(20));
        Assert.False(paths[0].Dead);
        Assert.False(paths[0].ProbeOutstanding);
        Assert.False(paths.IsPeriodicReportDue(0, expired.AddMilliseconds(20), 0));
    }

    [Fact]
    public void FieldCodec_RoundTripsReportAndEvery()
    {
        byte[] value = FieldCodec.BuildReport(9, 0x8001000000000005UL, 12, 3456, 789, 42);
        Assert.True(FieldCodec.TryParseReport(value, out FieldReport report));
        Assert.Equal((byte)9, report.Path);
        Assert.Equal(0x8001000000000005UL, report.Counter);
        Assert.Equal(12UL, report.Packets);
        Assert.Equal(3456UL, report.Bytes);
        Assert.Equal(789UL, report.ReceivedAtMicros);
        Assert.Equal(42u, report.HoldMicros);
        Assert.False(FieldCodec.TryParseReport(value.AsSpan(0, 36), out _));
        value[0] = 16; Assert.False(FieldCodec.TryParseReport(value, out _));
        Assert.True(FieldCodec.TryParseEvery(FieldCodec.BuildEvery(250000), out uint every));
        Assert.Equal(250000u, every);
        Assert.Equal(6, FieldCodec.BuildEvery(250000).Length);
    }

    private static void FeedReports(SessionPaths paths, byte path, DateTime t0)
    {
        for (uint n = 0; n < 4; n++) paths.NoteSent(path, n, 100, t0.AddMilliseconds(-20 + n));
        ulong counter = (1UL << 63) | ((ulong)path << 56) | 3;
        paths.NoteReportReceived(new FieldReport(path, counter, 4, 400, 0, 0), t0);
        if (path == 0)
        {
            paths.NoteSent(0, 4, 100, t0.AddMilliseconds(-5));
            paths.NoteReportReceived(new FieldReport(0, (1UL << 63) | 4, 5, 500, 0, 0), t0.AddMilliseconds(1));
        }
    }
}
