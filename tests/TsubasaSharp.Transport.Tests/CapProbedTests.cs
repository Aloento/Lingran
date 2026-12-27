using System.Reflection;
using TsubasaSharp.Crypto;
using Xunit;

namespace TsubasaSharp.Transport.Tests;

/// <summary>Deterministic codec, tracker and live-session coverage for v313 CapProbed report bitmaps and probe rounds.</summary>
public sealed class CapProbedTests
{
    private static readonly DateTime T0 = new(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    private static TransportOptions Options() => new()
    {
        Psk = TestSupport.Psk,
        UdpListenerEnabled = false,
        ReorderEnabled = false,
        RequireDeclaredSource = false,
        KeepaliveInterval = TimeSpan.FromDays(1),
        SessionIdleTimeout = TimeSpan.FromDays(1),
        PathMtuCalibrationEnabled = false,
        PathMtuDiscoveryEnabled = false,
    };

    [Fact]
    public void ReportCameCodec_RoundTripsBothWords_AndOldReportsStayWithoutCame()
    {
        const ulong low = 0x8000_0000_0000_0001UL;
        const ulong high = 0x0000_0000_0000_0002UL;
        byte[] wire = FieldCodec.BuildReportWithCame(3, 1234, 10, 5000, 77, 9, low, high);
        Assert.Equal(FieldCodec.ReportCameLength, wire.Length);
        Assert.True(FieldCodec.TryParseReport(wire, out FieldReport report));
        Assert.True(report.HasCame);
        Assert.Equal(low, report.Came);
        Assert.Equal(high, report.CameOlder);
        Assert.Equal((byte)3, report.Path);
        Assert.Equal(1234UL, report.Counter);

        byte[] old = FieldCodec.BuildReport(3, 1234, 10, 5000, 77, 9);
        Assert.Equal(FieldCodec.ReportLength, old.Length);
        Assert.True(FieldCodec.TryParseReport(old, out FieldReport bare));
        Assert.False(bare.HasCame);
        Assert.False(FieldCodec.TryParseReport(old.Concat(new byte[] { 0 }).ToArray(), out _));
    }

    [Fact]
    public void ProbeWireSizes_AreEightAscendingLengthsFromHalfToTheFailedSize()
    {
        IReadOnlyList<int> sizes = ProbedPathTracker.BuildProbeWireSizes(900);
        Assert.Equal(8, sizes.Count);
        Assert.Equal(450, sizes[0]);
        Assert.Equal(900, sizes[^1]);
        for (int i = 1; i < sizes.Count; i++) Assert.True(sizes[i] > sizes[i - 1]);
        Assert.Empty(ProbedPathTracker.BuildProbeWireSizes(20));
    }

    [Fact]
    public void Tracker_CompletesRound_FromCameBitmap_AndCapsAtLongestArrivedProbe()
    {
        var tracker = new ProbedPathTracker();
        Assert.True(tracker.TryBeginRound(0, 800, T0, out IReadOnlyList<int> sizes));
        Assert.Equal(8, sizes.Count);
        ulong c0 = (1UL << 63) | 10;
        for (int i = 0; i < sizes.Count; i++) tracker.RecordProbe(0, c0 + (ulong)i, sizes[i], ProbedPathTracker.UnsolicitedRound);

        // All but the largest came: bit 0 is c0+7 (the largest), bits 1..7 are c0+6 down to c0.
        ulong low = 0xFE;
        byte[] wire = FieldCodec.BuildReportWithCame(0, c0 + 7, 30, 9000, 100, 2, low, 0);
        Assert.True(FieldCodec.TryParseReport(wire, out FieldReport report));
        ProbedReportOutcome outcome = tracker.OnReport(0, report, T0.AddMilliseconds(10));
        Assert.True(outcome.CompletedRound);
        Assert.True(outcome.AnyCame);
        Assert.Equal(sizes[6], outcome.LongestCameWire);

        Assert.False(tracker.TryBeginRound(0, 800, T0.AddMilliseconds(100), out _));
        Assert.True(tracker.TryBeginRound(0, 800, T0.AddSeconds(3), out _));
    }

    [Fact]
    public void Tracker_NoCameReportCompletesRoundWithoutAnArrival_AndRoundsAreBounded()
    {
        var tracker = new ProbedPathTracker();
        ulong c0 = 1UL << 63;
        for (int round = 0; round < 3; round++)
        {
            DateTime now = T0.AddSeconds(round * 10);
            Assert.True(tracker.TryBeginRound(0, 700, now, out IReadOnlyList<int> sizes));
            tracker.RecordProbe(0, c0, sizes[0], ProbedPathTracker.UnsolicitedRound);
            byte[] wire = FieldCodec.BuildReportWithCame(0, c0, 2, 100, 1, 0, 0, 0);
            Assert.True(FieldCodec.TryParseReport(wire, out FieldReport report));
            ProbedReportOutcome outcome = tracker.OnReport(0, report, now.AddMilliseconds(20));
            Assert.True(outcome.CompletedRound);
            Assert.False(outcome.AnyCame);
        }
        Assert.False(tracker.TryBeginRound(0, 700, T0.AddSeconds(100), out _));
    }

    private static List<byte[]> WithSink(LatestSession session, Action action)
    {
        Type type = typeof(LatestSession);
        FieldInfo sinkField = type.GetField("_sink", BindingFlags.Instance | BindingFlags.NonPublic)!;
        FieldInfo activeField = type.GetField("_sinkActive", BindingFlags.Instance | BindingFlags.NonPublic)!;
        var sink = new List<byte[]>();
        sinkField.SetValue(session, sink);
        activeField.SetValue(session, true);
        try
        {
            action();
            return sink;
        }
        finally
        {
            activeField.SetValue(session, false);
            sinkField.SetValue(session, null);
        }
    }

    [Fact]
    public void Sessions_SendProbesOnRound0xffffffff_ReportCameBits_AndCapAtTheLongestArrival()
    {
        TransportOptions options = Options();
        ulong caps = LatestCapabilities.OfferedBy(options);
        Assert.NotEqual(0UL, caps & LatestCapabilities.CapProbed);
        byte[] c2s = Enumerable.Repeat((byte)0x61, 32).ToArray();
        byte[] s2c = Enumerable.Repeat((byte)0x62, 32).ToArray();
        const uint sessionId = 0x51A2B3C4u;
        var negotiated = new TransportNegotiatedSession(sessionId, true, caps, c2s, s2c);
        LatestSession client = LatestSession.Adopt(negotiated, options, T0, TimeSpan.FromMilliseconds(10));
        LatestSession server = LatestSession.Adopt(new TransportNegotiatedSession(sessionId, false, caps, c2s, s2c),
            options, T0, TimeSpan.FromMilliseconds(10));

        MethodInfo start = typeof(LatestSession).GetMethod("TryStartProbedRound", BindingFlags.Instance | BindingFlags.NonPublic)!;
        List<byte[]> probes = WithSink(client, () => start.Invoke(client, new object[] { T0, (byte)0, 900 }));
        Assert.Equal(8, probes.Count);
        Assert.Equal(new[] { 450, 514, 578, 642, 707, 771, 835, 900 }, probes.Select(p => p.Length).ToArray());

        // Decrypt the outgoing probes as the server to verify round, size and the final wants-report flag.
        var clientToServer = new PacketLayer(sessionId, client: false, shortHeaders: true);
        clientToServer.SetUpgradedKeys(c2s, s2c);
        ulong lastProbeCounter = 0;
        for (int i = 0; i < probes.Count; i++)
        {
            Assert.Equal(OpenResult.Ok, clientToServer.TryOpen(probes[i], out int phase, out ulong counter, out byte[]? plaintext, out byte path));
            Assert.Equal(1, phase);
            Assert.Equal(0, path);
            Assert.True(FrameCodec.TrySplitPlaintext(plaintext!, out ReadOnlySpan<byte> body, out _));
            Assert.True(PathMtuProbeCodec.TryParseProbe(body, out PathMtuProbeFrame? probe));
            Assert.Equal(ProbedPathTracker.UnsolicitedRound, probe!.Value.Generation);
            Assert.Equal(probes[i].Length, probe.Value.Size);
            Assert.Equal(i == probes.Count - 1, (body[0] & FrameTypes.FlagWant) != 0);
            lastProbeCounter = counter;
        }

        // Feed the probes to the peer: the final one asks for a report with the came bitmap.
        var replies = new List<byte[]>();
        for (int i = 0; i < probes.Count; i++)
            replies.AddRange(server.HandleDatagram(probes[i], T0.AddMilliseconds(10 + i)));
        Assert.NotEmpty(replies);
        var serverToClient = new PacketLayer(sessionId, client: true, shortHeaders: true);
        serverToClient.SetUpgradedKeys(c2s, s2c);
        FieldReport report = default;
        bool found = false;
        foreach (byte[] reply in replies)
        {
            if (serverToClient.TryOpen(reply, out _, out _, out byte[]? plaintext, out _) != OpenResult.Ok) continue;
            Assert.True(FrameCodec.TrySplitPlaintext(plaintext!, out _, out ReadOnlySpan<byte> fields));
            var items = new List<FieldItem>();
            if (!FieldCodec.TryReadAll(fields, items)) continue;
            foreach (FieldItem item in items)
            {
                if (item.Tag == FieldTags.Report && FieldCodec.TryParseReport(item.Value, out FieldReport candidate))
                {
                    report = candidate;
                    found = true;
                }
            }
        }
        Assert.True(found);
        Assert.True(report.HasCame);
        Assert.Equal(FieldCodec.ReportCameLength, 53);
        Assert.Equal(lastProbeCounter, report.Counter);
        Assert.Equal(0xFFUL, report.Came & 0xFFUL);
        Assert.Equal(0UL, report.CameOlder);

        // Deliver the report to the initiator: its tracker matches all eight arrivals and caps at 900.
        Assert.Equal(1452, client.PathMtuStatistics.MaxWire);
        foreach (byte[] reply in replies) client.HandleDatagram(reply, T0.AddMilliseconds(30));
        Assert.Equal(900, client.PathMtuStatistics.MaxWire);
        Assert.Equal(900, client.PathMtuStatistics.EffectiveMaxWire);
        Assert.True(client.PathMtuStatistics.ShapeDeclarationsSent >= 1);
    }

    [Fact]
    public void PeerWithoutCapProbed_ThreeSameVanishedReports_CapSendsAt1220()
    {
        TransportOptions options = Options() with { CapProbedEnabled = false };
        Assert.Equal(0UL, LatestCapabilities.OfferedBy(options) & LatestCapabilities.CapProbed);
        byte[] c2s = Enumerable.Repeat((byte)0x61, 32).ToArray();
        byte[] s2c = Enumerable.Repeat((byte)0x62, 32).ToArray();
        const uint sessionId = 0x51A2B3C5u;
        ulong caps = LatestCapabilities.OfferedBy(options);
        LatestSession client = LatestSession.Adopt(new TransportNegotiatedSession(sessionId, true, caps, c2s, s2c),
            options, T0, TimeSpan.FromMilliseconds(10));
        MethodInfo vanished = typeof(LatestSession).GetMethod("OnPathMtuVanished", BindingFlags.Instance | BindingFlags.NonPublic)!;
        for (int i = 0; i < 2; i++) vanished.Invoke(client, new object[] { T0.AddSeconds(i), (byte)0, 900 });
        Assert.Equal(1452, client.PathMtuStatistics.MaxWire);
        vanished.Invoke(client, new object[] { T0.AddSeconds(2), (byte)0, 900 });
        Assert.Equal(1220, client.PathMtuStatistics.MaxWire);
        Assert.False(client.SupportsCapProbed);
    }
}
