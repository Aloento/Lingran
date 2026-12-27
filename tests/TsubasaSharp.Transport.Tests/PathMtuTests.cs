using Xunit;
namespace TsubasaSharp.Transport.Tests;

public class PathMtuTests
{
    private sealed class FakeClock
    {
        public TimeSpan Now;
    }

    private sealed class FakePath
    {
        public PathMtuWindow Window { get; init; } = new(312, 532);
        public int Mtu { get; init; } = 1452;
        public double Loss { get; init; }
        public Random Rng { get; init; } = new(99);
        public bool DropAll { get; set; }

        public bool Reachable(int wire) => wire <= Mtu && !Window.Contains(wire);

        public bool Arrives(int wire) =>
            !DropAll && Reachable(wire) && (Loss <= 0 || Rng.NextDouble() >= Loss);
    }

    private sealed class Rig
    {
        public Rig(PathMtuCalibrationSettings settings, FakePath? path = null)
        {
            Path = path ?? new FakePath();
            Cal = new PathMtuCalibrator(settings, Send, Results.Add);
        }

        public FakeClock Clock { get; } = new();
        public FakePath Path { get; }
        public PathMtuCalibrator Cal { get; }
        public List<(uint Generation, PathMtuProbeSpec[] Specs)> Requests { get; } = new();
        public List<PathMtuCalibrationResult> Results { get; } = new();
        public bool AutoRespond { get; set; } = true;
        public bool ThrowOnSend { get; set; }

        private void Send(uint generation, PathMtuProbeSpec[] specs)
        {
            Requests.Add((generation, specs.ToArray()));
            if (ThrowOnSend)
            {
                ThrowOnSend = false;
                throw new InvalidOperationException("send refused");
            }
            if (AutoRespond) Respond(generation, specs);
        }

        public void Respond(uint generation, PathMtuProbeSpec[] specs)
        {
            foreach (PathMtuProbeSpec spec in specs)
                for (int i = 0; i < spec.Count; i++)
                    if (Path.Arrives(spec.Size)) Cal.OnProbe(generation, spec.Size);
        }

        public bool Drive() => PathMtuTests.Drive(Cal, ref Clock.Now);
    }

    private static bool Drive(PathMtuCalibrator calibrator, ref TimeSpan now)
    {
        long before = calibrator.CompletedRuns;
        for (int i = 0; i < 50_000; i++)
        {
            calibrator.Tick(now);
            if (calibrator.CompletedRuns > before) return true;
            if (calibrator.Phase == PathMtuPhase.Idle && calibrator.CurrentGeneration == 0) return false;
            TimeSpan? due = calibrator.NextDue;
            if (due is null) return false;
            now = due.Value > now ? due.Value : now + TimeSpan.FromTicks(1);
        }
        throw new InvalidOperationException("calibration driver did not settle");
    }

    private static PathMtuCalibrationSettings Seeded(int seed, PathMtuCalibrationSettings? template = null) =>
        (template ?? new PathMtuCalibrationSettings()) with { Random = new Random(seed) };

    [Fact]
    public void CanonicalWindow_IsFoundToTheExactByte_AndScheduledAgain()
    {
        var rig = new Rig(Seeded(17));
        Assert.True(rig.Drive());

        PathMtuCalibrationResult result = Assert.Single(rig.Results);
        Assert.Equal(new PathMtuWindow(312, 532), result.Window);
        Assert.Equal(1452, result.MaxWire);
        Assert.True(result.Found);
        Assert.Equal(result.Window, rig.Cal.Window);
        Assert.Equal(1452, rig.Cal.MaxWire);
        Assert.True(rig.Cal.Found);
        Assert.Equal(1, rig.Cal.CompletedRuns);
        Assert.Equal(PathMtuPhase.Idle, rig.Cal.Phase);
        Assert.Equal(0u, rig.Cal.CurrentGeneration);
        Assert.Null(rig.Cal.LastSendFailure);

        Assert.NotEmpty(rig.Requests);
        Assert.DoesNotContain(rig.Requests, r => r.Generation == 0);
        Assert.Equal(rig.Requests.Count, rig.Requests.Select(r => r.Generation).Distinct().Count());
        Assert.All(rig.Requests, r => Assert.All(r.Specs, s => Assert.True(s.Size > 0 && s.Count > 0)));
        // The edge questions reached the exact byte boundaries of the window.
        Assert.Contains(rig.Requests, r => r.Specs.Any(s => s.Size == 312));
        Assert.Contains(rig.Requests, r => r.Specs.Any(s => s.Size == 532));

        TimeSpan? due = rig.Cal.NextDue;
        Assert.NotNull(due);
        TimeSpan interval = rig.Cal.Settings.Interval;
        long ticks = (due!.Value - rig.Clock.Now).Ticks;
        Assert.True(ticks >= (long)(interval.Ticks * 0.8) - 2, "next run is due too early");
        Assert.True(ticks <= (long)(interval.Ticks * 1.2) + 2, "next run is due too late");
    }

    [Fact]
    public void AllPassingSizes_ProduceInactiveWindow_AndNotFound()
    {
        var rig = new Rig(Seeded(3), new FakePath { Window = new PathMtuWindow(0, 0), Mtu = 1452 });
        Assert.True(rig.Drive());

        PathMtuCalibrationResult result = Assert.Single(rig.Results);
        Assert.False(result.Found);
        Assert.False(result.Window.IsActive);
        Assert.Equal(new PathMtuWindow(0, 0), result.Window);
        Assert.Equal(1452, result.MaxWire);
        Assert.Equal(1, rig.Cal.CompletedRuns);
        Assert.False(rig.Cal.Found);
        Assert.Equal(0u, rig.Cal.CurrentGeneration);
        // Nothing failed confirmation and no MTU discovery was requested: one sweep only.
        Assert.Single(rig.Requests);
    }

    [Fact]
    public void MtuDiscovery_FindsTheLargestPassingWireSize()
    {
        var path = new FakePath { Window = new PathMtuWindow(312, 532), Mtu = 900 };
        var rig = new Rig(Seeded(5, new PathMtuCalibrationSettings { DiscoverMtu = true }), path);
        Assert.True(rig.Drive());

        PathMtuCalibrationResult result = Assert.Single(rig.Results);
        Assert.Equal(new PathMtuWindow(312, 532), result.Window);
        Assert.Equal(900, result.MaxWire);
        Assert.True(result.Found);
        Assert.Equal(900, rig.Cal.MaxWire);
        Assert.Contains(rig.Requests, r => r.Specs.Any(s => s.Size == 1452));
        Assert.Contains(rig.Requests, r => r.Specs.Any(s => s.Size == 533));
        Assert.Contains(rig.Requests, r => r.Specs.Any(s => s.Size == 900));
    }

    [Fact]
    public void MtuDiscovery_WhenTheCeilingPasses_KeepsTheConfiguredCeiling()
    {
        var rig = new Rig(
            Seeded(6, new PathMtuCalibrationSettings { DiscoverMtu = true }),
            new FakePath { Window = new PathMtuWindow(312, 532), Mtu = 1452 });
        Assert.True(rig.Drive());

        PathMtuCalibrationResult result = Assert.Single(rig.Results);
        Assert.Equal(new PathMtuWindow(312, 532), result.Window);
        Assert.Equal(1452, result.MaxWire);
        Assert.Contains(rig.Requests, r => r.Specs.Any(s => s.Size == 1452));
        // The ceiling question was the last one: no MTU floor/binary search followed it.
        Assert.Contains(rig.Requests[^1].Specs, s => s.Size == 1452);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(7)]
    [InlineData(42)]
    public void LossyPath_ConfirmationFindsDropWindowExactly(int seed)
    {
        var path = new FakePath { Loss = 0.3, Rng = new Random(seed + 100) };
        var rig = new Rig(Seeded(seed), path);
        Assert.True(rig.Drive());

        PathMtuCalibrationResult result = Assert.Single(rig.Results);
        Assert.Equal(new PathMtuWindow(312, 532), result.Window);
        Assert.Equal(1452, result.MaxWire);
        Assert.True(result.Found);
        Assert.Equal(1, rig.Cal.CompletedRuns);
    }

    [Fact]
    public void ForgedStaleAndUnrequestedProbes_DoNotCount_AndDuplicatesAreBounded()
    {
        var rig = new Rig(Seeded(8));
        rig.AutoRespond = false;
        rig.Cal.Tick(rig.Clock.Now);
        Assert.Equal(PathMtuPhase.Coarse, rig.Cal.Phase);
        var first = Assert.Single(rig.Requests);
        uint generation = first.Generation;
        Assert.NotEqual(0u, generation);
        Assert.Equal(generation, rig.Cal.CurrentGeneration);

        foreach (PathMtuProbeSpec spec in first.Specs)
        {
            rig.Cal.OnProbe(generation + 1, spec.Size);
            rig.Cal.OnProbe(generation + 1000, spec.Size);
        }
        Assert.DoesNotContain(first.Specs, s => s.Size == 65535);
        rig.Cal.OnProbe(generation, 65535);
        rig.Cal.OnProbe(0, 50); // a Look notice, not a probe count

        rig.Clock.Now = rig.Cal.NextDue!.Value;
        rig.Cal.Tick(rig.Clock.Now);
        Assert.Equal(0, rig.Cal.CompletedRuns);
        Assert.Equal(2, rig.Requests.Count);
        Assert.Equal(PathMtuPhase.Coarse, rig.Cal.Phase);
        var second = rig.Requests[^1];
        Assert.NotEqual(generation, second.Generation);
        Assert.Equal(second.Generation, rig.Cal.CurrentGeneration);

        // Many copies of each reachable size: counts are capped at what was asked.
        foreach (PathMtuProbeSpec spec in second.Specs)
            for (int i = 0; i < spec.Count * 4; i++)
                if (rig.Path.Arrives(spec.Size)) rig.Cal.OnProbe(second.Generation, spec.Size);

        rig.Clock.Now = rig.Cal.NextDue!.Value;
        rig.Cal.Tick(rig.Clock.Now);
        Assert.Equal(0, rig.Cal.CompletedRuns);
        Assert.Equal(PathMtuPhase.Confirm, rig.Cal.Phase);

        rig.AutoRespond = true;
        rig.Clock.Now = rig.Cal.NextDue!.Value;
        Assert.True(rig.Drive());
        Assert.Equal(new PathMtuWindow(312, 532), Assert.Single(rig.Results).Window);
        Assert.Equal(1, rig.Cal.CompletedRuns);
        // The Look received during the run was answered by that run and did not shortcut the interval.
        Assert.True((rig.Cal.NextDue!.Value - rig.Clock.Now).Ticks >= (long)(rig.Cal.Settings.Interval.Ticks * 0.8) - 2);
    }

    [Fact]
    public void WatchedMode_WaitsForLook_AndRepeatedLooksRespectReadiness()
    {
        bool watching = true;
        var rig = new Rig(
            Seeded(9, new PathMtuCalibrationSettings { Watched = () => watching }),
            new FakePath { Window = new PathMtuWindow(0, 0), Mtu = 1452 });
        rig.Cal.Tick(rig.Clock.Now);
        Assert.Empty(rig.Requests);
        Assert.Equal(0, rig.Cal.CompletedRuns);
        Assert.Null(rig.Cal.NextDue);

        rig.Cal.Look();
        Assert.True(rig.Drive());
        Assert.False(Assert.Single(rig.Results).Found);
        Assert.Equal(1, rig.Cal.CompletedRuns);
        Assert.Null(rig.Cal.NextDue); // nobody needs a run, and nothing is watched

        TimeSpan completedAt = rig.Clock.Now;
        rig.Cal.Look();
        rig.Cal.Tick(completedAt + TimeSpan.FromSeconds(1));
        Assert.Equal(1, rig.Cal.CompletedRuns);
        Assert.Single(rig.Requests);
        Assert.Equal(0u, rig.Cal.CurrentGeneration);
        Assert.Equal(completedAt + TimeSpan.FromSeconds(12), rig.Cal.NextDue);

        rig.Clock.Now = rig.Cal.NextDue!.Value;
        Assert.True(rig.Drive());
        Assert.Equal(2, rig.Cal.CompletedRuns);
        Assert.Equal(2, rig.Results.Count);
    }

    [Fact]
    public void WatchedMode_FoundWindow_ReschedulesWithoutLook()
    {
        bool watching = true;
        var rig = new Rig(Seeded(10, new PathMtuCalibrationSettings { Watched = () => watching }));
        rig.Cal.Look();
        Assert.True(rig.Drive());
        Assert.True(rig.Cal.Found);
        Assert.Equal(1, rig.Cal.CompletedRuns);

        TimeSpan? due = rig.Cal.NextDue;
        Assert.NotNull(due);
        long ticks = (due!.Value - rig.Clock.Now).Ticks;
        long interval = rig.Cal.Settings.Interval.Ticks;
        Assert.InRange(ticks, (long)(interval * 0.8) - 2, (long)(interval * 1.2) + 2);

        rig.Clock.Now = due.Value;
        Assert.True(rig.Drive());
        Assert.Equal(2, rig.Cal.CompletedRuns);
    }

    [Fact]
    public void FailedRun_KeepsLastResult_AndBacksOff()
    {
        var rig = new Rig(Seeded(11, new PathMtuCalibrationSettings { RoundTimeout = TimeSpan.FromMilliseconds(100) }));
        Assert.True(rig.Drive());
        Assert.Equal(new PathMtuWindow(312, 532), rig.Cal.Window);
        Assert.Equal(1, rig.Cal.CompletedRuns);
        int requestsBefore = rig.Requests.Count;

        rig.Path.DropAll = true;
        rig.Clock.Now = rig.Cal.NextDue!.Value;
        Assert.False(rig.Drive());
        Assert.Equal(1, rig.Cal.CompletedRuns);
        Assert.Equal(new PathMtuWindow(312, 532), rig.Cal.Window);
        Assert.True(rig.Cal.Found);
        Assert.Equal(PathMtuPhase.Idle, rig.Cal.Phase);
        Assert.Equal(requestsBefore + 6, rig.Requests.Count); // six sweep attempts
        Assert.Equal(rig.Clock.Now + TimeSpan.FromSeconds(12), rig.Cal.NextDue);

        rig.Clock.Now = rig.Cal.NextDue!.Value;
        Assert.False(rig.Drive());
        Assert.Equal(requestsBefore + 12, rig.Requests.Count);
        Assert.Equal(rig.Clock.Now + TimeSpan.FromSeconds(24), rig.Cal.NextDue);
        Assert.Equal(1, rig.Cal.CompletedRuns);
        Assert.Equal(new PathMtuWindow(312, 532), rig.Cal.Window);
    }

    [Fact]
    public void SendFailure_IsRecorded_AndRoundStillTimesOut()
    {
        var rig = new Rig(Seeded(12));
        rig.ThrowOnSend = true;
        rig.Cal.Tick(rig.Clock.Now);

        Assert.IsType<InvalidOperationException>(rig.Cal.LastSendFailure);
        Assert.Equal(PathMtuPhase.Coarse, rig.Cal.Phase);
        Assert.Single(rig.Requests);
        Assert.Equal(rig.Clock.Now + rig.Cal.Settings.RoundTimeout, rig.Cal.NextDue);

        Assert.True(rig.Drive());
        Assert.Equal(new PathMtuWindow(312, 532), rig.Cal.Window);
        Assert.NotNull(rig.Cal.LastSendFailure);
    }

    [Fact]
    public async Task RunAsync_WaitsForLook_RejectsASecondRunner_AndStopsOnCancellation()
    {
        bool watching = true;
        var sent = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var path = new FakePath { Window = new PathMtuWindow(0, 0), Mtu = 1452 };
        var settings = new PathMtuCalibrationSettings
        {
            Random = new Random(13),
            Watched = () => watching,
            Repeat = 1,
            RoundTimeout = TimeSpan.FromMilliseconds(25),
            Interval = TimeSpan.FromMinutes(1),
            Sizes = new[] { 64, 128, 256 },
        };
        PathMtuCalibrator? calibrator = null;
        calibrator = new PathMtuCalibrator(settings, (generation, specs) =>
        {
            sent.TrySetResult();
            foreach (PathMtuProbeSpec spec in specs)
                for (int i = 0; i < spec.Count; i++)
                    if (path.Arrives(spec.Size)) calibrator!.OnProbe(generation, spec.Size);
        });

        using var cts = new CancellationTokenSource();
        Task running = calibrator.RunAsync(cts.Token);
        await Task.Delay(60);
        Assert.False(sent.Task.IsCompleted);
        calibrator.Look();
        await sent.Task.WaitAsync(TimeSpan.FromSeconds(5));
        DateTime deadline = DateTime.UtcNow + TimeSpan.FromSeconds(5);
        while (calibrator.CompletedRuns == 0 && DateTime.UtcNow < deadline) await Task.Delay(10);
        Assert.Equal(1, calibrator.CompletedRuns);
        Assert.False(calibrator.Found);
        Assert.Equal(PathMtuPhase.Idle, calibrator.Phase);

        await Assert.ThrowsAsync<InvalidOperationException>(() => calibrator.RunAsync());
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => running.WaitAsync(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public void Settings_NormalizeDefaultsAndBounds()
    {
        var clamped = new PathMtuCalibrator(
            new PathMtuCalibrationSettings
            {
                Sizes = new[] { 0, -1, 2000 },
                Repeat = 0,
                RoundTimeout = TimeSpan.Zero,
                Interval = TimeSpan.Zero,
                MinWire = 0,
                MaxWire = 0,
            },
            (_, _) => { });
        Assert.Equal(4, clamped.Settings.Repeat);
        Assert.Equal(TimeSpan.FromMilliseconds(500), clamped.Settings.RoundTimeout);
        Assert.Equal(TimeSpan.FromMinutes(4), clamped.Settings.Interval);
        Assert.Equal(56, clamped.Settings.MinWire);
        Assert.Equal(1452, clamped.Settings.MaxWire);
        Assert.Equal(new[] { 1452 }, clamped.Settings.Sizes!.ToArray());

        var defaults = new PathMtuCalibrator(new PathMtuCalibrationSettings { Sizes = Array.Empty<int>() }, (_, _) => { });
        Assert.Equal(PathMtuCalibrationSettings.DefaultSizes.ToArray(), defaults.Settings.Sizes!.ToArray());

        var raised = new PathMtuCalibrator(
            new PathMtuCalibrationSettings { MinWire = 2000, MaxWire = 1000 },
            (_, _) => { });
        Assert.Equal(2000, raised.Settings.MinWire);
        Assert.Equal(2000, raised.Settings.MaxWire);

        var capped = new PathMtuCalibrator(
            new PathMtuCalibrationSettings { Interval = TimeSpan.FromSeconds(1), RoundTimeout = TimeSpan.FromSeconds(5) },
            (_, _) => { });
        Assert.Equal(TimeSpan.FromSeconds(1), capped.Settings.RoundTimeout);
    }

    [Fact]
    public void Responder_EmitsExactSizedProbes_CapsBursts_AndSendsLookNotices()
    {
        var frames = new List<byte[]>();
        var responder = new PathMtuProbeResponder(frames.Add, overhead: 28, maxProbesPerRequest: 8, random: new Random(5));
        var request = new PathMtuProbeRequest(77, new[] { new PathMtuProbeSpec(300, 3), new PathMtuProbeSpec(1400, 3), new PathMtuProbeSpec(10, 2) });
        int count = responder.Respond(request);
        Assert.Equal(6, count); // wire 10 is below the overhead and is skipped
        Assert.Equal(count, frames.Count);
        var sizes = new List<ushort>();
        foreach (byte[] frame in frames)
        {
            Assert.True(PathMtuProbeCodec.TryParseProbe(frame, out PathMtuProbeFrame? probe));
            PathMtuProbeFrame parsed = probe!.Value;
            Assert.Equal(77u, parsed.Generation);
            Assert.Equal(parsed.Size, frame.Length + 28);
            sizes.Add(parsed.Size);
            Assert.Contains(parsed.Size, new ushort[] { 300, 1400 });
        }
        Assert.Equal(3, sizes.Count(s => s == 300));
        Assert.Equal(3, sizes.Count(s => s == 1400));

        var cappedFrames = new List<byte[]>();
        var capped = new PathMtuProbeResponder(cappedFrames.Add, overhead: 28, maxProbesPerRequest: 8, random: new Random(6));
        int cappedCount = capped.Respond(new PathMtuProbeRequest(9, new[] { new PathMtuProbeSpec(300, 200) }));
        Assert.Equal(8, cappedCount);
        Assert.Equal(8, cappedFrames.Count);
        Assert.All(cappedFrames, f => Assert.Equal(300, f.Length + 28));

        var notices = new List<byte[]>();
        var noticeResponder = new PathMtuProbeResponder(notices.Add, overhead: 28, random: new Random(7));
        int noticeCount = noticeResponder.SendLookNotice();
        Assert.Equal(PathMtuProbeResponder.LookNoticeProbes, noticeCount);
        Assert.Equal(noticeCount, notices.Count);
        foreach (byte[] frame in notices)
        {
            Assert.True(PathMtuProbeCodec.TryParseProbe(frame, out PathMtuProbeFrame? probe));
            PathMtuProbeFrame parsed = probe!.Value;
            Assert.Equal(0u, parsed.Generation);
            Assert.InRange(parsed.Size, (ushort)100, (ushort)199);
            Assert.Equal(parsed.Size, frame.Length + 28);
        }
        Assert.Throws<ArgumentOutOfRangeException>(() => noticeResponder.SendLookNotice(0));
        Assert.Throws<ArgumentOutOfRangeException>(() => capped.SendLookNotice(9));
        Assert.Throws<ArgumentException>(() => responder.Respond(new PathMtuProbeRequest(1, null!)));
    }

    [Fact]
    public void BidirectionalRoundTrip_UsesRealFrames_AndFindsEachDirectionsWindow()
    {
        var forward = new FakePath { Window = new PathMtuWindow(312, 532), Rng = new Random(21) };
        var backward = new FakePath { Window = new PathMtuWindow(260, 420), Rng = new Random(22) };
        PathMtuCalibrator? client = null;
        PathMtuCalibrator? server = null;
        var serverResponder = new PathMtuProbeResponder(
            frame =>
            {
                Assert.True(PathMtuProbeCodec.TryParseProbe(frame, out PathMtuProbeFrame? probe));
                PathMtuProbeFrame parsed = probe!.Value;
                Assert.Equal(parsed.Size, frame.Length + 28);
                if (backward.Arrives(parsed.Size)) client!.OnProbe(parsed);
            },
            overhead: 28,
            random: new Random(31));
        var clientResponder = new PathMtuProbeResponder(
            frame =>
            {
                Assert.True(PathMtuProbeCodec.TryParseProbe(frame, out PathMtuProbeFrame? probe));
                PathMtuProbeFrame parsed = probe!.Value;
                Assert.Equal(parsed.Size, frame.Length + 28);
                if (forward.Arrives(parsed.Size)) server!.OnProbe(parsed);
            },
            overhead: 28,
            random: new Random(32));

        client = new PathMtuCalibrator(
            new PathMtuCalibrationSettings { Random = new Random(23), Watched = () => true },
            (generation, specs) =>
            {
                byte[] encoded = PathMtuProbeCodec.BuildRequest(generation, specs);
                Assert.True(PathMtuProbeCodec.TryParseRequest(encoded, out PathMtuProbeRequest? request));
                Assert.NotNull(request);
                Assert.Equal(generation, request!.Generation);
                serverResponder.Respond(request);
            });
        server = new PathMtuCalibrator(
            new PathMtuCalibrationSettings { Random = new Random(24), Watched = () => true },
            (generation, specs) =>
            {
                byte[] encoded = PathMtuProbeCodec.BuildRequest(generation, specs);
                Assert.True(PathMtuProbeCodec.TryParseRequest(encoded, out PathMtuProbeRequest? request));
                Assert.NotNull(request);
                Assert.Equal(generation, request!.Generation);
                clientResponder.Respond(request);
            });

        client.Look();
        server.Look();
        TimeSpan clientNow = TimeSpan.Zero;
        Assert.True(Drive(client, ref clientNow));
        // The client calibrates the server-to-client path on which its probes return.
        Assert.Equal(new PathMtuWindow(260, 420), client.Window);
        Assert.Equal(1, client.CompletedRuns);
        Assert.Equal(0, server.CompletedRuns);

        TimeSpan serverNow = TimeSpan.Zero;
        Assert.True(Drive(server, ref serverNow));
        Assert.Equal(new PathMtuWindow(312, 532), server.Window);
        Assert.Equal(1, server.CompletedRuns);
        Assert.True(client.Found);
        Assert.True(server.Found);
    }

    [Fact]
    public void IPv6ReducedCeiling_FindsAnIPv6SizedWindowAndPathMtu()
    {
        int ceiling = PathMtuWire.MaxWireForFamily(PathMtuWire.DefaultMaxWire, ipv6: true);
        Assert.Equal(1432, ceiling);
        var path = new FakePath
        {
            Window = new PathMtuWindow(
                PathMtuWire.WireFromIpTotal(340, ipv6: true),
                PathMtuWire.WireFromIpTotal(560, ipv6: true)),
            Mtu = 1380,
        };
        var rig = new Rig(
            Seeded(14, new PathMtuCalibrationSettings { MaxWire = ceiling, MinWire = 48, DiscoverMtu = true }),
            path);
        Assert.True(rig.Drive());
        PathMtuCalibrationResult result = Assert.Single(rig.Results);
        Assert.Equal(new PathMtuWindow(292, 512), result.Window);
        Assert.Equal(1380, result.MaxWire);
        Assert.True(result.Found);
    }

    [Theory]
    [InlineData(2)]
    [InlineData(19)]
    [InlineData(58)]
    public void HeavyLoss_ConfirmationStillFindsTheWindowExactly(int seed)
    {
        var path = new FakePath { Loss = 0.6, Rng = new Random(seed + 200) };
        var rig = new Rig(Seeded(seed, new PathMtuCalibrationSettings { DiscoverMtu = true }), path);
        Assert.True(rig.Drive());

        PathMtuCalibrationResult result = Assert.Single(rig.Results);
        Assert.Equal(new PathMtuWindow(312, 532), result.Window);
        Assert.Equal(1452, result.MaxWire);
        Assert.True(result.Found);
        Assert.Equal(1, rig.Cal.CompletedRuns);
    }

    [Fact]
    public void SingleConfiguredSize_UsesTheReferenceSafelyDuringMtuDiscovery()
    {
        // One anchor leaves a single known-good size. Once the MTU floor lands on that
        // size, the paired test must not try to use it as its own reference.
        var path = new FakePath { Window = new PathMtuWindow(312, 532), Mtu = 900 };
        var rig = new Rig(
            Seeded(27, new PathMtuCalibrationSettings { Sizes = new[] { 56 }, DiscoverMtu = true }),
            path);
        Assert.True(rig.Drive());

        PathMtuCalibrationResult result = Assert.Single(rig.Results);
        Assert.False(result.Window.IsActive);
        Assert.Equal(900, result.MaxWire);
        Assert.True(result.Found);
        Assert.Contains(rig.Requests, r => r.Specs.Any(s => s.Size == 900));
    }
}
public class PathMtuWireTests
{
    private static PathMtuSizingParams Canonical(PathMtuPolicy policy = PathMtuPolicy.Auto) =>
        new(28, 3, 9, 1452, new PathMtuWindow(312, 532), policy);

    [Fact]
    public void CanonicalAuto_MatchesKnownVectors()
    {
        var p = Canonical();
        p.Validate();

        var a = p.Plan(100);
        Assert.Equal(new PathMtuChunk(0, 100, false, 103), Assert.Single(a));
        Assert.Equal(131, p.Wire(a[0].PadTo));

        var b = p.Plan(500);
        Assert.Equal(new PathMtuChunk(0, 500, false, 505), Assert.Single(b));
        Assert.Equal(533, p.Wire(b[0].PadTo));

        var c = p.Plan(2000);
        Assert.Equal(2, c.Count);
        Assert.Equal(new PathMtuChunk(0, 1415, true, 1424), c[0]);
        Assert.Equal(new PathMtuChunk(1415, 585, true, 594), c[1]);
        Assert.Equal(1452, p.Wire(c[0].PadTo));
        Assert.Equal(622, p.Wire(c[1].PadTo));
    }

    [Fact]
    public void CanonicalSplit_EmptyPayloadPadsFragAboveWindow()
    {
        // Window {30,100}: empty DATA wire=31 is in the window and Split forces FRAG;
        // the bare FRAG wire=37 is also in the window, so PadTo raises it to 101 wire.
        var p = new PathMtuSizingParams(28, 3, 9, 1452, new PathMtuWindow(30, 100), PathMtuPolicy.Split);
        var chunks = p.Plan(0);
        Assert.Equal(new PathMtuChunk(0, 0, true, 73), Assert.Single(chunks));
        Assert.Equal(101, p.Wire(chunks[0].PadTo));
    }

    [Fact]
    public void InWindowAutoPadsUp_ButPadUpErrorsWhenWindowReachesMtu()
    {
        var nearMtu = new PathMtuWindow(1200, 1452);
        var pad = new PathMtuSizingParams(28, 3, 9, 1452, nearMtu, PathMtuPolicy.PadUp);
        Assert.Throws<InvalidOperationException>(() => pad.Plan(1250));

        var auto = new PathMtuSizingParams(28, 3, 9, 1452, nearMtu, PathMtuPolicy.Auto);
        var chunks = auto.Plan(1250);
        Assert.Equal(2, chunks.Count);
        Assert.All(chunks, c => Assert.True(c.Frag));
        Assert.Equal(1162, chunks[0].Len);
        Assert.Equal(88, chunks[1].Len);
        Assert.All(chunks, c => Assert.True(auto.Wire(c.PadTo) <= 1199));
    }

    [Fact]
    public void SplitPolicy_SplitsEvenWhenThereIsRoomToPadUp()
    {
        var p = Canonical(PathMtuPolicy.Split);
        var chunk = Assert.Single(p.Plan(500)); // wire 531 lies in window [312,532]
        Assert.True(chunk.Frag);
        Assert.Equal(509, chunk.PadTo);
        Assert.Equal(537, p.Wire(chunk.PadTo));
    }

    [Fact]
    public void NoWindow_RespectsMtuAndSplitsOversizedPayload()
    {
        var p = new PathMtuSizingParams(28, 3, 9, 1400, default, PathMtuPolicy.Auto);
        p.Validate();
        Assert.Equal(new PathMtuChunk(0, 1300, false, 1303), Assert.Single(p.Plan(1300)));
        var chunks = p.Plan(2000);
        Assert.Equal(2, chunks.Count);
        Assert.Equal(1363, chunks[0].Len);
        Assert.Equal(637, chunks[1].Len);
        Assert.Equal(1400, p.Wire(chunks[0].PadTo));
        Assert.Equal(674, p.Wire(chunks[1].PadTo));
    }

    [Theory]
    [InlineData(0, true)]
    [InlineData(0, false)]
    [InlineData(1, true)]
    [InlineData(100, true)]
    [InlineData(500, true)]
    [InlineData(2000, true)]
    public void EveryChunkIsLegalAndCoversEveryPayloadByte(int appBytes, bool windowNearMtu)
    {
        PathMtuWindow win = windowNearMtu ? new PathMtuWindow(1200, 1452) : new PathMtuWindow(312, 532);
        foreach (PathMtuPolicy policy in Enum.GetValues<PathMtuPolicy>())
        {
            var p = new PathMtuSizingParams(28, 3, 9, 1452, win, policy);
            p.Validate();
            var chunks = p.Plan(appBytes);
            int next = 0;
            foreach (var c in chunks)
            {
                Assert.Equal(next, c.Off);
                Assert.True(c.Len >= 0);
                Assert.True(c.PadTo >= (c.Frag ? 9 : 3) + c.Len);
                int wire = p.Wire(c.PadTo);
                Assert.True(wire <= p.MaxWire, $"wire {wire} > max {p.MaxWire}");
                Assert.False(p.Window.Contains(wire), $"wire {wire} in {p.Window}");
                if (c.Frag) Assert.True(c.Len > 0 || chunks.Count == 1);
                next += c.Len;
            }
            Assert.Equal(appBytes, next);
            Assert.NotEmpty(chunks);
        }
    }

    [Fact]
    public void WideLowWindowAndNoWindow_AreAlsoLegalAcrossLargePayloads()
    {
        var cases = new[]
        {
            new PathMtuSizingParams(28, 3, 9, 1452, new PathMtuWindow(40, 700), PathMtuPolicy.Auto),
            new PathMtuSizingParams(28, 3, 9, 1400, default, PathMtuPolicy.Auto),
            new PathMtuSizingParams(28, 3, 9, 1452, new PathMtuWindow(1000, 1452), PathMtuPolicy.Split),
        };
        int[] apps = [0, 1, 17, 100, 500, 1000, 4096, 8192, 20000, 65000];
        foreach (var p in cases)
        {
            foreach (int app in apps)
            {
                var chunks = p.Plan(app);
                Assert.Equal(app, chunks.Sum(c => c.Len));
                foreach (var c in chunks)
                {
                    int wire = p.Wire(c.PadTo);
                    Assert.True(wire <= p.MaxWire);
                    Assert.False(p.Window.Contains(wire));
                }
            }
        }
    }

    [Fact]
    public void Validate_RejectsImpossibleParameters_AndNegativePayload()
    {
        Assert.Throws<ArgumentException>(() => new PathMtuSizingParams(28, 3, 9, PathMtuWire.MaxUdpPayload + 1, default).Validate());
        Assert.Throws<ArgumentException>(() => new PathMtuSizingParams(28, 3, 9, 37, default).Validate());
        Assert.Throws<ArgumentException>(() => new PathMtuSizingParams(28, 3, 9, 1452, new PathMtuWindow(10, 1452)).Validate());
        Assert.Throws<ArgumentOutOfRangeException>(() => Canonical().Plan(-1));
    }

    [Fact]
    public void AddressFamilyConversions_UseTheIPv4AndIPv6Headers()
    {
        Assert.Equal(28, PathMtuWire.Ipv4HeaderOverhead);
        Assert.Equal(48, PathMtuWire.Ipv6HeaderOverhead);
        Assert.Equal(20, PathMtuWire.Ipv6PathReduction);
        Assert.Equal(340, PathMtuWire.IpTotal(312));
        Assert.Equal(560, PathMtuWire.IpTotal(532));
        Assert.Equal(340, PathMtuWire.IpTotal(292, ipv6: true));
        Assert.Equal(312, PathMtuWire.WireFromIpTotal(340));
        Assert.Equal(292, PathMtuWire.WireFromIpTotal(340, ipv6: true));
        Assert.Equal(0, PathMtuWire.WireFromIpTotal(28));
        Assert.Equal(0, PathMtuWire.WireFromIpTotal(48, ipv6: true));
        Assert.Equal(1452, PathMtuWire.MaxWireForFamily());
        Assert.Equal(1452, PathMtuWire.MaxWireForFamily(1452, ipv6: false));
        Assert.Equal(1432, PathMtuWire.MaxWireForFamily(1452, ipv6: true));
        Assert.Equal(PathMtuWire.MaxUdpPayload, PathMtuWire.MaxWireForFamily(PathMtuWire.MaxUdpPayload));
        Assert.Equal(PathMtuWire.MaxUdpPayload - 20, PathMtuWire.MaxWireForFamily(PathMtuWire.MaxUdpPayload, ipv6: true));

        Assert.Throws<ArgumentOutOfRangeException>(() => PathMtuWire.MaxWireForFamily(20, ipv6: true));
        Assert.Throws<ArgumentOutOfRangeException>(() => PathMtuWire.MaxWireForFamily(PathMtuWire.MaxUdpPayload + 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => PathMtuWire.MaxWireForFamily(0));
        Assert.Throws<ArgumentOutOfRangeException>(() => PathMtuWire.IpTotal(-1));
        Assert.Throws<ArgumentOutOfRangeException>(() => PathMtuWire.WireFromIpTotal(27));
        Assert.Throws<ArgumentOutOfRangeException>(() => PathMtuWire.WireFromIpTotal(47, ipv6: true));
    }

    [Fact]
    public void Recompose_RebuildsThePayload_RegardlessOfChunkOrder()
    {
        var p = Canonical();
        byte[] payload = Enumerable.Range(0, 2000).Select(i => (byte)(i * 31 + 7)).ToArray();
        var chunks = p.Plan(payload.Length);
        Assert.Equal(2, chunks.Count);
        var parts = chunks.Select(c => new ReadOnlyMemory<byte>(payload, c.Off, c.Len)).ToArray();

        Assert.True(PathMtuWire.TryRecompose(chunks, parts, out byte[] rebuilt));
        Assert.Equal(payload, rebuilt);

        var reversedChunks = chunks.Reverse().ToArray();
        var reversedParts = parts.Reverse().ToArray();
        Assert.True(PathMtuWire.TryRecompose(reversedChunks, reversedParts, out byte[] reversed));
        Assert.Equal(payload, reversed);
    }

    [Fact]
    public void Recompose_RejectsGapsOverlapsBadLengthsAndImpossibleChunks()
    {
        var p = Canonical();
        byte[] payload = Enumerable.Range(0, 2000).Select(i => (byte)(i * 17 + 3)).ToArray();
        var chunks = p.Plan(payload.Length).ToArray();
        var parts = chunks.Select(c => new ReadOnlyMemory<byte>(payload, c.Off, c.Len)).ToArray();

        var gap = chunks.ToArray();
        gap[1] = gap[1] with { Off = gap[1].Off + 1 };
        Assert.False(PathMtuWire.TryRecompose(gap, parts, out _));

        var overlap = chunks.ToArray();
        overlap[1] = overlap[1] with { Off = overlap[1].Off - 1 };
        Assert.False(PathMtuWire.TryRecompose(overlap, parts, out _));

        var wrongLength = parts.ToArray();
        wrongLength[0] = wrongLength[0].Slice(1);
        Assert.False(PathMtuWire.TryRecompose(chunks, wrongLength, out _));

        Assert.False(PathMtuWire.TryRecompose(chunks, parts.Take(1).ToArray(), out _));
        Assert.False(PathMtuWire.TryRecompose(Array.Empty<PathMtuChunk>(), Array.Empty<ReadOnlyMemory<byte>>(), out _));

        var negativeOffset = new[] { new PathMtuChunk(-1, 1, false, 1) };
        Assert.False(PathMtuWire.TryRecompose(negativeOffset, new[] { new ReadOnlyMemory<byte>(new byte[1]) }, out _));
        var negativeLength = new[] { new PathMtuChunk(0, -1, false, 1) };
        Assert.False(PathMtuWire.TryRecompose(negativeLength, new[] { ReadOnlyMemory<byte>.Empty }, out _));
        var duplicated = new[] { new PathMtuChunk(0, 1, false, 1), new PathMtuChunk(0, 1, false, 1) };
        Assert.False(PathMtuWire.TryRecompose(duplicated, new[] { new ReadOnlyMemory<byte>(new byte[] { 1 }), new ReadOnlyMemory<byte>(new byte[] { 2 }) }, out _));
    }

    [Fact]
    public void Validate_RejectsNegativeOverheadAndEmptyHeadersAndUnknownPolicy()
    {
        Assert.Throws<ArgumentException>(() => new PathMtuSizingParams(-1, 3, 9, 1452, default).Validate());
        Assert.Throws<ArgumentException>(() => new PathMtuSizingParams(28, 0, 9, 1452, default).Validate());
        Assert.Throws<ArgumentException>(() => new PathMtuSizingParams(28, 3, 0, 1452, default).Validate());
        Assert.Throws<ArgumentException>(() => new PathMtuSizingParams(28, 3, 9, 1452, default, (PathMtuPolicy)99).Validate());
        Assert.Throws<ArgumentException>(() => new PathMtuSizingParams(28, 3, 9, 1452, new PathMtuWindow(-1, 10)).Validate());
    }
}

public class PathMtuProbeCodecTests
{
    [Fact]
    public void ProbeRequest_HasTheWireLayout_AndAcceptsFlagsAndPadding()
    {
        byte[] frame = PathMtuProbeCodec.BuildRequest(0x01020304, new[] { new PathMtuProbeSpec(312, 3), new PathMtuProbeSpec(532, 1) });
        Assert.Equal(12, frame.Length);
        Assert.Equal(new byte[] { 0x04, 0x01, 0x02, 0x03, 0x04, 0x02, 0x01, 0x38, 0x03, 0x02, 0x14, 0x01 }, frame);
        Assert.True(PathMtuProbeCodec.TryParseRequest(frame, out PathMtuProbeRequest? request));
        Assert.NotNull(request);
        Assert.Equal(0x01020304u, request!.Generation);
        Assert.Equal(new[] { new PathMtuProbeSpec(312, 3), new PathMtuProbeSpec(532, 1) }, request.Specs);

        byte[] padded = PathMtuProbeCodec.BuildRequest(9, new[] { new PathMtuProbeSpec(900, 2) }, padTo: 20);
        Assert.Equal(20, padded.Length);
        Assert.All(padded.AsSpan(9).ToArray(), b => Assert.Equal(0, b));
        Assert.True(PathMtuProbeCodec.TryParseRequest(padded, out PathMtuProbeRequest? parsed));
        Assert.Equal(new[] { new PathMtuProbeSpec(900, 2) }, parsed!.Specs);

        byte[] flagged = padded.ToArray();
        flagged[0] = (byte)(0xC0 | PathMtuProbeCodec.RequestType);
        Assert.True(PathMtuProbeCodec.TryParseRequest(flagged, out PathMtuProbeRequest? flaggedRequest));
        Assert.Equal(9u, flaggedRequest!.Generation);
    }

    [Fact]
    public void Probe_HasTheWireLayout_AndAcceptsPadding()
    {
        byte[] probe = PathMtuProbeCodec.BuildProbe(0x0A0B0C0D, 900, padTo: 20);
        Assert.Equal(20, probe.Length);
        Assert.Equal(new byte[] { 0x05, 0x0A, 0x0B, 0x0C, 0x0D, 0x03, 0x84 }, probe.AsSpan(0, 7).ToArray());
        Assert.All(probe.AsSpan(7).ToArray(), b => Assert.Equal(0, b));
        Assert.True(PathMtuProbeCodec.TryParseProbe(probe, out PathMtuProbeFrame? parsed));
        Assert.Equal(new PathMtuProbeFrame(0x0A0B0C0D, 900), parsed!.Value);

        byte[] minimal = PathMtuProbeCodec.BuildProbe(1, 533, padTo: -100);
        Assert.Equal(7, minimal.Length);
        Assert.True(PathMtuProbeCodec.TryParseProbe(minimal, out PathMtuProbeFrame? minimalParsed));
        Assert.Equal(new PathMtuProbeFrame(1, 533), minimalParsed!.Value);

        byte[] flagged = probe.ToArray();
        flagged[0] = (byte)(0xC0 | PathMtuProbeCodec.ProbeType);
        Assert.True(PathMtuProbeCodec.TryParseProbe(flagged, out _));
    }

    [Fact]
    public void Parsers_RejectShortOrWrongTypeOrTruncatedFrames()
    {
        Assert.False(PathMtuProbeCodec.TryParseProbe(new byte[6], out _));
        Assert.False(PathMtuProbeCodec.TryParseProbe(new byte[] { 0x04, 0, 0, 0, 0, 0, 0 }, out _));
        Assert.False(PathMtuProbeCodec.TryParseRequest(new byte[5], out _));
        Assert.False(PathMtuProbeCodec.TryParseRequest(new byte[] { 0x05, 0, 0, 0, 0, 0 }, out _));
        byte[] truncated = { 0x04, 0, 0, 0, 1, 2, 0x01, 0x38, 0x03 };
        Assert.False(PathMtuProbeCodec.TryParseRequest(truncated, out _));
    }

    [Fact]
    public void Request_RoundTripsTheMaximumSpecCount_AndRejectsMore()
    {
        PathMtuProbeSpec[] many = Enumerable.Range(0, 255)
            .Select(i => new PathMtuProbeSpec((ushort)(100 + i), (byte)(i % 7 + 1))).ToArray();
        byte[] big = PathMtuProbeCodec.BuildRequest(uint.MaxValue, many);
        Assert.Equal(6 + 3 * 255, big.Length);
        Assert.True(PathMtuProbeCodec.TryParseRequest(big, out PathMtuProbeRequest? request));
        Assert.Equal(255, request!.Specs.Length);
        Assert.Equal(many, request.Specs);
        Assert.Equal(uint.MaxValue, request.Generation);
        Assert.Throws<ArgumentException>(() =>
            PathMtuProbeCodec.BuildRequest(1, Enumerable.Repeat(new PathMtuProbeSpec(100, 1), 256).ToArray()));
    }

    [Fact]
    public void TryBuildProbeForWire_UsesTheWireTargetAndSkipsTargetsBelowTheProbeHeader()
    {
        Assert.True(PathMtuProbeCodec.TryBuildProbeForWire(42, 1452, 28, out byte[] wire));
        Assert.Equal(1424, wire.Length);
        Assert.True(PathMtuProbeCodec.TryParseProbe(wire, out PathMtuProbeFrame? frame));
        Assert.Equal(new PathMtuProbeFrame(42, 1452), frame!.Value);

        Assert.True(PathMtuProbeCodec.TryBuildProbeForWire(42, 35, 28, out byte[] minimal));
        Assert.Equal(7, minimal.Length);
        Assert.True(PathMtuProbeCodec.TryParseProbe(minimal, out PathMtuProbeFrame? minimalFrame));
        Assert.Equal(new PathMtuProbeFrame(42, 35), minimalFrame!.Value);

        Assert.False(PathMtuProbeCodec.TryBuildProbeForWire(42, 34, 28, out _));
        Assert.False(PathMtuProbeCodec.TryBuildProbeForWire(42, 10, 28, out _));
        Assert.False(PathMtuProbeCodec.TryBuildProbeForWire(42, 0, 0, out _));
        Assert.False(PathMtuProbeCodec.TryBuildProbeForWire(42, 65536, 0, out _));
        Assert.False(PathMtuProbeCodec.TryBuildProbeForWire(42, 100, -1, out _));
    }
}

public class PathMtuFieldsTests
{
    [Fact]
    public void ShapeValue_IsVersionThenWindowAndMaximum()
    {
        byte[] value = PathMtuFields.BuildShapeValue(new PathMtuWindow(312, 532), 1452, 7);
        Assert.Equal(8, PathMtuFields.ShapeValueSize);
        Assert.Equal(new byte[] { 0x00, 0x07, 0x01, 0x38, 0x02, 0x14, 0x05, 0xAC }, value);
        Assert.True(PathMtuFields.TryParseShapeValue(value, out PathMtuWindow window, out int maxWire, out ushort version));
        Assert.Equal(new PathMtuWindow(312, 532), window);
        Assert.Equal(1452, maxWire);
        Assert.Equal((ushort)7, version);

        var fields = new List<byte>();
        PathMtuFields.AppendShapeField(fields, window, maxWire, version);
        Assert.Equal(new byte[] { 0x11, 0x08, 0x00, 0x07, 0x01, 0x38, 0x02, 0x14, 0x05, 0xAC }, fields);
        var items = new List<FieldItem>();
        Assert.True(FieldCodec.TryReadAll(fields.ToArray(), items));
        FieldItem item = Assert.Single(items);
        Assert.Equal(PathMtuFields.ShapeTag, item.Tag);
        Assert.True(PathMtuFields.TryParseShapeField(item, out PathMtuWindow parsedWindow, out int parsedMaxWire, out ushort parsedVersion));
        Assert.Equal(window, parsedWindow);
        Assert.Equal(maxWire, parsedMaxWire);
        Assert.Equal(version, parsedVersion);
        Assert.False(PathMtuFields.TryParseShapeField(item with { Tag = FieldTags.Fec }, out _, out _, out _));
    }

    [Fact]
    public void ShapeValue_ClampsToU16_AndRejectsZeroVersionOrShortValues()
    {
        byte[] clamped = PathMtuFields.BuildShapeValue(new PathMtuWindow(-5, 70000), 70000, 1);
        Assert.Equal(new byte[] { 0x00, 0x01, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF }, clamped);
        Assert.Equal((ushort)0, PathMtuFields.ClampU16(-1));
        Assert.Equal((ushort)65535, PathMtuFields.ClampU16(70000));
        Assert.Equal((ushort)1452, PathMtuFields.ClampU16(1452));
        Assert.Throws<ArgumentOutOfRangeException>(() => PathMtuFields.BuildShapeValue(default, 1452, 0));

        Assert.False(PathMtuFields.TryParseShapeValue(new byte[7], out _, out _, out _));
        Assert.False(PathMtuFields.TryParseShapeValue(new byte[] { 0, 0, 0x01, 0x38, 0x02, 0x14, 0x05, 0xAC }, out _, out _, out _));

        byte[] value = PathMtuFields.BuildShapeValue(new PathMtuWindow(312, 532), 1452, 1);
        byte[] extended = value.Concat(new byte[] { 9, 9 }).ToArray();
        Assert.True(PathMtuFields.TryParseShapeValue(extended, out PathMtuWindow window, out int maxWire, out ushort version));
        Assert.Equal(new PathMtuWindow(312, 532), window);
        Assert.Equal(1452, maxWire);
        Assert.Equal((ushort)1, version);
        Assert.True(PathMtuFields.TryParseShapeValue(value, out _, out _));
    }

    [Fact]
    public void ChangeVersions_UseSerialU16OrderAndNeverAcceptZero()
    {
        Assert.True(PathMtuFields.IsNewerVersion(1, 0));
        Assert.False(PathMtuFields.IsNewerVersion(0, 0));
        Assert.False(PathMtuFields.IsNewerVersion(0, 1));
        Assert.True(PathMtuFields.IsNewerVersion(2, 1));
        Assert.False(PathMtuFields.IsNewerVersion(1, 2));
        Assert.False(PathMtuFields.IsNewerVersion(65535, 0));
        Assert.True(PathMtuFields.IsNewerVersion(1, 65535));
        Assert.True(PathMtuFields.IsNewerVersion(65535, 65534));
        Assert.False(PathMtuFields.IsNewerVersion(65534, 65535));
    }
}

public class PathMtuShaperTests
{
    private static PathMtuSizingParams Configured(PathMtuPolicy policy = PathMtuPolicy.Auto) =>
        new(28, 3, 9, 1452, default, policy);

    [Fact]
    public void Shaper_StartsAtTheConfiguredShape_AndPlansWithAcceptedShapes()
    {
        var shaper = new PathMtuShaper(Configured());
        Assert.Equal(Configured(), shaper.Configured);
        Assert.Equal(Configured(), shaper.Current);
        Assert.Equal(default(PathMtuWindow), shaper.Window);
        Assert.Equal(1452, shaper.MaxWire);

        Assert.True(shaper.TryApply(new PathMtuWindow(312, 532), 1452));
        Assert.Equal(new PathMtuWindow(312, 532), shaper.Window);
        PathMtuChunk chunk = Assert.Single(shaper.Plan(500));
        Assert.False(chunk.Frag);
        Assert.Equal(533, shaper.Current.Wire(chunk.PadTo));

        Assert.True(shaper.TryApply(default, 900));
        Assert.Equal(900, shaper.MaxWire);
        Assert.Equal(default(PathMtuWindow), shaper.Window);
        Assert.True(shaper.TryApply(new PathMtuWindow(312, 532), 0));
        Assert.Equal(900, shaper.MaxWire);
        Assert.Equal(new PathMtuWindow(312, 532), shaper.Window);
    }

    [Fact]
    public void Shaper_RejectsAnInvalidShape_AndKeepsThePreviousOne()
    {
        var shaper = new PathMtuShaper(Configured());
        Assert.True(shaper.TryApply(new PathMtuWindow(312, 532), 1452));
        PathMtuSizingParams accepted = shaper.Current;

        Assert.False(shaper.TryApply(new PathMtuWindow(312, 532), 65535)); // above MaxUdpPayload
        Assert.Equal(accepted, shaper.Current);
        Assert.False(shaper.TryApply(default, 37)); // no room beyond overhead + frag header
        Assert.Equal(accepted, shaper.Current);
        Assert.False(shaper.TryApply(new PathMtuWindow(10, 1452), 0)); // swallows every legal size
        Assert.Equal(accepted, shaper.Current);
        Assert.False(shaper.TryApply(new PathMtuWindow(-1, 10), 0));
        Assert.Equal(accepted, shaper.Current);

        Assert.True(shaper.TryApply(default, 900));
        Assert.Equal(900, shaper.MaxWire);
        Assert.Equal(default, shaper.Window);
        shaper.Reset();
        Assert.Equal(Configured(), shaper.Current);
        Assert.Equal(1452, shaper.MaxWire);
    }

    [Fact]
    public void Shaper_AcceptsAFullValidatedShape_AndConstructorRejectsUnusableOnes()
    {
        var shaper = new PathMtuShaper(Configured());
        var candidate = Configured(PathMtuPolicy.Split) with { Window = new PathMtuWindow(312, 532), MaxWire = 1432 };
        Assert.True(shaper.TryApply(candidate));
        Assert.Equal(candidate, shaper.Current);

        var invalid = candidate with { MaxWire = 30 };
        Assert.False(shaper.TryApply(invalid));
        Assert.Equal(candidate, shaper.Current);

        Assert.Throws<ArgumentException>(() => new PathMtuShaper(Configured() with { MaxWire = 10 }));
        Assert.Throws<ArgumentException>(() => new PathMtuShaper(Configured() with { Policy = (PathMtuPolicy)7 }));
        Assert.Throws<ArgumentException>(() => new PathMtuShaper(Configured() with { Window = new PathMtuWindow(10, 1452) }));
    }
}

public class PathMtuProbeResponderEdgeTests
{
    [Fact]
    public void Responder_SkipsTargetsThatCannotHoldTheProbeHeader_AndValidatesBounds()
    {
        var frames = new List<byte[]>();
        var responder = new PathMtuProbeResponder(frames.Add, overhead: 28, random: new Random(1));
        int emitted = responder.Respond(new PathMtuProbeRequest(5, new[]
        {
            new PathMtuProbeSpec(35, 1),
            new PathMtuProbeSpec(34, 1),
            new PathMtuProbeSpec(100, 1),
        }));
        Assert.Equal(2, emitted);
        Assert.Equal(2, frames.Count);
        foreach (byte[] frame in frames)
        {
            Assert.True(PathMtuProbeCodec.TryParseProbe(frame, out PathMtuProbeFrame? parsed));
            Assert.Equal(5u, parsed!.Value.Generation);
            Assert.Equal(parsed.Value.Size, frame.Length + 28);
            Assert.Contains(parsed.Value.Size, new ushort[] { 35, 100 });
        }
        Assert.Contains(frames, f => f.Length == 7);

        Assert.Throws<ArgumentOutOfRangeException>(() => new PathMtuProbeResponder(_ => { }, overhead: -1));
        Assert.Throws<ArgumentOutOfRangeException>(() => new PathMtuProbeResponder(_ => { }, maxProbesPerRequest: 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new PathMtuProbeResponder(_ => { }).SendLookNotice(-1));
        Assert.Throws<ArgumentNullException>(() => new PathMtuProbeResponder(null!));
    }
}

public class PathMtuCalibrationEdgeTests
{
    [Fact]
    public void LateProbesFromAFinishedQuestion_DoNotCountForTheNextOne()
    {
        var requests = new List<(uint Generation, PathMtuProbeSpec[] Specs)>();
        var cal = new PathMtuCalibrator(
            new PathMtuCalibrationSettings { Random = new Random(4), Repeat = 1, Sizes = new[] { 64, 128, 256 } },
            (generation, specs) => requests.Add((generation, specs.ToArray())));
        TimeSpan now = TimeSpan.Zero;
        cal.Tick(now);
        Assert.Single(requests);
        Assert.Equal(PathMtuPhase.Coarse, cal.Phase);
        var first = requests[0];

        now = cal.NextDue!.Value;
        cal.Tick(now);
        Assert.Equal(2, requests.Count);
        var second = requests[^1];
        Assert.NotEqual(first.Generation, second.Generation);
        foreach (PathMtuProbeSpec spec in second.Specs) cal.OnProbe(first.Generation, spec.Size);

        now = cal.NextDue!.Value;
        cal.Tick(now);
        Assert.Equal(3, requests.Count);
        Assert.Equal(PathMtuPhase.Coarse, cal.Phase);
        Assert.Equal(0, cal.CompletedRuns);
        Assert.NotEqual(second.Generation, requests[^1].Generation);

        cal.OnProbe(second.Generation, -5);
        cal.OnProbe(second.Generation, 70000);
        Assert.Equal(PathMtuPhase.Coarse, cal.Phase);
    }

    [Fact]
    public void GenerationZeroProbe_IsALookNotice_ThatWakesAWatchedCalibrator()
    {
        var requests = new List<(uint Generation, PathMtuProbeSpec[] Specs)>();
        var cal = new PathMtuCalibrator(
            new PathMtuCalibrationSettings { Random = new Random(5), Watched = () => true, Repeat = 1, Sizes = new[] { 64, 128, 256 } },
            (generation, specs) => requests.Add((generation, specs.ToArray())));
        cal.Tick(TimeSpan.FromSeconds(1));
        Assert.Empty(requests);
        Assert.Null(cal.NextDue);
        cal.OnProbe(0, 50);
        Assert.Equal(TimeSpan.MinValue, cal.NextDue);
        cal.Tick(TimeSpan.FromSeconds(1));
        Assert.Single(requests);
        Assert.NotEqual(0u, requests[0].Generation);
        Assert.Equal(PathMtuPhase.Coarse, cal.Phase);
    }
}
