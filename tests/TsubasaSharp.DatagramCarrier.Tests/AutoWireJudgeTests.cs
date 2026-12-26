using TsubasaSharp.DatagramCarrier;
using TsubasaSharp.Transport;
using Xunit;

namespace TsubasaSharp.DatagramCarrier.Tests;

public sealed class AutoWireJudgeTests
{
    private static readonly TimeSpan Tick = AutoWireJudge.TickInterval;
    private static readonly TimeSpan Rtt = TimeSpan.FromSeconds(2);

    private sealed class Driver
    {
        public AutoWireJudge Judge { get; } = new();
        public ulong Bytes { get; private set; }
        public ulong Streams { get; private set; }

        public AutoWireAction Next(ulong addBytes = 0, ulong addStreams = 0, TimeSpan? took = null,
            TimeSpan? rtt = null, bool lossy = false, bool silent = false, bool back = false, bool probeUp = false)
        {
            Bytes = checked(Bytes + addBytes);
            Streams = checked(Streams + addStreams);
            return Judge.Step(new AutoWireInput(Bytes, Streams, took ?? Tick, rtt ?? Rtt, lossy, silent, back, probeUp));
        }

        public void Fresh()
        {
            Assert.Equal(AutoWireAction.None, Next());
        }

        public void StartTransferProbe()
        {
            Fresh();
            Assert.Equal(AutoWireAction.None, Next(50_000, 50_000));
            Assert.Equal(AutoWireAction.None, Next(50_000, 50_000));
            Assert.Equal(AutoWireAction.None, Next(50_000, 50_000));
            Assert.Equal(AutoWireAction.StartProbe, Next(50_000, 50_000));
        }
    }

    [Fact]
    public void InitialState_IsSteadyOnUdp_WithFiveTickProbeWait()
    {
        AutoWireJudge judge = new();
        AutoWireSnapshot snapshot = judge.Snapshot();
        Assert.False(judge.UsesFakeTcp);
        Assert.Equal(AutoWirePhase.Steady, judge.Phase);
        Assert.Equal(0, judge.Age);
        Assert.False(judge.PeerUnanswered);
        Assert.Equal(0, judge.CooldownTicks);
        Assert.Equal(5, judge.ProbeWaitTicks);
        Assert.False(judge.HasFreshCount);
        Assert.Empty(snapshot.ObservedTicks);
        Assert.Empty(snapshot.TrialTicks);
        Assert.Equal(64, AutoWireJudge.HistoryTicks);
        Assert.Equal(4, AutoWireJudge.TrialTicks);
        Assert.Equal(2, AutoWireJudge.ConfirmTicks);
        Assert.Equal(2, AutoWireJudge.ProbeTicks);
        Assert.Equal(320, AutoWireJudge.MaxWaitTicks);
        Assert.Equal(44_800UL, AutoWireJudge.FirstFlightBytes);
    }

    [Fact]
    public void FirstStepIsFresh_SubsequentStepsEnterHistory()
    {
        Driver d = new();
        Assert.Equal(AutoWireAction.None, d.Next(100));
        Assert.True(d.Judge.HasFreshCount);
        Assert.Empty(d.Judge.Snapshot().ObservedTicks);
        Assert.Equal(AutoWireAction.None, d.Next(200));
        AutoWireTick tick = Assert.Single(d.Judge.Snapshot().ObservedTicks);
        Assert.Equal(200UL, tick.Bytes);
        Assert.Equal(Rtt, tick.Rtt);
        Assert.False(tick.Asked);
    }

    [Fact]
    public void TimingScaling_NormalizesBytesToTwoSecondTicks()
    {
        Driver d = new();
        d.Fresh();
        Assert.Equal(AutoWireAction.None, d.Next(1000, took: TimeSpan.FromSeconds(4)));
        Assert.Equal(500UL, d.Judge.Snapshot().ObservedTicks[^1].Bytes);
        Assert.Equal(AutoWireAction.None, d.Next(1000, took: TimeSpan.FromSeconds(1)));
        Assert.Equal(2000UL, d.Judge.Snapshot().ObservedTicks[^1].Bytes);
        Assert.Equal(AutoWireAction.None, d.Next(1000, took: TimeSpan.Zero));
        Assert.Equal(1000UL, d.Judge.Snapshot().ObservedTicks[^1].Bytes);
        Assert.Equal(AutoWireAction.None, d.Next(1000, took: TimeSpan.FromSeconds(-3)));
        Assert.Equal(1000UL, d.Judge.Snapshot().ObservedTicks[^1].Bytes);
        Assert.Equal(AutoWireAction.None, d.Next(0));
        Assert.Equal(0UL, d.Judge.Snapshot().ObservedTicks[^1].Bytes);
    }

    [Fact]
    public void TransferFlag_ScalesStreamBytesByMeasuredRoundTripAndIsStrict()
    {
        Driver d = new();
        d.Fresh();
        Assert.Equal(AutoWireAction.None, d.Next(50_000, 44_800));
        Assert.False(d.Judge.Snapshot().ObservedTicks[^1].Asked);
        Assert.Equal(AutoWireAction.None, d.Next(50_000, 44_801));
        Assert.True(d.Judge.Snapshot().ObservedTicks[^1].Asked);
        Assert.Equal(AutoWireAction.None, d.Next(100_000, 50_001, took: TimeSpan.FromSeconds(4)));
        Assert.False(d.Judge.Snapshot().ObservedTicks[^1].Asked);
        Assert.Equal(AutoWireAction.None, d.Next(50_000, 50_000, rtt: TimeSpan.Zero));
        Assert.False(d.Judge.Snapshot().ObservedTicks[^1].Asked);
        Assert.Equal(AutoWireAction.None, d.Next(50_000, 50_000, rtt: TimeSpan.FromSeconds(-1)));
        Assert.False(d.Judge.Snapshot().ObservedTicks[^1].Asked);
    }

    [Fact]
    public void ContinuousNonStreamTraffic_NeverStartsAProbe()
    {
        Driver d = new();
        d.Fresh();
        for (int i = 0; i < 200; i++)
            Assert.Equal(AutoWireAction.None, d.Next(1000));
        Assert.Equal(AutoWirePhase.Steady, d.Judge.Phase);
        Assert.False(d.Judge.UsesFakeTcp);
        Assert.Equal(64, d.Judge.ObservedTickCount);
    }

    [Fact]
    public void FourConsecutiveAskedTicks_StartAProbe_ThreeAreNotEnough()
    {
        Driver d = new();
        d.Fresh();
        Assert.Equal(AutoWireAction.None, d.Next(50_000, 50_000));
        Assert.Equal(AutoWireAction.None, d.Next(50_000, 50_000));
        Assert.Equal(AutoWireAction.None, d.Next(50_000, 50_000));
        Assert.Equal(AutoWirePhase.Steady, d.Judge.Phase);
        Assert.Equal(AutoWireAction.StartProbe, d.Next(50_000, 50_000));
        Assert.Equal(AutoWirePhase.Probing, d.Judge.Phase);
        Assert.Equal(4, d.Judge.ObservedTickCount);
        Assert.All(d.Judge.Snapshot().ObservedTicks, t => Assert.True(t.Asked));
    }

    [Fact]
    public void TransferWindow_UsesOnlyTheTrailingAskedTicks()
    {
        Driver d = new();
        d.Fresh();
        Assert.Equal(AutoWireAction.None, d.Next(1000));
        Assert.Equal(AutoWireAction.None, d.Next(1000));
        Assert.Equal(AutoWireAction.None, d.Next(1000));
        Assert.Equal(AutoWireAction.None, d.Next(50_000, 50_000));
        Assert.Equal(AutoWireAction.None, d.Next(50_000, 50_000));
        Assert.Equal(AutoWireAction.None, d.Next(50_000, 50_000));
        Assert.Equal(AutoWireAction.StartProbe, d.Next(50_000, 50_000));
        Assert.Equal(4, d.Judge.ObservedTickCount);
        Assert.All(d.Judge.Snapshot().ObservedTicks, t => Assert.True(t.Asked));
        Assert.All(d.Judge.Snapshot().ObservedTicks, t => Assert.True(t.Bytes > 0));
    }

    [Fact]
    public void NonAskedTail_BreaksTheTransferRun()
    {
        Driver d = new();
        d.Fresh();
        Assert.Equal(AutoWireAction.None, d.Next(50_000, 50_000));
        Assert.Equal(AutoWireAction.None, d.Next(50_000, 50_000));
        Assert.Equal(AutoWireAction.None, d.Next(50_000, 50_000));
        Assert.Equal(AutoWireAction.None, d.Next(1000));
        Assert.Equal(AutoWirePhase.Steady, d.Judge.Phase);
        Assert.False(d.Judge.Snapshot().ObservedTicks[^1].Asked);
        Assert.Equal(AutoWireAction.None, d.Next(50_000, 50_000));
        Assert.Equal(AutoWireAction.None, d.Next(50_000, 50_000));
        Assert.Equal(AutoWireAction.None, d.Next(50_000, 50_000));
        Assert.Equal(AutoWireAction.StartProbe, d.Next(50_000, 50_000));
    }

    [Fact]
    public void CarryingWindow_RequiresFourNonZeroBytesInARow()
    {
        Driver d = new();
        d.Fresh();
        Assert.Equal(AutoWireAction.None, d.Next(50_000, 50_000, lossy: true));
        Assert.Equal(AutoWireAction.None, d.Next(50_000, 50_000, lossy: true));
        Assert.Equal(AutoWireAction.None, d.Next(0, 50_000, lossy: true));
        Assert.Equal(AutoWireAction.None, d.Next(50_000, 50_000, lossy: true));
        Assert.Equal(AutoWireAction.None, d.Next(50_000, 50_000, lossy: true));
        Assert.Equal(AutoWireAction.None, d.Next(50_000, 50_000, lossy: true));
        Assert.Equal(AutoWirePhase.Steady, d.Judge.Phase);
        Assert.Equal(AutoWireAction.StartProbe, d.Next(50_000, 50_000, lossy: true));
    }

    [Fact]
    public void LossTrigger_StartsProbeAfterFourCarryingTicks_EvenWithoutAskedTransfer()
    {
        Driver d = new();
        d.Fresh();
        Assert.Equal(AutoWireAction.None, d.Next(1000, lossy: true));
        Assert.Equal(AutoWireAction.None, d.Next(1000, lossy: true));
        Assert.Equal(AutoWireAction.None, d.Next(1000, lossy: true));
        Assert.Equal(AutoWirePhase.Steady, d.Judge.Phase);
        Assert.Equal(AutoWireAction.StartProbe, d.Next(1000, lossy: true));
        Assert.Equal(AutoWirePhase.Probing, d.Judge.Phase);
    }

    [Fact]
    public void LossSignal_UsesOnePercentPlusTwoStandardErrors()
    {
        Assert.False(AutoWireJudge.IsLossSignal(0.01, 1_000_000));
        Assert.True(AutoWireJudge.IsLossSignal(0.011, 1_000_000));
        Assert.False(AutoWireJudge.IsLossSignal(0.05, 100));
        Assert.True(AutoWireJudge.IsLossSignal(0.15, 100));
        Assert.False(AutoWireJudge.IsLossSignal(0, 100));
        Assert.False(AutoWireJudge.IsLossSignal(double.NaN, 100));
        Assert.False(AutoWireJudge.IsLossSignal(0.2, 0));
        Assert.False(AutoWireJudge.IsLossSignal(0.2, -1));
        Assert.False(AutoWireJudge.IsLossSignal(1.1, 100));
        Assert.False(AutoWireJudge.IsLossSignal(0.2, double.PositiveInfinity));
    }

    [Fact]
    public void Probing_TwoTicksWithoutConnection_StopsAndBacksOffExponentially()
    {
        Driver d = new();
        d.StartTransferProbe();
        Assert.Equal(AutoWirePhase.Probing, d.Judge.Phase);
        Assert.Equal(AutoWireAction.None, d.Next());
        Assert.Equal(1, d.Judge.Age);
        Assert.Equal(AutoWireAction.StopProbe, d.Next());
        Assert.Equal(AutoWirePhase.Steady, d.Judge.Phase);
        Assert.Equal(5, d.Judge.CooldownTicks);
        Assert.Equal(10, d.Judge.ProbeWaitTicks);
        Assert.False(d.Judge.UsesFakeTcp);
        Assert.Equal(0, d.Judge.TrialTickCount);
    }

    [Fact]
    public void ProbeSuccess_TurnsOnFakeTcpAndClearsFreshTrial()
    {
        Driver d = new();
        d.StartTransferProbe();
        Assert.Equal(AutoWireAction.UseFakeTcp, d.Next(probeUp: true));
        Assert.True(d.Judge.UsesFakeTcp);
        Assert.Equal(AutoWirePhase.Trial, d.Judge.Phase);
        Assert.Equal(1, d.Judge.Age);
        Assert.False(d.Judge.HasFreshCount);
        Assert.Equal(0, d.Judge.TrialTickCount);
        Assert.Equal(AutoWireAction.None, d.Next());
        Assert.Equal(0, d.Judge.TrialTickCount);
        Assert.True(d.Judge.HasFreshCount);
        Assert.Equal(AutoWirePhase.Trial, d.Judge.Phase);
    }

    [Fact]
    public void ProbeSuccess_OnSecondProbeTick_AlsoStartsTrial()
    {
        Driver d = new();
        d.StartTransferProbe();
        Assert.Equal(AutoWireAction.None, d.Next());
        Assert.Equal(AutoWireAction.UseFakeTcp, d.Next(probeUp: true));
        Assert.True(d.Judge.UsesFakeTcp);
        Assert.Equal(AutoWirePhase.Trial, d.Judge.Phase);
    }

    [Fact]
    public void SilentUdp_InSteady_StartsProbeWithoutTrafficWindowOrCooldown()
    {
        Driver d = new();
        d.Fresh();
        Assert.Equal(AutoWireAction.StartProbe, d.Next(silent: true));
        Assert.Equal(AutoWirePhase.Probing, d.Judge.Phase);
        Assert.True(d.Judge.PeerUnanswered);
        Assert.False(d.Judge.UsesFakeTcp);
        Assert.Equal(0, d.Judge.Age);
    }

    [Fact]
    public void SilentUdp_ProbeFails_StopsWithoutIncreasingWait()
    {
        Driver d = new();
        d.Fresh();
        Assert.Equal(AutoWireAction.StartProbe, d.Next(silent: true));
        Assert.Equal(AutoWireAction.None, d.Next(silent: true));
        Assert.Equal(AutoWireAction.StopProbe, d.Next(silent: true));
        Assert.Equal(AutoWirePhase.Steady, d.Judge.Phase);
        Assert.True(d.Judge.PeerUnanswered);
        Assert.Equal(0, d.Judge.CooldownTicks);
        Assert.Equal(5, d.Judge.ProbeWaitTicks);
    }

    [Fact]
    public void SilentUdp_ProbeSuccess_MovesImmediatelyAndKeepsFallbackState()
    {
        Driver d = new();
        d.Fresh();
        Assert.Equal(AutoWireAction.StartProbe, d.Next(silent: true));
        Assert.Equal(AutoWireAction.UseFakeTcp, d.Next(probeUp: true, silent: true));
        Assert.True(d.Judge.UsesFakeTcp);
        Assert.Equal(AutoWirePhase.Steady, d.Judge.Phase);
        Assert.True(d.Judge.PeerUnanswered);
        Assert.Equal(5, d.Judge.CooldownTicks);
        Assert.Equal(10, d.Judge.ProbeWaitTicks);
        Assert.Equal(0, d.Judge.ObservedTickCount);
        Assert.False(d.Judge.HasFreshCount);
    }

    [Fact]
    public void SilentUdp_AnswersAgainDuringProbe_StopsProbeAndStaysOnUdp()
    {
        Driver d = new();
        d.Fresh();
        Assert.Equal(AutoWireAction.StartProbe, d.Next(silent: true));
        Assert.Equal(AutoWireAction.StopProbe, d.Next(silent: false));
        Assert.Equal(AutoWirePhase.Steady, d.Judge.Phase);
        Assert.False(d.Judge.UsesFakeTcp);
        Assert.Equal(0, d.Judge.CooldownTicks);
    }

    [Fact]
    public void UnresponsiveUdpStart_StaysOnFakeTcpUntilUdpComesBack()
    {
        AutoWireJudge judge = AutoWireJudge.CreateForUnresponsiveUdp();
        Assert.True(judge.UsesFakeTcp);
        Assert.True(judge.PeerUnanswered);
        Assert.Equal(AutoWirePhase.Steady, judge.Phase);
        Assert.Equal(AutoWireAction.None, judge.Step(new AutoWireInput(0, Silent: false, Back: false)));
        Assert.True(judge.UsesFakeTcp);
        Assert.True(judge.PeerUnanswered);
        AutoWireAction action = judge.Step(new AutoWireInput(0, Silent: false, Back: true));
        Assert.Equal(AutoWireAction.UseUdp, action);
        Assert.False(judge.UsesFakeTcp);
        Assert.False(judge.PeerUnanswered);
        Assert.Equal(5, judge.CooldownTicks);
        Assert.False(judge.HasFreshCount);
        Assert.Empty(judge.Snapshot().ObservedTicks);
    }

    [Fact]
    public void UnresponsiveUdpStart_FakeTcpGoingSilent_MovesToUdpAndBacksOffWait()
    {
        AutoWireJudge judge = AutoWireJudge.CreateForUnresponsiveUdp();
        Assert.Equal(AutoWireAction.UseUdp, judge.Step(new AutoWireInput(0, Silent: true, Back: true)));
        Assert.False(judge.UsesFakeTcp);
        Assert.Equal(AutoWirePhase.Steady, judge.Phase);
        Assert.True(judge.PeerUnanswered);
        Assert.Equal(5, judge.CooldownTicks);
        Assert.Equal(10, judge.ProbeWaitTicks);
    }

    [Fact]
    public void Cooldown_DelaysLossProbeUntilRestReachesZero()
    {
        Driver d = new();
        d.StartTransferProbe();
        d.Next();
        Assert.Equal(AutoWireAction.StopProbe, d.Next());
        Assert.Equal(5, d.Judge.CooldownTicks);
        Assert.Equal(AutoWireAction.None, d.Next(1000, lossy: true));
        Assert.Equal(4, d.Judge.CooldownTicks);
        Assert.Equal(AutoWireAction.None, d.Next(1000, lossy: true));
        Assert.Equal(3, d.Judge.CooldownTicks);
        Assert.Equal(AutoWireAction.None, d.Next(1000, lossy: true));
        Assert.Equal(2, d.Judge.CooldownTicks);
        Assert.Equal(AutoWireAction.None, d.Next(1000, lossy: true));
        Assert.Equal(1, d.Judge.CooldownTicks);
        Assert.Equal(AutoWireAction.StartProbe, d.Next(1000, lossy: true));
        Assert.Equal(0, d.Judge.CooldownTicks);
        Assert.Equal(AutoWirePhase.Probing, d.Judge.Phase);
    }

    [Fact]
    public void FailedProbeWait_DoublesUpToTheMaxAndNeverFalls()
    {
        Driver d = new();
        d.Fresh();
        int[] expectedWaits = { 10, 20, 40, 80, 160, 320, 320, 320 };
        foreach (int expected in expectedWaits)
        {
            int guard = 0;
            AutoWireAction action;
            do
            {
                action = d.Next(1000, lossy: true);
                Assert.True(++guard < 400, "probe did not start");
            } while (action != AutoWireAction.StartProbe);
            Assert.Equal(AutoWireAction.None, d.Next(lossy: true));
            Assert.Equal(AutoWireAction.StopProbe, d.Next(lossy: true));
            Assert.Equal(expected, d.Judge.ProbeWaitTicks);
            Assert.Equal(AutoWirePhase.Steady, d.Judge.Phase);
        }
    }

    [Fact]
    public void Trial_BetterBytesForFourTicks_MovesToConfirmThenBack()
    {
        Driver d = new();
        d.StartTransferProbe();
        Assert.Equal(AutoWireAction.UseFakeTcp, d.Next(probeUp: true));
        Assert.Equal(AutoWireAction.None, d.Next());
        for (int i = 0; i < 3; i++)
        {
            Assert.Equal(AutoWireAction.None, d.Next(60_000));
            Assert.Equal(i + 1, d.Judge.TrialTickCount);
            Assert.Equal(AutoWirePhase.Trial, d.Judge.Phase);
        }
        Assert.Equal(AutoWireAction.UseUdp, d.Next(60_000));
        Assert.Equal(AutoWirePhase.Confirm, d.Judge.Phase);
        Assert.Equal(0, d.Judge.Age);
        Assert.Equal(4, d.Judge.TrialTickCount);
        Assert.False(d.Judge.UsesFakeTcp);
        Assert.False(d.Judge.HasFreshCount);
        Assert.Equal(AutoWireAction.None, d.Next());
        Assert.Equal(0, d.Judge.Age);
        Assert.Equal(AutoWireAction.None, d.Next(10_000));
        Assert.Equal(1, d.Judge.Age);
        Assert.False(d.Judge.UsesFakeTcp);
        Assert.Equal(4, d.Judge.TrialTickCount);
        Assert.Equal(AutoWireAction.UseFakeTcp, d.Next(10_000));
        Assert.True(d.Judge.UsesFakeTcp);
        Assert.Equal(AutoWirePhase.Steady, d.Judge.Phase);
        Assert.Equal(320, d.Judge.CooldownTicks);
        Assert.Equal(0, d.Judge.TrialTickCount);
        Assert.Equal(4, d.Judge.ObservedTickCount);
        Assert.All(d.Judge.Snapshot().ObservedTicks, t => Assert.Equal(60_000UL, t.Bytes));
    }

    [Fact]
    public void Trial_FirstNonBetterTickCancelsAndRestartsMaxCooldown()
    {
        Driver d = new();
        d.StartTransferProbe();
        Assert.Equal(AutoWireAction.UseFakeTcp, d.Next(probeUp: true));
        Assert.Equal(AutoWireAction.None, d.Next());
        Assert.Equal(AutoWireAction.None, d.Next(60_000));
        Assert.Equal(1, d.Judge.TrialTickCount);
        Assert.Equal(AutoWireAction.UseUdp, d.Next(10_000));
        Assert.False(d.Judge.UsesFakeTcp);
        Assert.Equal(AutoWirePhase.Steady, d.Judge.Phase);
        Assert.Equal(320, d.Judge.CooldownTicks);
        Assert.Equal(0, d.Judge.TrialTickCount);
        Assert.False(d.Judge.HasFreshCount);
    }

    [Fact]
    public void Confirm_TrafficGrowth_ReturnsToOriginalWireWithoutAnotherMove()
    {
        Driver d = new();
        d.StartTransferProbe();
        Assert.Equal(AutoWireAction.UseFakeTcp, d.Next(probeUp: true));
        Assert.Equal(AutoWireAction.None, d.Next());
        for (int i = 0; i < 4; i++)
        {
            AutoWireAction action = d.Next(60_000);
            Assert.Equal(i == 3 ? AutoWireAction.UseUdp : AutoWireAction.None, action);
        }
        Assert.Equal(AutoWireAction.None, d.Next());
        Assert.Equal(AutoWireAction.None, d.Next(70_000));
        Assert.Equal(AutoWirePhase.Steady, d.Judge.Phase);
        Assert.False(d.Judge.UsesFakeTcp);
        Assert.Equal(320, d.Judge.CooldownTicks);
        Assert.Equal(0, d.Judge.TrialTickCount);
        Assert.Equal(6, d.Judge.ObservedTickCount);
    }

    [Fact]
    public void Confirm_OneWorseTickThenRecovery_DoesNotMoveButStillStartsMaxCooldown()
    {
        Driver d = new();
        d.StartTransferProbe();
        Assert.Equal(AutoWireAction.UseFakeTcp, d.Next(probeUp: true));
        Assert.Equal(AutoWireAction.None, d.Next());
        for (int i = 0; i < 4; i++) d.Next(60_000);
        Assert.Equal(AutoWireAction.None, d.Next());
        Assert.Equal(AutoWireAction.None, d.Next(10_000));
        Assert.Equal(1, d.Judge.Age);
        Assert.Equal(AutoWireAction.None, d.Next(70_000));
        Assert.Equal(AutoWirePhase.Steady, d.Judge.Phase);
        Assert.False(d.Judge.UsesFakeTcp);
        Assert.Equal(320, d.Judge.CooldownTicks);
        Assert.Equal(0, d.Judge.TrialTickCount);
    }

    [Fact]
    public void RttComparison_RequiresBeatByMoreThanObservedSpread()
    {
        (Driver Driver, AutoWireAction TrialAction) Run(TimeSpan trialRtt)
        {
            Driver d = new();
            d.Fresh();
            Assert.Equal(AutoWireAction.None, d.Next(100, rtt: TimeSpan.FromMilliseconds(100), lossy: true));
            Assert.Equal(AutoWireAction.None, d.Next(120, rtt: TimeSpan.FromMilliseconds(120), lossy: true));
            Assert.Equal(AutoWireAction.None, d.Next(110, rtt: TimeSpan.FromMilliseconds(110), lossy: true));
            Assert.Equal(AutoWireAction.StartProbe, d.Next(100, rtt: TimeSpan.FromMilliseconds(120), lossy: true));
            Assert.Equal(AutoWireAction.UseFakeTcp, d.Next(100, rtt: TimeSpan.FromMilliseconds(100), probeUp: true));
            Assert.Equal(AutoWireAction.None, d.Next());
            AutoWireAction action = d.Next(110, rtt: trialRtt);
            return (d, action);
        }

        (Driver win, AutoWireAction winAction) = Run(TimeSpan.FromMilliseconds(79));
        Assert.Equal(AutoWireAction.None, winAction);
        Assert.Equal(AutoWirePhase.Trial, win.Judge.Phase);
        Assert.Equal(1, win.Judge.TrialTickCount);
        Assert.True(win.Judge.UsesFakeTcp);

        (Driver lose, AutoWireAction loseAction) = Run(TimeSpan.FromMilliseconds(80));
        Assert.Equal(AutoWireAction.UseUdp, loseAction);
        Assert.Equal(AutoWirePhase.Steady, lose.Judge.Phase);
        Assert.False(lose.Judge.UsesFakeTcp);
        Assert.Equal(320, lose.Judge.CooldownTicks);
    }

    [Fact]
    public void RttComparison_NeedsBothSidesMeasured()
    {
        Driver d = new();
        d.Fresh();
        Assert.Equal(AutoWireAction.None, d.Next(100, rtt: TimeSpan.Zero, lossy: true));
        Assert.Equal(AutoWireAction.None, d.Next(100, rtt: TimeSpan.Zero, lossy: true));
        Assert.Equal(AutoWireAction.None, d.Next(100, rtt: TimeSpan.Zero, lossy: true));
        Assert.Equal(AutoWireAction.StartProbe, d.Next(100, rtt: TimeSpan.Zero, lossy: true));
        Assert.Equal(AutoWireAction.UseFakeTcp, d.Next(rtt: TimeSpan.Zero, probeUp: true));
        Assert.Equal(AutoWireAction.None, d.Next());
        Assert.Equal(AutoWireAction.UseUdp, d.Next(100, rtt: TimeSpan.FromMilliseconds(1)));
        Assert.False(d.Judge.UsesFakeTcp);
        Assert.Equal(320, d.Judge.CooldownTicks);
    }

    [Fact]
    public void ComparedBytes_GreaterThanHistoryMaxWinsRegardlessOfRtt()
    {
        Driver d = new();
        d.Fresh();
        Assert.Equal(AutoWireAction.None, d.Next(100, rtt: TimeSpan.Zero, lossy: true));
        Assert.Equal(AutoWireAction.None, d.Next(100, rtt: TimeSpan.Zero, lossy: true));
        Assert.Equal(AutoWireAction.None, d.Next(100, rtt: TimeSpan.Zero, lossy: true));
        Assert.Equal(AutoWireAction.StartProbe, d.Next(100, rtt: TimeSpan.Zero, lossy: true));
        Assert.Equal(AutoWireAction.UseFakeTcp, d.Next(probeUp: true));
        Assert.Equal(AutoWireAction.None, d.Next());
        for (int i = 0; i < 4; i++)
        {
            AutoWireAction action = d.Next(101, rtt: TimeSpan.Zero);
            Assert.Equal(i == 3 ? AutoWireAction.UseUdp : AutoWireAction.None, action);
        }
        Assert.Equal(AutoWirePhase.Confirm, d.Judge.Phase);
    }

    [Fact]
    public void WrongBytes_EvenWithFasterRtt_LosesTrial()
    {
        Driver d = new();
        d.Fresh();
        d.Next(100, rtt: TimeSpan.FromMilliseconds(100), lossy: true);
        d.Next(100, rtt: TimeSpan.FromMilliseconds(100), lossy: true);
        d.Next(100, rtt: TimeSpan.FromMilliseconds(100), lossy: true);
        Assert.Equal(AutoWireAction.StartProbe, d.Next(100, rtt: TimeSpan.FromMilliseconds(100), lossy: true));
        Assert.Equal(AutoWireAction.UseFakeTcp, d.Next(probeUp: true));
        Assert.Equal(AutoWireAction.None, d.Next());
        Assert.Equal(AutoWireAction.UseUdp, d.Next(99, rtt: TimeSpan.FromMilliseconds(1)));
        Assert.False(d.Judge.UsesFakeTcp);
    }

    [Fact]
    public void ConfirmWorse_UsesBytesOrMeasuredLongerRtt()
    {
        (Driver Driver, AutoWireAction SecondConfirm) Run(ulong confirmBytes, TimeSpan confirmRtt)
        {
            Driver d = new();
            d.StartTransferProbe();
            Assert.Equal(AutoWireAction.UseFakeTcp, d.Next(probeUp: true));
            Assert.Equal(AutoWireAction.None, d.Next());
            for (int i = 0; i < 4; i++)
                d.Next(60_000, rtt: TimeSpan.FromMilliseconds(100));
            Assert.Equal(AutoWirePhase.Confirm, d.Judge.Phase);
            Assert.Equal(AutoWireAction.None, d.Next());
            Assert.Equal(AutoWireAction.None, d.Next(confirmBytes, rtt: confirmRtt));
            AutoWireAction second = AutoWireAction.None;
            if (d.Judge.Phase == AutoWirePhase.Confirm)
                second = d.Next(confirmBytes, rtt: confirmRtt);
            return (d, second);
        }

        (Driver fewer, AutoWireAction fewerAction) = Run(59_999, TimeSpan.FromMilliseconds(100));
        Assert.Equal(AutoWireAction.UseFakeTcp, fewerAction);
        Assert.True(fewer.Judge.UsesFakeTcp);

        (Driver longer, AutoWireAction longerAction) = Run(60_000, TimeSpan.FromMilliseconds(101));
        Assert.Equal(AutoWireAction.UseFakeTcp, longerAction);
        Assert.True(longer.Judge.UsesFakeTcp);

        (Driver same, AutoWireAction sameAction) = Run(60_000, TimeSpan.FromMilliseconds(100));
        Assert.Equal(AutoWireAction.None, sameAction);
        Assert.False(same.Judge.UsesFakeTcp);
        Assert.Equal(320, same.Judge.CooldownTicks);

        (Driver unmeasured, AutoWireAction unmeasuredAction) = Run(60_000, TimeSpan.Zero);
        Assert.Equal(AutoWireAction.None, unmeasuredAction);
        Assert.False(unmeasured.Judge.UsesFakeTcp);

        (Driver more, AutoWireAction moreAction) = Run(60_001, TimeSpan.FromMilliseconds(999));
        Assert.Equal(AutoWireAction.None, moreAction);
        Assert.False(more.Judge.UsesFakeTcp);
    }

    [Fact]
    public void Pause_AddsAtLeastOneZeroSample_ScalesCooldown_AndMarksFresh()
    {
        Driver d = new();
        d.Fresh();
        d.Next(100);
        d.Next(100);
        int before = d.Judge.ObservedTickCount;
        d.Judge.Pause(TimeSpan.FromMilliseconds(100));
        Assert.Equal(before + 1, d.Judge.ObservedTickCount);
        Assert.False(d.Judge.HasFreshCount);
        Assert.Equal(0UL, d.Judge.Snapshot().ObservedTicks[^1].Bytes);
        Assert.Equal(AutoWireAction.None, d.Next(500));
        Assert.Equal(before + 1, d.Judge.ObservedTickCount);
        d.Judge.Pause(TimeSpan.FromMilliseconds(4999));
        Assert.Equal(before + 1 + 2, d.Judge.ObservedTickCount);
        d.Judge.Pause(TimeSpan.Zero);
        Assert.Equal(before + 1 + 3, d.Judge.ObservedTickCount);
        d.Judge.Pause(TimeSpan.FromSeconds(-3));
        Assert.Equal(before + 1 + 4, d.Judge.ObservedTickCount);
    }

    [Fact]
    public void Pause_ReducesRestToZero_AndKeepsOnlySixtyFourZeroes()
    {
        Driver d = new();
        d.StartTransferProbe();
        d.Next();
        Assert.Equal(AutoWireAction.StopProbe, d.Next());
        Assert.Equal(5, d.Judge.CooldownTicks);
        d.Judge.Pause(TimeSpan.FromSeconds(4));
        Assert.Equal(3, d.Judge.CooldownTicks);
        d.Judge.Pause(TimeSpan.FromHours(1));
        Assert.Equal(0, d.Judge.CooldownTicks);
        Assert.Equal(64, d.Judge.ObservedTickCount);
        Assert.All(d.Judge.Snapshot().ObservedTicks, t => Assert.Equal(0UL, t.Bytes));
        Assert.False(d.Judge.HasFreshCount);
    }

    [Fact]
    public void Pause_DoesNotStartTheNextCountAsAFreshStep()
    {
        Driver d = new();
        d.Fresh();
        d.Next(100);
        d.Judge.Pause(Tick);
        Assert.False(d.Judge.HasFreshCount);
        Assert.Equal(AutoWireAction.None, d.Next(100));
        Assert.True(d.Judge.HasFreshCount);
        Assert.Equal(AutoWireAction.None, d.Next(100));
        Assert.True(d.Judge.HasFreshCount);
    }

    [Fact]
    public void History_IsTrimmedToLastSixtyFourSamples_AndSnapshotsAreStable()
    {
        Driver d = new();
        d.Fresh();
        for (int i = 1; i <= 100; i++)
            Assert.Equal(AutoWireAction.None, d.Next((ulong)i));
        AutoWireSnapshot snapshot = d.Judge.Snapshot();
        Assert.Equal(64, snapshot.ObservedTicks.Count);
        Assert.Equal(37UL, snapshot.ObservedTicks[0].Bytes);
        Assert.Equal(100UL, snapshot.ObservedTicks[^1].Bytes);
        Assert.Equal(AutoWireAction.None, d.Next(1));
        Assert.Equal(64, snapshot.ObservedTicks.Count);
        Assert.Equal(37UL, snapshot.ObservedTicks[0].Bytes);
        Assert.Equal(64, d.Judge.ObservedTickCount);
        Assert.NotSame(snapshot.ObservedTicks, d.Judge.Snapshot().ObservedTicks);
    }

    [Fact]
    public void ActionWireFlag_MatchesTheSelectedWire()
    {
        Driver d = new();
        d.StartTransferProbe();
        Assert.False(d.Judge.UsesFakeTcp);
        Assert.Equal(AutoWireAction.UseFakeTcp, d.Next(probeUp: true));
        Assert.True(d.Judge.UsesFakeTcp);
        Assert.Equal(AutoWireAction.None, d.Next());
        Assert.Equal(AutoWireAction.UseUdp, d.Next(0));
        Assert.False(d.Judge.UsesFakeTcp);
        Assert.Equal(AutoWirePhase.Steady, d.Judge.Phase);
    }
}
