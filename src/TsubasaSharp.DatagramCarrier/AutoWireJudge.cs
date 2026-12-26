namespace TsubasaSharp.DatagramCarrier;

/// <summary>Where the automatic carrier decision currently is.</summary>
public enum AutoWirePhase
{
    Steady,
    Probing,
    Trial,
    Confirm,
}

/// <summary>An instruction for the session-side owner of the carrier paths.</summary>
public enum AutoWireAction
{
    None,
    /// <summary>Open or revive the fake-TCP path and wait for it to receive something.</summary>
    StartProbe,
    /// <summary>The probe is no longer wanted; a late result can still satisfy the next check.</summary>
    StopProbe,
    /// <summary>Make the fake-TCP path the session's traffic wire.</summary>
    UseFakeTcp,
    /// <summary>Return the session's traffic to UDP.</summary>
    UseUdp,
}

/// <summary>One normalized sample of the wire the session is keeping.</summary>
public readonly record struct AutoWireTick(ulong Bytes, TimeSpan Rtt, bool Asked);

/// <summary>
/// Counts seen by the automatic carrier judge. Bytes and Streams are cumulative for the
/// lifetime of the session; Took is the elapsed time since the previous call (zero or
/// negative means one nominal tick). The flags describe the paths at this step.
/// </summary>
public readonly record struct AutoWireInput(
    ulong Bytes,
    ulong Streams = 0,
    TimeSpan Took = default,
    TimeSpan Rtt = default,
    bool Lossy = false,
    bool Silent = false,
    bool Back = false,
    bool ProbeUp = false);

/// <summary>An immutable view of the judge state, including the retained samples.</summary>
public sealed record AutoWireSnapshot(
    bool UsesFakeTcp,
    AutoWirePhase Phase,
    int Age,
    bool PeerUnanswered,
    int CooldownTicks,
    int ProbeWaitTicks,
    bool HasFreshCount,
    IReadOnlyList<AutoWireTick> ObservedTicks,
    IReadOnlyList<AutoWireTick> TrialTicks);

/// <summary>
/// Pure automatic carrier selection for a session that initially uses UDP and may add a
/// fake-TCP wire. A transfer must run continuously for four ticks before UDP is probed;
/// loss or silence is also a reason to probe. The other wire must beat four consecutive
/// ticks of the kept wire, then the kept wire is watched for two ticks before a move is
/// committed. All state transitions are deterministic and driven only by <see cref="Step"/>.
/// </summary>
public sealed class AutoWireJudge
{
    /// <summary>Nominal interval of one judge tick.</summary>
    public static TimeSpan TickInterval { get; } = TimeSpan.FromSeconds(2);
    /// <summary>Number of samples in the kept wire's rolling history.</summary>
    public const int HistoryTicks = 64;
    /// <summary>Number of exceptional ticks required to win a trial.</summary>
    public const int TrialTicks = 4;
    /// <summary>Number of lost-wire ticks that confirm returning to the trial wire.</summary>
    public const int ConfirmTicks = 2;
    /// <summary>Number of ticks in one transfer window.</summary>
    public const int CarriedTicks = 4;
    /// <summary>Number of ticks a fake-TCP probe may take.</summary>
    public const int ProbeTicks = 2;
    /// <summary>Initial cooldown after a look that did not win.</summary>
    public const int FirstWaitTicks = 1 + TrialTicks;
    /// <summary>Upper bound of the exponential probe cooldown and of a post-trial rest.</summary>
    public const int MaxWaitTicks = HistoryTicks * FirstWaitTicks;
    /// <summary>Bytes a path is given before its rate is known (32 segments of 1400 bytes).</summary>
    public const ulong FirstFlightBytes = 32UL * 1400UL;
    /// <summary>Absolute loss margin in the upstream path-loss comparison.</summary>
    public const double LeastLoss = 0.01;

    private readonly List<AutoWireTick> _observed = new(HistoryTicks);
    private readonly List<AutoWireTick> _trial = new(TrialTicks);
    private ulong _lastBytes;
    private ulong _lastStreams;
    private bool _counted;
    private int _wait;
    private int _rest;
    private bool _dead;
    private int _age;

    public AutoWireJudge()
    {
        _wait = FirstWaitTicks;
    }

    private AutoWireJudge(bool startsOnFakeTcp) : this()
    {
        UsesFakeTcp = startsOnFakeTcp;
        _dead = startsOnFakeTcp;
    }

    /// <summary>
    /// Starts the judge for a session whose first path was created because UDP had not
    /// answered: fake-TCP is already the carried wire and is treated as unanswered until
    /// UDP comes back.
    /// </summary>
    public static AutoWireJudge CreateForUnresponsiveUdp() => new(startsOnFakeTcp: true);

    /// <summary>The wire currently selected for session traffic.</summary>
    public bool UsesFakeTcp { get; private set; }
    public AutoWirePhase Phase { get; private set; }
    public int Age => _age;
    /// <summary>True when the active wire stopped answering.</summary>
    public bool PeerUnanswered => _dead;
    /// <summary>Ticks until another look may start (decremented by each Step).</summary>
    public int CooldownTicks => _rest;
    /// <summary>Cooldown assigned to a failed probe; doubles on each subsequent failed probe.</summary>
    public int ProbeWaitTicks => _wait;
    public bool HasFreshCount => _counted;
    public int ObservedTickCount => _observed.Count;
    public int TrialTickCount => _trial.Count;

    public AutoWireSnapshot Snapshot() => new(
        UsesFakeTcp, Phase, _age, _dead, _rest, _wait, _counted,
        _observed.ToArray(), _trial.ToArray());

    /// <summary>
    /// Reports a period in which no judge step was taken. The elapsed whole ticks
    /// reduce the cooldown and are added to history as zero-byte samples (at least one,
    /// capped at the history size); the next step is not a fresh count.
    /// </summary>
    public void Pause(TimeSpan elapsed)
    {
        long wholeTicks = elapsed.Ticks / TickInterval.Ticks;
        long remaining = (long)_rest - wholeTicks;
        _rest = remaining <= 0 ? 0 : remaining > int.MaxValue ? int.MaxValue : (int)remaining;
        int zeroSamples = (int)Math.Clamp(wholeTicks, 1, HistoryTicks);
        for (int i = 0; i < zeroSamples; i++)
            _observed.Add(new AutoWireTick(0, TimeSpan.Zero, false));
        TrimObserved();
        _counted = false;
    }

    /// <summary>Consumes one tick of counts and returns the action the path owner must take.</summary>
    public AutoWireAction Step(AutoWireInput input)
    {
        bool fresh = !_counted;
        long intervalTicks = TickInterval.Ticks;
        long tookTicks = input.Took <= TimeSpan.Zero ? intervalTicks : input.Took.Ticks;
        ulong bytesDelta = unchecked(input.Bytes - _lastBytes);
        ulong streamsDelta = unchecked(input.Streams - _lastStreams);
        double scaled = (double)bytesDelta * intervalTicks / tookTicks;
        ulong normalizedBytes = scaled <= 0 ? 0 : scaled >= ulong.MaxValue ? ulong.MaxValue : (ulong)scaled;
        bool asked = (double)streamsDelta * input.Rtt.Ticks / tookTicks > FirstFlightBytes;
        AutoWireTick tick = new(normalizedBytes, input.Rtt, asked);
        _lastBytes = input.Bytes;
        _lastStreams = input.Streams;
        _counted = true;
        if (_rest > 0) _rest--;
        if (Phase != AutoWirePhase.Trial && !fresh)
        {
            _observed.Add(tick);
            TrimObserved();
        }

        switch (Phase)
        {
            case AutoWirePhase.Steady:
                if (!input.Silent)
                {
                    if (UsesFakeTcp && _dead)
                    {
                        if (!input.Back) return AutoWireAction.None;
                        _dead = false;
                        _observed.Clear();
                        _rest = FirstWaitTicks;
                        return Move();
                    }
                    if (_rest > 0 || !Carrying(_observed)) return AutoWireAction.None;
                    if (!UsesFakeTcp && !input.Lossy)
                    {
                        int start = TrailingTransferStart(_observed);
                        if (_observed.Count - start < TrialTicks) return AutoWireAction.None;
                        if (start > 0) _observed.RemoveRange(0, start);
                    }
                }
                _dead = input.Silent;
                if (UsesFakeTcp) return BeginTrial();
                Phase = AutoWirePhase.Probing;
                _age = 0;
                return AutoWireAction.StartProbe;

            case AutoWirePhase.Probing:
                _age++;
                if (_dead && !input.Silent)
                {
                    Phase = AutoWirePhase.Steady;
                    return AutoWireAction.StopProbe;
                }
                if (input.ProbeUp) return BeginTrial();
                if (_age >= ProbeTicks)
                {
                    EndLook(trial: false);
                    return AutoWireAction.StopProbe;
                }
                return AutoWireAction.None;

            case AutoWirePhase.Trial:
                if (fresh) return AutoWireAction.None;
                Span(_observed, out AutoWireTick low, out AutoWireTick high);
                if (!Better(tick, low, high))
                {
                    EndLook(trial: true);
                    return Move();
                }
                _trial.Add(tick);
                if (_trial.Count == TrialTicks)
                {
                    Phase = AutoWirePhase.Confirm;
                    _age = 0;
                    return Move();
                }
                return AutoWireAction.None;

            case AutoWirePhase.Confirm:
                if (fresh) return AutoWireAction.None;
                Span(_trial, out low, out high);
                _age++;
                bool doesWorse = Worse(tick, low, high);
                if (doesWorse && _age < ConfirmTicks) return AutoWireAction.None;
                Phase = AutoWirePhase.Steady;
                _rest = MaxWaitTicks;
                if (doesWorse)
                {
                    _observed.Clear();
                    _observed.AddRange(_trial);
                    _trial.Clear();
                    return Move();
                }
                _trial.Clear();
                return AutoWireAction.None;
        }
        return AutoWireAction.None;
    }

    /// <summary>
    /// The automatic-wire loss trigger: a measured loss is actionable when it exceeds
    /// 1% plus twice the binomial standard error at the measured packet count.
    /// The caller applies this to either direction of an active path.
    /// </summary>
    public static bool IsLossSignal(double loss, double measuredPackets)
    {
        if (!double.IsFinite(loss) || !double.IsFinite(measuredPackets) || measuredPackets <= 0 || loss <= 0 || loss > 1)
            return false;
        return loss > LeastLoss + 2 * Math.Sqrt(loss * (1 - loss) / measuredPackets);
    }

    private AutoWireAction BeginTrial()
    {
        Phase = AutoWirePhase.Trial;
        _trial.Clear();
        if (_dead)
        {
            Phase = AutoWirePhase.Steady;
            _observed.Clear();
            _rest = FirstWaitTicks;
            _wait = 2 * FirstWaitTicks;
        }
        return Move();
    }

    private AutoWireAction Move()
    {
        UsesFakeTcp = !UsesFakeTcp;
        _counted = false;
        return UsesFakeTcp ? AutoWireAction.UseFakeTcp : AutoWireAction.UseUdp;
    }

    private void EndLook(bool trial)
    {
        Phase = AutoWirePhase.Steady;
        _trial.Clear();
        if (_dead) return;
        if (trial)
        {
            _rest = MaxWaitTicks;
        }
        else
        {
            _rest = _wait;
            _wait = Math.Min(2 * _wait, MaxWaitTicks);
        }
    }

    private void TrimObserved()
    {
        if (_observed.Count > HistoryTicks)
            _observed.RemoveRange(0, _observed.Count - HistoryTicks);
    }

    private static int TrailingTransferStart(List<AutoWireTick> ticks)
    {
        int start = ticks.Count;
        while (start > 0 && ticks[start - 1].Asked) start--;
        return start;
    }

    private static bool Carrying(List<AutoWireTick> ticks)
    {
        if (ticks.Count < CarriedTicks) return false;
        int start = ticks.Count - CarriedTicks;
        for (int i = start; i < ticks.Count; i++)
        {
            if (ticks[i].Bytes == 0) return false;
        }
        return true;
    }

    private static void Span(List<AutoWireTick> ticks, out AutoWireTick low, out AutoWireTick high)
    {
        if (ticks.Count == 0) throw new InvalidOperationException("the judge has no samples to compare");
        ulong lowBytes = ticks[0].Bytes;
        ulong highBytes = ticks[0].Bytes;
        TimeSpan lowRtt = TimeSpan.Zero;
        TimeSpan highRtt = TimeSpan.Zero;
        for (int i = 0; i < ticks.Count; i++)
        {
            AutoWireTick tick = ticks[i];
            if (tick.Bytes < lowBytes) lowBytes = tick.Bytes;
            if (tick.Bytes > highBytes) highBytes = tick.Bytes;
            if (tick.Rtt <= TimeSpan.Zero) continue;
            if (lowRtt == TimeSpan.Zero || tick.Rtt < lowRtt) lowRtt = tick.Rtt;
            if (tick.Rtt > highRtt) highRtt = tick.Rtt;
        }
        low = new AutoWireTick(lowBytes, lowRtt, false);
        high = new AutoWireTick(highBytes, highRtt, false);
    }

    private static bool Better(AutoWireTick sample, AutoWireTick low, AutoWireTick high)
    {
        if (sample.Bytes > high.Bytes) return true;
        return sample.Bytes >= low.Bytes && sample.Rtt > TimeSpan.Zero && low.Rtt > TimeSpan.Zero
            && sample.Rtt + (high.Rtt - low.Rtt) < low.Rtt;
    }

    private static bool Worse(AutoWireTick sample, AutoWireTick low, AutoWireTick high)
    {
        return sample.Bytes < low.Bytes
            || (sample.Bytes <= high.Bytes && sample.Rtt > TimeSpan.Zero && high.Rtt > TimeSpan.Zero && sample.Rtt > high.Rtt);
    }
}
