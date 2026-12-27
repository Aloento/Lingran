using System.Threading.Channels;

namespace TsubasaSharp.Transport;

/// <summary>What a calibration pass is investigating right now.</summary>
internal enum PathMtuPhase
{
    Idle = 0,
    Coarse,
    Confirm,
    LowerEdge,
    UpperEdge,
    MtuCeiling,
    MtuFloor,
    MtuSearch,
}

/// <summary>
/// Knobs for <see cref="PathMtuCalibrator"/>. Sizes are UDP payload bytes. Non-positive
/// values mean "use the default" and oversized values are clamped by
/// <see cref="Normalize"/>. A caller that supplies <see cref="Watched"/> owns the
/// decision when to re-check and signals it through <see cref="PathMtuCalibrator.Look"/>;
/// otherwise a pass repeats at a randomly spread <see cref="Interval"/>.
/// </summary>
internal sealed record PathMtuCalibrationSettings
{
    internal static IReadOnlyList<int> DefaultSizes { get; } =
        new int[] { 80, 144, 224, 288, 352, 416, 480, 544, 640, 768, 960, 1152, 1344, 1424 };

    /// <summary>Anchor sizes for the first sweep. Every pass applies a small random wobble to each anchor.</summary>
    internal IReadOnlyList<int>? Sizes { get; init; }
    /// <summary>Copies requested per size per round. Any one reply proves the size arrives.</summary>
    internal int Repeat { get; init; } = 4;
    /// <summary>Collection window for one PROBEREQ before its replies are scored.</summary>
    internal TimeSpan RoundTimeout { get; init; } = TimeSpan.FromMilliseconds(500);
    /// <summary>Mean delay between unforced full passes; each pass gets a small random spread.</summary>
    internal TimeSpan Interval { get; init; } = TimeSpan.FromMinutes(4);
    /// <summary>Lowest wire size the sweep and bisection may ask about.</summary>
    internal int MinWire { get; init; } = 56;
    /// <summary>Highest wire size the path can carry; also the probe ceiling.</summary>
    internal int MaxWire { get; init; } = PathMtuWire.DefaultMaxWire;
    /// <summary>Measure the largest non-fragmenting wire size in addition to the drop window.</summary>
    internal bool DiscoverMtu { get; init; }
    /// <summary>When set, returns true while size losses are being observed and should lead to Look calls.</summary>
    internal Func<bool>? Watched { get; init; }
    /// <summary>Optional deterministic randomness for wobble, request order and interval spread.</summary>
    internal Random? Random { get; init; }

    internal static PathMtuCalibrationSettings Normalize(PathMtuCalibrationSettings? value)
    {
        PathMtuCalibrationSettings raw = value ?? new PathMtuCalibrationSettings();
        IReadOnlyList<int> anchors = raw.Sizes is { Count: > 0 } ? raw.Sizes : DefaultSizes;
        int repeat = raw.Repeat <= 0 ? 4 : Math.Min(raw.Repeat, byte.MaxValue);
        TimeSpan timeout = raw.RoundTimeout <= TimeSpan.Zero ? TimeSpan.FromMilliseconds(500) : raw.RoundTimeout;
        TimeSpan interval = raw.Interval <= TimeSpan.Zero ? TimeSpan.FromMinutes(4) : raw.Interval;
        TimeSpan longest = TimeSpan.FromDays(3650);
        if (interval > longest) interval = longest;
        if (timeout > interval) timeout = interval;
        int minWire = raw.MinWire <= 0 ? 56 : Math.Min(raw.MinWire, ushort.MaxValue);
        int maxWire = raw.MaxWire <= 0 ? PathMtuWire.DefaultMaxWire : Math.Min(raw.MaxWire, ushort.MaxValue);
        if (maxWire < minWire) maxWire = minWire;

        var clamped = new int[anchors.Count];
        int count = 0;
        foreach (int candidate in anchors)
        {
            if (candidate <= 0) continue;
            clamped[count++] = Math.Clamp(candidate, minWire, maxWire);
        }
        if (count == 0) clamped[count++] = minWire;
        Array.Sort(clamped, 0, count);
        int unique = 0;
        for (int i = 0; i < count; i++)
        {
            if (unique == 0 || clamped[unique - 1] != clamped[i]) clamped[unique++] = clamped[i];
        }
        return raw with
        {
            Sizes = unique == clamped.Length ? clamped : clamped[..unique],
            Repeat = repeat,
            RoundTimeout = timeout,
            Interval = interval,
            MinWire = minWire,
            MaxWire = maxWire,
        };
    }
}

/// <summary>A completed pass: the inclusive drop window (empty when inactive) and usable wire ceiling.</summary>
internal readonly record struct PathMtuCalibrationResult(PathMtuWindow Window, int MaxWire, bool Found);

/// <summary>
/// Finds the wire sizes a path silently discards and, when asked, the largest size it
/// still carries. One pass sweeps the configured anchors with a small random wobble,
/// confirms every suspected drop next to a size already known to arrive, narrows both
/// window edges by bisection, and finally probes the path MTU above the window. Each
/// question is one PROBEREQ emitted through the send callback; replies enter through
/// <see cref="OnProbe(PathMtuProbeFrame)"/>. Driving <see cref="Tick"/> from a caller-supplied clock makes
/// the whole process deterministic; <see cref="RunAsync"/> runs the same machine from
/// the real clock.
/// </summary>
internal sealed class PathMtuCalibrator
{
    private const int SweepRetries = 6;
    private const int ProofWitnesses = 8;
    private const int ProofRoundLimit = 32;
    private const int SilentStreakLimit = 10;
    private const int SweepWobble = 8;
    private const double IntervalJitter = 0.15;
    private static readonly TimeSpan Cooldown = TimeSpan.FromSeconds(12);
    private static readonly long ClockOrigin = System.Diagnostics.Stopwatch.GetTimestamp();

    private delegate void TrialCallback(bool dropped, int size, TimeSpan now);

    private sealed class Ask
    {
        internal Ask(uint generation, bool sweep, TimeSpan deadline, Dictionary<int, int> requested)
        {
            Generation = generation;
            Sweep = sweep;
            Deadline = deadline;
            Requested = requested;
        }

        internal uint Generation { get; }
        internal bool Sweep { get; }
        internal TimeSpan Deadline { get; }
        internal Dictionary<int, int> Requested { get; }
        internal Dictionary<int, int> Received { get; } = new();
    }

    private readonly object _mutex = new();
    private readonly PathMtuCalibrationSettings _settings;
    private readonly Action<uint, PathMtuProbeSpec[]> _sendRequest;
    private readonly Action<PathMtuCalibrationResult>? _publish;
    private readonly Func<TimeSpan> _now;
    private readonly Random _random;
    private readonly Channel<byte> _signal = Channel.CreateBounded<byte>(new BoundedChannelOptions(1)
    {
        SingleReader = true,
        SingleWriter = false,
        FullMode = BoundedChannelFullMode.DropWrite,
    });

    // Driver and scheduling state.
    private bool _started;
    private bool _runRequested;
    private bool _runInProgress;
    private TimeSpan _lookNotBefore = TimeSpan.MinValue;
    private TimeSpan? _scheduledAt;
    private TimeSpan _quietPeriod = Cooldown;
    private TimeSpan _failureDelay = Cooldown;
    private int _driverActive;

    // Last published pass.
    private PathMtuPhase _phase = PathMtuPhase.Idle;
    private PathMtuWindow _publishedWindow;
    private int _publishedMaxWire;
    private bool _publishedFound;
    private long _publishedRuns;
    private Exception? _sendFailure;

    // In-flight question.
    private Ask? _ask;
    private uint _nextGeneration;

    // Sweep and classification for the active pass.
    private int[] _sweep = Array.Empty<int>();
    private bool[] _sweepHits = Array.Empty<bool>();
    private int _sweepTries;
    private int _confirmAt;
    private readonly HashSet<int> _goodSizes = new();

    // Bounds for the active pass.
    private bool _hasUpperBracket;
    private int _lowPass;
    private int _lowMiss;
    private int _highMiss;
    private int _highPass;
    private int _windowLow;
    private int _windowHigh;
    private int _mtuCeiling;
    private int _mtuLow;
    private int _mtuHigh;

    // In-flight paired trial.
    private int _trialSize;
    private int _trialReference;
    private int _trialWitnesses;
    private int _trialSilent;
    private int _trialRounds;
    private TrialCallback? _trialDone;

    // Work collected under the lock and dispatched after it is released.
    private List<(uint Generation, PathMtuProbeSpec[] Specs)>? _sends;
    private List<PathMtuCalibrationResult>? _results;

    /// <summary>
    /// Builds a calibrator. <paramref name="sendRequest"/> must emit one PROBEREQ with the
    /// given generation and specs; exceptions it throws are remembered and the round is
    /// still waited out. <paramref name="onResult"/> receives every completed pass; state
    /// is only published when a pass answers every question. <paramref name="clock"/> is
    /// the time source for <see cref="RunAsync"/> (monotonic by default).
    /// </summary>
    internal PathMtuCalibrator(
        PathMtuCalibrationSettings? settings,
        Action<uint, PathMtuProbeSpec[]> sendRequest,
        Action<PathMtuCalibrationResult>? onResult = null,
        Func<TimeSpan>? clock = null)
    {
        ArgumentNullException.ThrowIfNull(sendRequest);
        _settings = PathMtuCalibrationSettings.Normalize(settings);
        _sendRequest = sendRequest;
        _publish = onResult;
        _now = clock ?? MonotonicNow;
        _random = _settings.Random ?? new Random();
        _publishedMaxWire = _settings.MaxWire;
    }

    /// <summary>The normalized settings in effect.</summary>
    internal PathMtuCalibrationSettings Settings => _settings;

    /// <summary>The window from the last completed pass (possibly inactive).</summary>
    internal PathMtuWindow Window { get { lock (_mutex) return _publishedWindow; } }

    /// <summary>The largest usable wire size from the last completed pass.</summary>
    internal int MaxWire { get { lock (_mutex) return _publishedMaxWire; } }

    /// <summary>True when the last pass found a window or a path MTU below the configured ceiling.</summary>
    internal bool Found { get { lock (_mutex) return _publishedFound; } }

    /// <summary>Number of completed (fully answered) passes.</summary>
    internal long CompletedRuns { get { lock (_mutex) return _publishedRuns; } }

    /// <summary>Which question the current pass is on; Idle between passes.</summary>
    internal PathMtuPhase Phase { get { lock (_mutex) return _phase; } }

    /// <summary>The generation of the question currently waiting for probes (0 when none).</summary>
    internal uint CurrentGeneration { get { lock (_mutex) return _ask?.Generation ?? 0; } }

    /// <summary>The last exception thrown by the send callback, if any.</summary>
    internal Exception? LastSendFailure { get { lock (_mutex) return _sendFailure; } }

    /// <summary>When Tick next has work to do; null means Tick waits only for Look.</summary>
    internal TimeSpan? NextDue { get { lock (_mutex) return EarliestDue(); } }

    /// <summary>
    /// Notes that a size is vanishing and asks for a pass as soon as the cooldown allows.
    /// Repeated calls coalesce; a Look raised during a pass is answered by that pass.
    /// A PROBE of generation 0 is a Look from the peer.
    /// </summary>
    internal void Look()
    {
        lock (_mutex) _runRequested = true;
        _signal.Writer.TryWrite(0);
    }

    /// <summary>Records an arriving PROBE: generation 0 is a Look; others count for the pending question.</summary>
    internal void OnProbe(uint generation, int size)
    {
        if (generation == 0) { Look(); return; }
        if (size <= 0 || size > ushort.MaxValue) return;
        lock (_mutex)
        {
            Ask? ask = _ask;
            if (ask is null || ask.Generation != generation) return;
            if (!ask.Requested.TryGetValue(size, out int limit)) return;
            int seen = ask.Received.GetValueOrDefault(size);
            if (seen < limit) ask.Received[size] = seen + 1;
        }
    }

    /// <summary>Records an arriving PROBE frame.</summary>
    internal void OnProbe(PathMtuProbeFrame probe) => OnProbe(probe.Generation, probe.Size);

    /// <summary>
    /// Advances the state machine to <paramref name="now"/>: scores a question whose
    /// collection window has closed, opens the next question, and begins a pass when a
    /// Look or the schedule makes one due. Produces no work before a due time; the clock
    /// is supplied by the caller so a whole calibration can be driven by a fake clock.
    /// </summary>
    internal void Tick(TimeSpan now)
    {
        List<(uint Generation, PathMtuProbeSpec[] Specs)>? sends;
        List<PathMtuCalibrationResult>? results;
        lock (_mutex)
        {
            if (!_started)
            {
                _started = true;
                if (!Watching()) _runRequested = true;
            }

            for (int step = 0; step < 8192; step++)
            {
                if (_ask is { } ask)
                {
                    if (now < ask.Deadline) break;
                    FinishAsk(ask, now);
                    continue;
                }
                if (_runInProgress) break;
                if (_scheduledAt is { } scheduled && now >= scheduled)
                {
                    StartPass(now);
                    continue;
                }
                if (_runRequested && now >= _lookNotBefore)
                {
                    StartPass(now);
                    continue;
                }
                break;
            }

            sends = _sends;
            _sends = null;
            results = _results;
            _results = null;
        }

        if (sends is not null)
        {
            foreach ((uint generation, PathMtuProbeSpec[] specs) in sends)
            {
                try { _sendRequest(generation, specs); }
                catch (Exception ex) { lock (_mutex) _sendFailure = ex; }
            }
        }
        if (results is not null)
        {
            foreach (PathMtuCalibrationResult result in results) _publish?.Invoke(result);
        }
    }

    /// <summary>
    /// Runs the schedule until cancelled: awaits the next due time or Look, then calls
    /// Tick with the clock value. Cancellation stops the loop cleanly. Only one call may
    /// run at a time.
    /// </summary>
    internal async Task RunAsync(CancellationToken cancellationToken = default)
    {
        if (Interlocked.Exchange(ref _driverActive, 1) != 0)
            throw new InvalidOperationException("this calibrator is already being driven");
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                Tick(_now());
                cancellationToken.ThrowIfCancellationRequested();
                TimeSpan? due = NextDue;
                if (due is null)
                {
                    await _signal.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
                    continue;
                }
                TimeSpan now = _now();
                TimeSpan wait = due.Value > now ? due.Value - now : TimeSpan.Zero;
                if (wait <= TimeSpan.Zero) continue;

                using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                Task timer = Task.Delay(wait, stop.Token);
                Task signal = AwaitSignalAsync(stop.Token);
                await Task.WhenAny(timer, signal).ConfigureAwait(false);
                stop.Cancel();
                await SwallowCancellationAsync(timer).ConfigureAwait(false);
                await SwallowCancellationAsync(signal).ConfigureAwait(false);
                cancellationToken.ThrowIfCancellationRequested();
            }
        }
        finally
        {
            Interlocked.Exchange(ref _driverActive, 0);
        }
    }

    private async Task AwaitSignalAsync(CancellationToken cancellationToken)
    {
        await _signal.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false);
        while (_signal.Reader.TryRead(out _)) { }
    }

    private static async Task SwallowCancellationAsync(Task task)
    {
        try { await task.ConfigureAwait(false); }
        catch (OperationCanceledException) { }
    }

    private static TimeSpan MonotonicNow() => System.Diagnostics.Stopwatch.GetElapsedTime(ClockOrigin);

    private bool Watching() => _settings.Watched is { } watched && watched();

    private TimeSpan? EarliestDue()
    {
        if (_ask is { } ask) return ask.Deadline;
        TimeSpan? earliest = _scheduledAt;
        if (_runRequested && (earliest is null || _lookNotBefore < earliest.Value)) earliest = _lookNotBefore;
        return earliest;
    }

    private static TimeSpan AddSat(TimeSpan left, TimeSpan right)
    {
        if (right > TimeSpan.Zero && left > TimeSpan.MaxValue - right) return TimeSpan.MaxValue;
        if (right < TimeSpan.Zero && left < TimeSpan.MinValue - right) return TimeSpan.MinValue;
        return left + right;
    }

    private TimeSpan NextInterval()
    {
        double spread = 1.0 - IntervalJitter + 2.0 * IntervalJitter * _random.NextDouble();
        double ticks = _settings.Interval.Ticks * spread;
        if (ticks < 1) ticks = 1;
        if (ticks > TimeSpan.MaxValue.Ticks) ticks = TimeSpan.MaxValue.Ticks;
        return TimeSpan.FromTicks((long)ticks);
    }

    // ---- pass lifecycle ----

    private void StartPass(TimeSpan now)
    {
        _runInProgress = true;
        _runRequested = false;
        _scheduledAt = null;
        _phase = PathMtuPhase.Coarse;
        _goodSizes.Clear();
        _sweep = BuildSweep();
        _sweepHits = new bool[_sweep.Length];
        _sweepTries = 0;
        _confirmAt = 0;
        _hasUpperBracket = false;
        _windowLow = 0;
        _windowHigh = 0;
        _trialDone = null;
        _trialRounds = 0;
        SendSweep(now);
    }

    private int[] BuildSweep()
    {
        int count = _settings.Sizes!.Count;
        var sizes = new int[count];
        for (int i = 0; i < count; i++)
        {
            int wobble = _random.Next(-SweepWobble, SweepWobble + 1);
            sizes[i] = Math.Clamp(_settings.Sizes[i] + wobble, _settings.MinWire, _settings.MaxWire);
        }
        Array.Sort(sizes);
        int kept = 0;
        for (int i = 0; i < sizes.Length; i++)
        {
            if (kept == 0 || sizes[kept - 1] != sizes[i]) sizes[kept++] = sizes[i];
        }
        return kept == sizes.Length ? sizes : sizes[..kept];
    }

    private void SendSweep(TimeSpan now)
    {
        var specs = new PathMtuProbeSpec[_sweep.Length];
        for (int i = 0; i < specs.Length; i++)
            specs[i] = new PathMtuProbeSpec((ushort)_sweep[i], (byte)_settings.Repeat);
        OpenAsk(specs, sweep: true, now);
    }

    private void OpenAsk(PathMtuProbeSpec[] specs, bool sweep, TimeSpan now)
    {
        for (int i = specs.Length - 1; i > 0; i--)
        {
            int j = _random.Next(i + 1);
            (specs[i], specs[j]) = (specs[j], specs[i]);
        }
        _nextGeneration = unchecked(_nextGeneration + 1);
        if (_nextGeneration == 0) _nextGeneration = 1; // generation 0 marks Look notices

        var requested = new Dictionary<int, int>(specs.Length);
        foreach (PathMtuProbeSpec spec in specs)
            requested[spec.Size] = requested.GetValueOrDefault(spec.Size) + spec.Count;
        _ask = new Ask(_nextGeneration, sweep, AddSat(now, _settings.RoundTimeout), requested);
        (_sends ??= new List<(uint, PathMtuProbeSpec[])>()).Add((_nextGeneration, specs));
    }

    private void FinishAsk(Ask ask, TimeSpan now)
    {
        _ask = null;
        if (ask.Sweep) HandleSweep(ask, now);
        else HandleTrial(ask, now);
    }

    // ---- sweep and confirmation ----

    private void HandleSweep(Ask ask, TimeSpan now)
    {
        bool anyHit = false;
        for (int i = 0; i < _sweep.Length; i++)
        {
            if (ask.Received.GetValueOrDefault(_sweep[i]) <= 0) continue;
            _sweepHits[i] = true;
            _goodSizes.Add(_sweep[i]);
            anyHit = true;
        }
        if (!anyHit)
        {
            _sweepTries++;
            if (_sweepTries < SweepRetries) { SendSweep(now); return; }
            AbortPass(now);
            return;
        }
        _confirmAt = 0;
        _phase = PathMtuPhase.Confirm;
        AdvanceConfirmations(now);
    }

    private void AdvanceConfirmations(TimeSpan now)
    {
        while (_confirmAt < _sweep.Length && _sweepHits[_confirmAt]) _confirmAt++;
        if (_confirmAt >= _sweep.Length) { StartEdgeSearch(now); return; }
        BeginTrial(_sweep[_confirmAt], OnConfirmation, now);
    }

    private void OnConfirmation(bool dropped, int size, TimeSpan now)
    {
        _sweepHits[_confirmAt] = !dropped;
        if (!dropped) _goodSizes.Add(size);
        _confirmAt++;
        AdvanceConfirmations(now);
    }

    // ---- window edges ----

    private void StartEdgeSearch(TimeSpan now)
    {
        int firstDrop = -1;
        for (int i = 0; i + 1 < _sweep.Length; i++)
        {
            if (_sweepHits[i] && !_sweepHits[i + 1]) { firstDrop = i; break; }
        }
        if (firstDrop < 0)
        {
            _windowLow = 0;
            _windowHigh = 0;
            BeginMtuStage(now);
            return;
        }

        _lowPass = Math.Max(_sweep[firstDrop], _settings.MinWire);
        _lowMiss = _sweep[firstDrop + 1];
        _hasUpperBracket = false;
        for (int j = firstDrop + 1; j + 1 < _sweep.Length; j++)
        {
            if (!_sweepHits[j] && _sweepHits[j + 1])
            {
                _highMiss = _sweep[j];
                _highPass = _sweep[j + 1];
                _hasUpperBracket = true;
                break;
            }
        }

        _phase = PathMtuPhase.LowerEdge;
        if (_lowMiss - _lowPass > 1)
            BeginTrial(_lowPass + (_lowMiss - _lowPass) / 2, OnLowerEdge, now);
        else
        {
            _windowLow = _lowMiss;
            BeginUpperStage(now);
        }
    }

    private void OnLowerEdge(bool dropped, int size, TimeSpan now)
    {
        if (dropped) _lowMiss = size; else _lowPass = size;
        if (_lowMiss - _lowPass > 1)
            BeginTrial(_lowPass + (_lowMiss - _lowPass) / 2, OnLowerEdge, now);
        else
        {
            _windowLow = _lowMiss;
            BeginUpperStage(now);
        }
    }

    private void BeginUpperStage(TimeSpan now)
    {
        if (!_hasUpperBracket)
        {
            _windowHigh = _settings.MaxWire;
            BeginMtuStage(now);
            return;
        }
        _phase = PathMtuPhase.UpperEdge;
        if (_highPass - _highMiss > 1)
            BeginTrial(_highMiss + (_highPass - _highMiss) / 2, OnUpperEdge, now);
        else
        {
            _windowHigh = _highMiss;
            BeginMtuStage(now);
        }
    }

    private void OnUpperEdge(bool dropped, int size, TimeSpan now)
    {
        if (dropped) _highMiss = size; else _highPass = size;
        if (_highPass - _highMiss > 1)
            BeginTrial(_highMiss + (_highPass - _highMiss) / 2, OnUpperEdge, now);
        else
        {
            _windowHigh = _highMiss;
            BeginMtuStage(now);
        }
    }

    // ---- path MTU ----

    private void BeginMtuStage(TimeSpan now)
    {
        if (_windowHigh < _windowLow) _windowHigh = _windowLow;
        if (!_settings.DiscoverMtu)
        {
            CompletePass(_windowLow, _windowHigh, _settings.MaxWire, now);
            return;
        }
        _mtuCeiling = _settings.MaxWire;
        _phase = PathMtuPhase.MtuCeiling;
        BeginTrial(_mtuCeiling, OnMtuCeiling, now);
    }

    private void OnMtuCeiling(bool dropped, int size, TimeSpan now)
    {
        if (!dropped)
        {
            CompletePass(_windowLow, _windowHigh, _mtuCeiling, now);
            return;
        }
        int floor = _settings.MinWire;
        if (_windowHigh >= _windowLow && _windowHigh > 0 && _windowHigh + 1 > floor) floor = _windowHigh + 1;
        if (floor >= _mtuCeiling)
        {
            CompletePass(_windowLow, _windowHigh, _mtuCeiling, now);
            return;
        }
        _mtuHigh = _mtuCeiling;
        _phase = PathMtuPhase.MtuFloor;
        BeginTrial(floor, OnMtuFloor, now);
    }

    private void OnMtuFloor(bool dropped, int size, TimeSpan now)
    {
        if (dropped)
        {
            CompletePass(_windowLow, _windowHigh, _mtuCeiling, now);
            return;
        }
        _mtuLow = size;
        SearchMtu(now);
    }

    private void SearchMtu(TimeSpan now)
    {
        if (_mtuHigh - _mtuLow > 1)
        {
            _phase = PathMtuPhase.MtuSearch;
            BeginTrial(_mtuLow + (_mtuHigh - _mtuLow) / 2, OnMtuSearch, now);
        }
        else
        {
            CompletePass(_windowLow, _windowHigh, _mtuLow, now);
        }
    }

    private void OnMtuSearch(bool dropped, int size, TimeSpan now)
    {
        if (dropped) _mtuHigh = size; else _mtuLow = size;
        SearchMtu(now);
    }

    // ---- paired trials ----

    private void BeginTrial(int target, TrialCallback done, TimeSpan now)
    {
        if (_goodSizes.Contains(target))
        {
            done(false, target, now);
            return;
        }
        int reference = 0;
        foreach (int candidate in _goodSizes)
        {
            if (candidate != target && (reference == 0 || candidate < reference)) reference = candidate;
        }
        if (reference == 0)
        {
            AbortPass(now);
            return;
        }

        _trialSize = target;
        _trialReference = reference;
        _trialWitnesses = 0;
        _trialSilent = 0;
        _trialRounds = 0;
        _trialDone = done;
        SendTrial(now);
    }

    private void SendTrial(TimeSpan now)
    {
        _trialRounds++;
        byte burst = (byte)_settings.Repeat;
        var specs = new[]
        {
            new PathMtuProbeSpec((ushort)_trialSize, burst),
            new PathMtuProbeSpec((ushort)_trialReference, burst),
        };
        OpenAsk(specs, sweep: false, now);
    }

    private void HandleTrial(Ask ask, TimeSpan now)
    {
        if (ask.Received.GetValueOrDefault(_trialSize) > 0)
        {
            _goodSizes.Add(_trialSize);
            ConcludeTrial(false, now);
            return;
        }
        if (ask.Received.GetValueOrDefault(_trialReference) > 0)
        {
            _trialSilent = 0;
            _trialWitnesses++;
            if (_trialWitnesses >= ProofWitnesses)
            {
                ConcludeTrial(true, now);
                return;
            }
        }
        else
        {
            _trialSilent++;
            if (_trialSilent >= SilentStreakLimit)
            {
                AbortPass(now);
                return;
            }
        }
        if (_trialRounds >= ProofRoundLimit)
        {
            AbortPass(now);
            return;
        }
        SendTrial(now);
    }

    private void ConcludeTrial(bool dropped, TimeSpan now)
    {
        TrialCallback? done = _trialDone;
        int size = _trialSize;
        _trialDone = null;
        done?.Invoke(dropped, size, now);
    }

    // ---- completion and scheduling ----

    private void CompletePass(int windowLow, int windowHigh, int maxWire, TimeSpan now)
    {
        var window = new PathMtuWindow(windowLow, windowHigh);
        bool found = window.IsActive || maxWire < _settings.MaxWire;
        _publishedWindow = window;
        _publishedMaxWire = maxWire;
        _publishedFound = found;
        _publishedRuns++;
        _runInProgress = false;
        _phase = PathMtuPhase.Idle;
        _ask = null;
        _trialDone = null;
        _runRequested = false;
        _failureDelay = Cooldown;
        _lookNotBefore = AddSat(now, _quietPeriod);
        if (_quietPeriod < _settings.Interval - _quietPeriod)
            _quietPeriod = AddSat(_quietPeriod, _quietPeriod);
        else
            _quietPeriod = _settings.Interval;
        _scheduledAt = found || !Watching() ? AddSat(now, NextInterval()) : null;
        (_results ??= new List<PathMtuCalibrationResult>()).Add(new PathMtuCalibrationResult(window, maxWire, found));
    }

    private void AbortPass(TimeSpan now)
    {
        _runInProgress = false;
        _phase = PathMtuPhase.Idle;
        _ask = null;
        _trialDone = null;
        _runRequested = false;
        TimeSpan interval = NextInterval();
        TimeSpan wait = _failureDelay < interval ? _failureDelay : interval;
        _scheduledAt = AddSat(now, wait);
        _lookNotBefore = AddSat(now, wait);
        long capTicks = Math.Max(_settings.Interval.Ticks, Cooldown.Ticks);
        if (capTicks > long.MaxValue / 4) capTicks = long.MaxValue / 4;
        capTicks *= 2;
        _failureDelay = _failureDelay.Ticks >= capTicks / 2
            ? TimeSpan.FromTicks(capTicks)
            : TimeSpan.FromTicks(_failureDelay.Ticks * 2);
    }
}
