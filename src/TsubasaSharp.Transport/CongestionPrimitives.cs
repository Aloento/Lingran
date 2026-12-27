using System;

namespace TsubasaSharp.Transport;

internal enum CongestionPaceOutcome
{
    Allowed,
    Delayed,
    Dropped,
}

/// <summary>Pure token-bucket pacing for datagram sends; availability is a rate in bytes per second.</summary>
internal sealed class CongestionDatagramPacer
{
    private readonly long _maxBurst;
    private double _tokens;
    private DateTime _last;

    public CongestionDatagramPacer(long maxBurst = 65536)
    {
        _maxBurst = Math.Max(1, maxBurst);
    }

    public bool Held { get; private set; }
    public bool HasSent => _last != default;

    public void Reset()
    {
        _tokens = 0;
        _last = default;
        Held = false;
    }

    /// <summary>Refills the bucket and either consumes a grant now, returns a delay to wait, or reports a shed datagram.</summary>
    public CongestionPaceOutcome Begin(double bytesPerSecond, int bytes, DateTime now, TimeSpan maxWait, out TimeSpan wait)
    {
        wait = TimeSpan.Zero;
        if (bytesPerSecond <= 0 || bytes <= 0)
        {
            Held = false;
            return CongestionPaceOutcome.Allowed;
        }

        Refill(bytesPerSecond, now);
        double depth = Math.Max(bytes, Math.Min(bytesPerSecond * 0.002, _maxBurst));
        if (_tokens > depth) _tokens = depth;
        if (_tokens >= bytes)
        {
            _tokens -= bytes;
            Held = false;
            return CongestionPaceOutcome.Allowed;
        }

        Held = true;
        double seconds = (bytes - _tokens) / bytesPerSecond;
        if (seconds > maxWait.TotalSeconds)
            return CongestionPaceOutcome.Dropped;
        long ticks = (long)Math.Ceiling(seconds * TimeSpan.TicksPerSecond);
        wait = TimeSpan.FromTicks(Math.Max(0, ticks));
        return CongestionPaceOutcome.Delayed;
    }

    /// <summary>Accounts for a delay returned by <see cref="Begin"/> after the caller has waited until now.</summary>
    public void FinishDelay(double bytesPerSecond, int bytes, DateTime now)
    {
        if (bytesPerSecond <= 0 || bytes <= 0) return;
        Refill(bytesPerSecond, now);
        _tokens -= bytes;
        if (_tokens < -bytes) _tokens = -bytes;
    }

    /// <summary>Charges bytes for wire formatting that followed a payload grant.</summary>
    public void Spend(int bytes) => _tokens -= Math.Max(0, bytes);

    private void Refill(double rate, DateTime now)
    {
        if (_last == default) _last = now;
        if (now > _last) _tokens += rate * (now - _last).TotalSeconds;
        _last = now;
    }
}

internal sealed class CongestionWindowedMinimum
{
    private readonly TimeSpan _window;
    private TimeSpan _current = TimeSpan.MaxValue;
    private TimeSpan _previous = TimeSpan.MaxValue;
    private DateTime _currentAt;

    public CongestionWindowedMinimum(TimeSpan window)
    {
        if (window <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(window));
        _window = window;
    }

    public void Add(TimeSpan value, DateTime now)
    {
        if (_currentAt == default)
        {
            _current = value;
            _currentAt = now;
            return;
        }
        if (now - _currentAt > _window)
        {
            _previous = _current;
            _current = value;
            _currentAt = now;
        }
        else if (value < _current)
        {
            _current = value;
        }
    }

    public (TimeSpan Value, bool HasValue) Minimum
    {
        get
        {
            TimeSpan min = _current < _previous ? _current : _previous;
            return (min, min != TimeSpan.MaxValue);
        }
    }

    public void Reset()
    {
        _current = _previous = TimeSpan.MaxValue;
        _currentAt = default;
    }
}

internal sealed class CongestionBandwidthMaxFilter
{
    public const int WindowRounds = 10;
    private readonly (long Round, double Value, bool Set)[] _slots = new (long, double, bool)[WindowRounds];
    private double _max;

    public double Maximum => _max;

    public void Update(long round, double value)
    {
        int index = (int)(round % WindowRounds);
        if (index < 0) index += WindowRounds;
        ref var slot = ref _slots[index];
        if (!slot.Set || slot.Round != round) slot = (round, value, true);
        else if (value > slot.Value) slot.Value = value;
        double max = 0;
        foreach (var item in _slots)
            if (item.Set && round - item.Round < WindowRounds && item.Value > max) max = item.Value;
        _max = max;
    }

    public void Reset(long round, double value)
    {
        Array.Clear(_slots);
        _max = 0;
        Update(round, value);
    }

    public void Scale(double factor)
    {
        for (int i = 0; i < _slots.Length; i++)
            if (_slots[i].Set) _slots[i] = (_slots[i].Round, _slots[i].Value * factor, true);
        _max *= factor;
    }
}

/// <summary>Variance of the per-round loss share seen while cruising; loss arrives in spells rather than independently.</summary>
internal sealed class CongestionLossMood
{
    public const int WindowRounds = 32;
    public double Delivered { get; set; }
    public double Lost { get; set; }
    public int Rounds { get; private set; }
    public double Mean { get; private set; }
    public double Variance { get; private set; }

    public void Round(double mss, int minimumPackets = 30)
    {
        double all = Delivered + Lost;
        if (all < minimumPackets * mss) return;
        Rounds = Math.Min(Rounds + 1, WindowRounds);
        double delta = Lost / all - Mean;
        double alpha = 1.0 / Rounds;
        Mean += alpha * delta;
        Variance = (1 - alpha) * (Variance + alpha * delta * delta);
        Delivered = Lost = 0;
    }

    public void Reset()
    {
        Delivered = Lost = 0;
        Rounds = 0;
        Mean = Variance = 0;
    }
}

internal static class CongestionStatistics
{
    public const double LossAlarm = 5e-4;

    public static bool TooMany(int n, int k, double q)
    {
        if (n <= 0 || q <= 0) return k > 0;
        if (q >= 1) return false;
        double d = k - n * q;
        if (d <= 0 || d * d <= 4 * n * q * (1 - q)) return false;
        double tail = 0;
        for (int i = k; i <= n; i++)
        {
            double term = Math.Exp(LogFactorial(n) - LogFactorial(i) - LogFactorial(n - i) + i * Math.Log(q) + (n - i) * Math.Log(1 - q));
            tail += term;
            if (tail >= LossAlarm) return false;
        }
        return tail < LossAlarm;
    }

    private static readonly double[] Factor = BuildFactorials();

    private static double[] BuildFactorials()
    {
        var table = new double[1201];
        for (int i = 2; i < table.Length; i++) table[i] = table[i - 1] + Math.Log(i);
        return table;
    }

    public static double LogFactorial(int n)
    {
        if (n < 0) throw new ArgumentOutOfRangeException(nameof(n));
        if (n < Factor.Length) return Factor[n];
        double value = 0;
        for (int i = 2; i <= n; i++) value += Math.Log(i);
        return value;
    }

    private static double LogChoose(int n, int k) =>
        k < 0 || k > n ? double.NegativeInfinity : LogFactorial(n) - LogFactorial(k) - LogFactorial(n - k);

    /// <summary>Fisher's one-sided chance that the first group loses at least as large a share as seen.</summary>
    public static double MoreThan(int n1, int k1, int n2, int k2)
    {
        if (n1 < 0 || n2 < 0) return 0;
        if (k1 <= 0) return 1;
        int n = n1 + n2, k = k1 + k2;
        double all = LogChoose(n, n1);
        double sum = 0;
        for (int x = k1; x <= Math.Min(k, n1); x++)
        {
            if (k - x > n2) continue;
            double term = Math.Exp(LogChoose(k, x) + LogChoose(n - k, n1 - x) - all);
            sum += term;
            if (term < sum * 1e-12) break;
        }
        return Math.Min(sum, 1);
    }
}

/// <summary>Loss measured from peer totals at one end, aged and reset as a comparison window requires.</summary>
internal sealed class CongestionLossTally
{
    private const double TauSeconds = 15;
    private double _sent;
    private double _recv;
    private double _counted;
    private DateTime _at;
    private ulong _lastSent;
    private ulong _lastRecv;
    private bool _have;

    public void Add(ulong sent, ulong recv, DateTime now)
    {
        if (_at != default && now > _at)
        {
            double elapsed = (now - _at).TotalSeconds;
            if (elapsed > TauSeconds / 1000)
            {
                double decay = Math.Exp(-elapsed / TauSeconds);
                _sent *= decay;
                _recv *= decay;
                _at = now;
            }
        }
        else _at = now;
        if (_have && sent >= _lastSent && recv >= _lastRecv)
        {
            ulong added = sent - _lastSent;
            _sent += added;
            _recv += recv - _lastRecv;
            _counted += added;
        }
        _lastSent = sent;
        _lastRecv = recv;
        _have = true;
    }

    public (double Loss, double Packets, bool HasValue) Loss
    {
        get
        {
            double loss = _sent <= 0 ? 0 : Math.Clamp(1 - _recv / _sent, 0, 1);
            return (loss, _sent, _sent >= 50);
        }
    }

    public double Counted => _counted;

    public void Reset()
    {
        _sent = _recv = _counted = 0;
        _at = default;
        _lastSent = _lastRecv = 0;
        _have = false;
    }
}
