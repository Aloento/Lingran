using System;
using System.Numerics;

namespace TsubasaSharp.Transport;

/// <summary>Detects loss concentrated at the longest lengths and reports lengths that never arrive.</summary>
internal sealed class CongestionLengthTracker
{
    private const int Step = 32;
    private const int Buckets = 64;
    private const double Doubt = 1e-9;
    private const int ReportsNeeded = 3;

    private struct Alike
    {
        public int Count;
        public int Least;
        public int Most;
        public int Bytes;

        public void Add(in Alike other)
        {
            if (other.Count == 0) return;
            if (Count == 0)
            {
                Least = other.Least;
                Most = other.Most;
            }
            else
            {
                if (other.Least < Least) Least = other.Least;
                if (other.Most > Most) Most = other.Most;
            }
            Count += other.Count;
            Bytes += other.Bytes;
        }

        public void Remove(in Alike other)
        {
            Count -= other.Count;
            Bytes -= other.Bytes;
        }
    }

    private struct GoneState
    {
        public int Count, Reports, Others, OthersLost;
    }

    private struct AboveState
    {
        public int Count, CameInTime, Reports, Others, OthersLost;
    }

    private readonly Alike[] _tells = new Alike[Buckets];
    private readonly Alike[] _early = new Alike[Buckets];
    private readonly GoneState[] _gone = new GoneState[Buckets];
    private readonly AboveState[] _above = new AboveState[Buckets];
    private ulong _some, _someEarly;
    private int _spanCount;

    public int Passes { get; private set; }
    public int Drops { get; private set; }

    public void Add(int bytes, bool early)
    {
        if (bytes < 0) bytes = 0;
        int k = Math.Min(bytes / Step, Buckets - 1);
        var item = new Alike { Count = 1, Least = bytes, Most = bytes, Bytes = bytes };
        if (early)
        {
            _early[k].Add(item);
            _someEarly |= 1UL << k;
        }
        else
        {
            _tells[k].Add(item);
            _some |= 1UL << k;
        }
        _spanCount++;
    }

    public void Came(int bytes)
    {
        if (bytes < 0) bytes = 0;
        int k = Math.Min(bytes / Step, Buckets - 1);
        _gone[k] = default;
        for (int i = 0; i <= k; i++) _above[i] = default;
        if (bytes > Passes) Passes = bytes;
        if (bytes >= Drops) Drops = 0;
    }

    public int Judge(int lost, int lostBytes)
    {
        int vanished = 0;
        if (lost >= 0 && _some != 0) vanished = TooLong(lost, lostBytes);
        for (ulong left = _some; left != 0 && lost >= 0; left &= left - 1)
        {
            int k = BitOperations.TrailingZeroCount(left);
            int n = _tells[k].Count;
            if (n == 0) continue;
            int came = lost == 0 ? _tells[k].Most : _tells[k].Least;
            (int most, int least) = Among(k, lost, lostBytes);
            if (most < 0) continue;
            if (most < n)
            {
                Came(came);
                continue;
            }
            if (least != n || lost >= _spanCount) continue;
            GoneState g = _gone[k];
            g.Count += n;
            g.Reports++;
            g.Others += _spanCount - n;
            g.OthersLost += lost - n;
            double loss = (g.OthersLost + 1.0) / (g.Others + 2.0);
            if (g.Reports >= ReportsNeeded && g.Count >= Math.Log(Doubt) / Math.Log(loss) && vanished == 0)
            {
                vanished = Math.Max(k * Step, 1);
                g = default;
                if (Passes <= vanished + Step)
                {
                    Passes = 0;
                    Drops = vanished;
                }
            }
            _gone[k] = g;
        }

        for (ulong left = _some | _someEarly; left != 0; left &= left - 1)
        {
            int k = BitOperations.TrailingZeroCount(left);
            _tells[k] = default;
            _early[k] = default;
        }
        _some = _someEarly = 0;
        _spanCount = 0;
        return vanished;
    }

    private (int Most, int Least) Among(int bucket, int lost, int lostBytes)
    {
        var others = new Alike();
        ulong mask = (_some & ~(1UL << bucket)) | _someEarly;
        for (ulong left = mask; left != 0; left &= left - 1)
        {
            int i = BitOperations.TrailingZeroCount(left);
            if (i != bucket) others.Add(_tells[i]);
            others.Add(_early[i]);
        }
        Alike own = _tells[bucket];
        int most = -1, least = -1;
        for (int j = Math.Min(own.Count, lost); j >= 0 && lost - j <= others.Count; j--)
        {
            int rest = lost - j;
            if (lostBytes - j * own.Least >= rest * others.Least && lostBytes - j * own.Most <= rest * others.Most)
            {
                if (most < 0) most = j;
                least = j;
            }
        }
        return (most, least);
    }

    private int TooLong(int lost, int lostBytes)
    {
        var longGroup = new Alike();
        var shortGroup = new Alike();
        var shortEarly = new Alike();
        for (ulong left = _some | _someEarly; left != 0; left &= left - 1)
        {
            int k = BitOperations.TrailingZeroCount(left);
            shortGroup.Add(_tells[k]);
            shortEarly.Add(_early[k]);
        }
        int arrived = _spanCount - lost;
        int arrivedBytes = shortGroup.Bytes + shortEarly.Bytes - lostBytes;
        int n = 0;
        double surest = 0;
        int from = 0;
        for (int k = Buckets - 1; k > 0; k--)
        {
            Alike t = _tells[k], e = _early[k];
            if (t.Count + e.Count > 0)
            {
                longGroup.Add(t);
                longGroup.Add(e);
                n += t.Count;
                shortGroup.Remove(t);
                shortEarly.Remove(e);
                if (arrived > shortGroup.Count + shortEarly.Count || arrivedBytes > shortGroup.Bytes + shortEarly.Bytes)
                {
                    Came(longGroup.Least);
                    break;
                }
            }
            if (n == 0 || longGroup.Least <= 0) continue;
            int came = Math.Min(n, arrivedBytes / longGroup.Least);
            int shortCame = arrived - came - shortEarly.Count;
            if (shortCame <= 0) continue;
            AboveState g = _above[k];
            g.Count += n;
            g.CameInTime += came;
            g.Reports++;
            g.Others += shortGroup.Count;
            g.OthersLost += shortGroup.Count - shortCame;
            if (g.Reports >= ReportsNeeded)
            {
                double pass = 1 - (g.OthersLost + 1.0) / (g.Others + 2.0);
                double share = (double)g.CameInTime / g.Count;
                if (share < pass)
                {
                    double u = g.Count * (XLog(share, pass) + XLog(1 - share, 1 - pass));
                    if (u > Math.Max(surest, -Math.Log(Doubt)))
                    {
                        surest = u;
                        from = k * Step;
                    }
                }
            }
            _above[k] = g;
        }
        if (from > 0)
        {
            Array.Clear(_above);
            Passes = 0;
            Drops = from;
        }
        return from;
    }

    private static double XLog(double x, double y)
    {
        if (x == 0) return 0;
        return x * Math.Log(x / y);
    }
}
