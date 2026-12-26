using TsubasaSharp.Telemetry.Report;

namespace TsubasaSharp.Telemetry.Internal;

/// <summary>Link quality of one observation, averaged over its active paths and already weighted into score costs.</summary>
internal readonly record struct LinkState(bool Known, bool Silent, double DelaySeconds, double Loss)
{
    public static LinkState Evaluate(ReportSample sample)
    {
        double delay = 0, lossOut = 0, lossIn = 0;
        int n = 0, nOut = 0, nIn = 0;
        IReadOnlyList<PathSample>? paths = sample.Paths;
        if (paths is not null)
        {
            foreach (PathSample path in paths)
            {
                if (path.Active && path.Srtt > TimeSpan.Zero)
                {
                    delay += (path.Srtt + path.RttVar * 4).TotalSeconds;
                    n++;
                }
                if (path.Active && path.OutKnown)
                {
                    lossOut += path.LossOut;
                    nOut++;
                }
                if (path.CarriesIn && path.InKnown)
                {
                    lossIn += path.LossIn;
                    nIn++;
                }
            }
        }
        double meanDelay = n > 0 ? delay / n : 0;
        double meanOut = nOut > 0 ? lossOut / nOut : 0;
        double meanIn = nIn > 0 ? lossIn / nIn : 0;
        double loss = 1 - (1 - meanOut) * (1 - meanIn);
        return new LinkState(n > 0, sample.Silent, meanDelay, loss);
    }
}

/// <summary>Time-weighted availability, delay and loss totals behind the score.</summary>
internal struct Tally
{
    /// <summary>Absolute loss margin that earns a score of 100; loss below this is free.</summary>
    public const double LeastLoss = 0.01;

    /// <summary>Delay margin that earns a score of 100, in seconds.</summary>
    public const double LeastDelaySeconds = 0.015;

    public double Up;
    public double Down;
    public double Delay;
    public double Loss;

    public void Add(LinkState state, double seconds)
    {
        if (seconds <= 0) return;
        if (state.Silent)
        {
            Down += seconds;
            return;
        }
        if (!state.Known) return;
        Up += seconds;
        Delay += state.DelaySeconds * seconds;
        Loss += state.Loss * seconds;
    }

    public bool TryScore(out int points)
    {
        points = 0;
        double total = Up + Down;
        if (total == 0) return false;
        double cost = Delay / LeastDelaySeconds + Loss / LeastLoss + 100 * Down;
        double value = Math.Max(100 - cost / total, 0);
        points = (int)Math.Round(value, MidpointRounding.AwayFromZero);
        return true;
    }
}
