namespace TsubasaSharp.QuicFec;

/// <summary>Adaptive repair-count selection for QUIC-FEC/1 block codes.</summary>
public static class FecRedundancy
{
    /// <summary>
    /// Failure probability P(Binomial(k+r, p) &gt; r): the block cannot be decoded from
    /// any k of its k+r transmitted symbols. Computed by summing the upper tail downward
    /// from X = n to avoid catastrophic cancellation.
    /// </summary>
    public static double BlockFailureProbability(int k, int r, double p)
    {
        if (k is < 1 or > CauchyReedSolomon.MaxBlockK) throw new ArgumentOutOfRangeException(nameof(k));
        if (r < 0 || r > CauchyReedSolomon.MaxParityR || k + r > CauchyReedSolomon.MaxTotalSymbols) throw new ArgumentOutOfRangeException(nameof(r));
        if (double.IsNaN(p) || p is < 0 or > 1) throw new ArgumentOutOfRangeException(nameof(p));
        if (p == 0) return 0.0;
        if (p == 1) return 1.0;
        int n = k + r;
        if (r >= n) return 0.0;
        double q = 1.0 - p;
        double term = Math.Pow(p, n);
        double tail = 0.0;
        for (int x = n; x > r; x--)
        {
            tail += term;
            if (x > r + 1)
                term *= (double)x / (n - x + 1) * (q / p);
        }
        return Math.Clamp(tail, 0.0, 1.0);
    }

    /// <summary>
    /// Returns the smallest r in [0, limit] with BlockFailureProbability(k, r, p) &lt;= epsilon,
    /// where limit is min(maxParityR, floor(maxOverheadRatio*k), 255-k). For k &lt; 4 the
    /// design deliberately caps initial parity at one symbol and relies on HARQ.
    /// </summary>
    public static int ChooseRepairCount(int k, double p, double epsilon, int maxParityR, double maxOverheadRatio)
        => ChooseRepairCount(k, p, epsilon, maxParityR, maxOverheadRatio, out _);

    /// <summary>
    /// Same selection as <see cref="ChooseRepairCount(int,double,double,int,double)"/>, and reports
    /// whether a repair count within the bounded budget actually met <paramref name="epsilon"/>.
    /// When the target is infeasible the budget-limited maximum is still returned so the block
    /// gets the strongest protection allowed, but callers must not mistake it for target success.
    /// </summary>
    public static int ChooseRepairCount(int k, double p, double epsilon, int maxParityR, double maxOverheadRatio, out bool targetMet)
    {
        targetMet = false;
        if (k is < 1 or > CauchyReedSolomon.MaxBlockK) throw new ArgumentOutOfRangeException(nameof(k));
        if (double.IsNaN(p) || p is < 0 or > 1) throw new ArgumentOutOfRangeException(nameof(p));
        if (double.IsNaN(epsilon) || epsilon is <= 0 or >= 1) throw new ArgumentOutOfRangeException(nameof(epsilon));
        if (maxParityR is < 0 or > CauchyReedSolomon.MaxParityR) throw new ArgumentOutOfRangeException(nameof(maxParityR));
        if (double.IsNaN(maxOverheadRatio) || maxOverheadRatio is < 0 or > 1.5) throw new ArgumentOutOfRangeException(nameof(maxOverheadRatio));
        if (p == 0) { targetMet = true; return 0; }
        // A zero parity budget cannot meet the target under any non-zero loss; reporting it as
        // met would hide that repair selection had no budget (failure probability is 1 at r=0).
        if (maxParityR == 0 || maxOverheadRatio == 0) { targetMet = false; return 0; }
        int limit = Math.Min(maxParityR, Math.Min((int)Math.Floor(maxOverheadRatio * k + 1e-9), 255 - k));
        if (limit <= 0) return 0;
        if (k < 4) { targetMet = BlockFailureProbability(k, 1, p) <= epsilon; return 1; }
        for (int r = 0; r <= limit; r++)
        {
            if (BlockFailureProbability(k, r, p) <= epsilon) { targetMet = true; return r; }
        }
        return limit;
    }
}
