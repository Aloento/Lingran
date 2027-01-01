using Lingran.QuicFec;

namespace Lingran.UdpCarrier;

/// <summary>
/// Block-FEC policy and codec bridge for LUC/1. The GF(256) Cauchy codec and the Wilson-bound
/// loss estimator are reused unchanged from the existing self-owned Lingran.QuicFec project;
/// LUC/1 adds its own datagram block framing, parity selection policy and block lifecycle.
/// </summary>
public static class LucFec
{
    /// <summary>Computes repair symbols for a block of kActual data symbols using full-block Cauchy geometry.</summary>
    public static int ChooseParity(int kActual, double lossUpperBound, double targetResidual, int maxParityR, double maxOverheadRatio)
    {
        if (kActual < 1) return 0;
        if (lossUpperBound <= 0.0) return 0;
        if (double.IsNaN(lossUpperBound)) return 0;
        int limit = Math.Min(maxParityR, LucProtocol.MaxParityR);
        if (limit <= 0) return 0;
        int r = FecRedundancy.ChooseRepairCount(kActual, Math.Min(lossUpperBound, 0.6), targetResidual, limit, maxOverheadRatio);
        return Math.Clamp(r, 0, limit);
    }

    /// <summary>Encodes r parity symbols for blockK data slots (trailing unused slots must be zero).</summary>
    public static void Encode(int blockK, int r, int symbolBytes, ReadOnlySpan<byte> dataSlots, Span<byte> paritySlots)
    {
        if (r <= 0) return;
        CauchyReedSolomon.Encode(blockK, r, symbolBytes, dataSlots, paritySlots);
    }

    /// <summary>
    /// Attempts to recover missing data slots. dataMask marks present data slots plus slots at or beyond
    /// kActual (zero-filled virtual slots). parityRows lists the Cauchy repair-row ids in paritySlots order.
    /// </summary>
    public static bool TryDecode(int blockK, int symbolBytes, Span<byte> dataSlots, ulong dataMask, ReadOnlySpan<byte> paritySlots, ReadOnlySpan<int> parityRows, int parityCount, Span<byte> workspace, out int recovered)
    {
        return CauchyReedSolomon.TryDecode(blockK, symbolBytes, dataSlots, dataMask, paritySlots, parityRows, parityCount, workspace, out recovered);
    }

    /// <summary>Block failure probability helper exposed for tests and reports (P(Binomial(k+r,p) &gt; r)).</summary>
    public static double BlockFailureProbability(int kActual, int r, double p) => FecRedundancy.BlockFailureProbability(kActual, r, p);
}
