using Lingran.ClientHost;

namespace Lingran.StreamCore.Client;

/// <summary>
/// Aggregates real per-flow StreamCore runtime telemetry for the client carrier quality monitor.
/// No value is synthesized: delivery is the receiver-reported wire delivery rate from the active
/// flows' rate controllers, loss is the maximum measured loss EWMA across those flows (adaptive
/// sender estimate and control-plane EWMA), and goodput is derived by the composite from the
/// cumulative delivered application byte counter. A carrier with no active telemetry-bearing
/// flows returns no sample so the composite never guesses.
/// </summary>
internal static class StreamCoreQualityTelemetry
{
    internal static bool TryAggregate(IReadOnlyList<StreamCoreSessionStats> stats, out ClientHostCarrierQualitySample sample)
    {
        ArgumentNullException.ThrowIfNull(stats);
        sample = default;
        if (stats.Count == 0) return false;
        long delivered = 0;
        long sent = 0;
        long datagramsSent = 0;
        long datagramsReceived = 0;
        double deliveryMbps = 0;
        double lossEwma = 0;
        bool any = false;
        foreach (StreamCoreSessionStats? flow in stats)
        {
            if (flow is null) continue;
            any = true;
            delivered += Math.Max(0, flow.AppBytesReceived);
            sent += Math.Max(0, flow.AppBytesSent);
            datagramsSent += Math.Max(0, flow.DatagramsSent);
            datagramsReceived += Math.Max(0, flow.DatagramsReceived);
            double delivery = flow.ControlDeliveredMaxMbps;
            if (double.IsFinite(delivery) && delivery > 0) deliveryMbps += delivery;
            // Each loss source is validated independently so one non-finite value never hides a real one.
            double loss = 0;
            if (double.IsFinite(flow.AdaptiveLossEwma)) loss = Math.Max(loss, Math.Clamp(flow.AdaptiveLossEwma, 0.0, 1.0));
            if (double.IsFinite(flow.ControlLossEwma)) loss = Math.Max(loss, Math.Clamp(flow.ControlLossEwma, 0.0, 1.0));
            lossEwma = Math.Max(lossEwma, loss);
        }
        if (!any) return false;
        sample = new ClientHostCarrierQualitySample
        {
            Available = true,
            LossEwma = lossEwma,
            DeliveryRateMbps = deliveryMbps,
            DeliveredApplicationBytes = delivered,
            SentApplicationBytes = sent,
            DatagramsSent = datagramsSent,
            DatagramsReceived = datagramsReceived,
        };
        return true;
    }
}
