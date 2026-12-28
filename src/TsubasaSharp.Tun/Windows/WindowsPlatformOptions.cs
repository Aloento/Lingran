namespace TsubasaSharp.Tun.Windows;

/// <summary>
/// Metric and route-metric values requested by one WindowsTunPlatformBackend transaction. All values are positive because
/// Windows route selection prefers the longest prefix, then the lowest effective metric (interface metric + route metric).
/// </summary>
public sealed record WindowsPlatformOptions
{
    /// <summary>Upper bound for the owned TUN interface metric; the lesser of this and the observed value is planned.</summary>
    public int TunInterfaceMetric { get; init; } = 5;

    /// <summary>Route metric of capture routes added to the owned Wintun interface.</summary>
    public int CaptureRouteMetric { get; init; } = 1;

    /// <summary>Route metric of bypass routes added through the original non-Wintun default path.</summary>
    public int BypassRouteMetric { get; init; } = 1;

    internal void Validate()
    {
        if (TunInterfaceMetric is < 1 or > 9999)
        {
            throw new ArgumentOutOfRangeException(nameof(TunInterfaceMetric), TunInterfaceMetric, "TunInterfaceMetric must be between 1 and 9999.");
        }
        if (CaptureRouteMetric is < 1 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(CaptureRouteMetric), CaptureRouteMetric, "CaptureRouteMetric must be between 1 and 65535.");
        }
        if (BypassRouteMetric is < 1 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(BypassRouteMetric), BypassRouteMetric, "BypassRouteMetric must be between 1 and 65535.");
        }
    }
}
