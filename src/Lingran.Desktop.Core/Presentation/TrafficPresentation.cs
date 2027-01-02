using System.Globalization;
using Lingran.Desktop.Core.Localization;
using Lingran.Desktop.Runtime;

namespace Lingran.Desktop.Core.Presentation;

/// <summary>Formats measured byte totals, windowed speeds and per-node traffic rows for desktop views.</summary>
public static class TrafficPresentation
{
    private static readonly string[] Units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];

    /// <summary>Formats a byte total using binary units; zero and negative values are shown as 0 B.</summary>
    public static string Bytes(long bytes)
    {
        if (bytes <= 0)
            return "0 B";
        double value = bytes;
        int unit = 0;
        while (value >= 1024 && unit < Units.Length - 1)
        {
            value /= 1024;
            unit++;
        }
        return unit == 0
            ? bytes.ToString(CultureInfo.InvariantCulture) + " B"
            : value.ToString("0.0", CultureInfo.InvariantCulture) + " " + Units[unit];
    }

    /// <summary>Formats a byte rate using binary units; zero and negative values are shown as 0 B/s.</summary>
    public static string Rate(double bytesPerSecond)
    {
        if (!(bytesPerSecond > 0))
            return "0 B/s";
        double value = bytesPerSecond;
        int unit = 0;
        while (value >= 1024 && unit < Units.Length - 1)
        {
            value /= 1024;
            unit++;
        }
        string formatted = unit == 0
            ? value.ToString("0", CultureInfo.InvariantCulture)
            : value.ToString("0.0", CultureInfo.InvariantCulture);
        return formatted + " " + Units[unit] + "/s";
    }

    /// <summary>Formats cumulative upload and download totals with direction arrows.</summary>
    public static string Totals(AppLocalizer text, long uploadedBytes, long downloadedBytes) =>
        text.Format("traffic.totals.format", Bytes(uploadedBytes), Bytes(downloadedBytes));

    /// <summary>Formats current upload and download speeds with direction arrows.</summary>
    public static string Speed(AppLocalizer text, double uploadBytesPerSecond, double downloadBytesPerSecond) =>
        text.Format("traffic.speed.format", Rate(uploadBytesPerSecond), Rate(downloadBytesPerSecond));

    /// <summary>Projects node traffic rows in configured node order, or an empty list before any data exists.</summary>
    public static IReadOnlyList<TrafficNodeItem> Nodes(DesktopRuntimeTrafficSnapshot? traffic, AppLocalizer text)
    {
        if (traffic is null || traffic.Nodes.Count == 0)
            return [];
        var items = new TrafficNodeItem[traffic.Nodes.Count];
        for (int index = 0; index < traffic.Nodes.Count; index++)
        {
            DesktopRuntimeNodeTrafficSnapshot node = traffic.Nodes[index];
            items[index] = new TrafficNodeItem(
                node.NodeId,
                Totals(text, node.UploadedBytes, node.DownloadedBytes),
                Speed(text, node.UploadBytesPerSecond, node.DownloadBytesPerSecond),
                node.ActiveFlows.ToString(CultureInfo.InvariantCulture));
        }
        return items;
    }
}

/// <summary>One localized row in the per-node traffic distribution.</summary>
public sealed record TrafficNodeItem(string NodeId, string TotalsText, string SpeedText, string ActiveFlowsText);
