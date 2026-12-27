using System.Globalization;

namespace TsubasaSharp.Firewall;

/// <summary>Reads the process's own effective capability mask without invoking any external program.</summary>
internal static class LinuxCapabilities
{
    private const int CapNetAdminBit = 12;

    /// <summary>True only on Linux when /proc/self/status proves CAP_NET_ADMIN is effective; otherwise fails closed.</summary>
    internal static bool HasNetAdmin()
    {
        if (!OperatingSystem.IsLinux()) return false;
        try
        {
            return StatusIncludesNetAdmin(File.ReadLines("/proc/self/status"));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return false;
        }
    }

    internal static bool StatusIncludesNetAdmin(IEnumerable<string> lines)
    {
        foreach (string line in lines)
        {
            if (!line.StartsWith("CapEff:", StringComparison.Ordinal)) continue;
            string text = line["CapEff:".Length..].Trim();
            return ulong.TryParse(text, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out ulong mask)
                && (mask & (1UL << CapNetAdminBit)) != 0;
        }
        return false;
    }
}
