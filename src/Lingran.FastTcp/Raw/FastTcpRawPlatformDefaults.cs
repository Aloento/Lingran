using System.Globalization;

namespace Lingran.FastTcp.Raw;

/// <summary>Automatic discovery defaults for native raw FastTCP packet devices.</summary>
public static class FastTcpRawPlatformDefaults
{
    /// <summary>WinDivert dynamic library file name.</summary>
    public const string WinDivertDllFileName = "WinDivert.dll";

    private static readonly string[] BundledWinDivertDirectories = ["WinDivert", "windivert", "runtime/WinDivert", "runtime/windivert", "runtimes/win-x64/native"];

    /// <summary>Builds the narrow server-side capture filter for one raw listener port.</summary>
    public static string BuildServerFilter(int rawPort)
    {
        ValidatePort(rawPort);
        return "tcp and tcp.DstPort == " + rawPort.ToString(CultureInfo.InvariantCulture);
    }

    /// <summary>Builds the narrow client-side capture filter for the raw peer port in both directions.</summary>
    public static string BuildClientFilter(int rawPort)
    {
        ValidatePort(rawPort);
        string port = rawPort.ToString(CultureInfo.InvariantCulture);
        return "tcp and (tcp.SrcPort == " + port + " or tcp.DstPort == " + port + ")";
    }

    /// <summary>Returns the configured WinDivert path or discovers WinDivert.dll beside the application or in its bundled runtime folders.</summary>
    public static string? TryFindWinDivertSupply(string? configuredPath = null, IEnumerable<string>? searchRoots = null)
    {
        if (!string.IsNullOrWhiteSpace(configuredPath)) return configuredPath;
        foreach (string root in searchRoots ?? DefaultSearchRoots())
        {
            if (string.IsNullOrWhiteSpace(root)) continue;
            if (File.Exists(Path.Combine(root, WinDivertDllFileName))) return root;
            foreach (string relative in BundledWinDivertDirectories)
            {
                string directory = Path.Combine(root, relative.Replace('/', Path.DirectorySeparatorChar));
                if (File.Exists(Path.Combine(directory, WinDivertDllFileName))) return directory;
            }
        }
        return null;
    }

    /// <summary>Finds an existing Linux TUN interface from sysfs entries whose tun_flags mark IFF_TUN.</summary>
    public static string? TryDetectLinuxTunInterface(string? sysClassNetRoot = null)
    {
        string root = sysClassNetRoot ?? "/sys/class/net";
        if (!Directory.Exists(root)) return null;
        string[] directories;
        try { directories = Directory.GetDirectories(root); }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or DirectoryNotFoundException) { return null; }
        foreach (string directory in directories.OrderBy(static path => path, StringComparer.Ordinal))
        {
            string name = Path.GetFileName(directory);
            if (string.IsNullOrWhiteSpace(name) || name is "." or ".." or "lo" || name.Length > 15) continue;
            string flagsPath = Path.Combine(directory, "tun_flags");
            if (!File.Exists(flagsPath)) continue;
            try
            {
                string text = File.ReadAllText(flagsPath).Trim();
                if (text.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) text = text[2..];
                if (!int.TryParse(text, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out int flags)) continue;
                if ((flags & 0x0001) != 0) return name;
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException) { }
        }
        return null;
    }

    private static IEnumerable<string> DefaultSearchRoots()
    {
        var roots = new List<string>();
        string baseDirectory = AppContext.BaseDirectory;
        if (!string.IsNullOrWhiteSpace(baseDirectory))
        {
            roots.Add(baseDirectory);
            string? parent = Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(baseDirectory));
            if (!string.IsNullOrWhiteSpace(parent)) roots.Add(parent);
        }
        string? processPath = Environment.ProcessPath;
        if (!string.IsNullOrWhiteSpace(processPath))
        {
            string? directory = Path.GetDirectoryName(processPath);
            if (!string.IsNullOrWhiteSpace(directory) && !roots.Contains(directory, StringComparer.OrdinalIgnoreCase)) roots.Add(directory);
        }
        return roots;
    }

    private static void ValidatePort(int rawPort)
    {
        if (rawPort is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(rawPort), rawPort, "Raw port must be between 1 and 65535.");
    }
}
