namespace Lingran.FastTcp.WinDivert;

/// <summary>
/// Locates the unmodified WinDivert 2.2.2 x64 files distributed with Windows Lingran archives. The archive stages
/// WinDivert.dll and WinDivert64.sys beside each application executable; a 'windivert' subdirectory is searched as
/// a fallback. Explicit paths always take precedence over the bundled locations. Path discovery performs no native
/// validation or loading by itself.
/// </summary>
public static class WinDivertBundledSupply
{
    public const string DllFileName = "WinDivert.dll";
    public const string DriverFileName = "WinDivert64.sys";
    public const string SubdirectoryName = "windivert";

    /// <summary>Candidate bundled directories for an application, in preference order.</summary>
    public static IReadOnlyList<string> GetSearchDirectories(string? applicationDirectory = null)
    {
        string baseDirectory = Path.GetFullPath(string.IsNullOrWhiteSpace(applicationDirectory) ? AppContext.BaseDirectory : applicationDirectory);
        return new[] { baseDirectory, Path.Combine(baseDirectory, SubdirectoryName) };
    }

    /// <summary>Returns the first bundled directory containing WinDivert.dll and WinDivert64.sys, or null.</summary>
    public static string? TryFindBundledDirectory(string? applicationDirectory = null)
    {
        foreach (string candidate in GetSearchDirectories(applicationDirectory))
        {
            if (File.Exists(Path.Combine(candidate, DllFileName)) && File.Exists(Path.Combine(candidate, DriverFileName)))
                return candidate;
        }
        return null;
    }

    /// <summary>
    /// Resolves an explicit WinDivert.dll path or directory first, otherwise the bundled location. Missing explicit
    /// paths preserve the file/directory exceptions of the native provider; a missing bundle fails with
    /// <see cref="WinDivertSupplyException"/>.
    /// </summary>
    public static string ResolveDirectory(string? explicitDllPathOrDirectory = null, string? applicationDirectory = null)
    {
        if (!string.IsNullOrWhiteSpace(explicitDllPathOrDirectory))
        {
            string full = Path.GetFullPath(explicitDllPathOrDirectory);
            if (Directory.Exists(full)) return full;
            if (File.Exists(full))
            {
                string? directory = Path.GetDirectoryName(full);
                if (string.IsNullOrEmpty(directory)) throw new IOException("Cannot determine the directory of '" + full + "'.");
                return directory;
            }
            if (full.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
                throw new FileNotFoundException("WinDivert DLL path was not found.", full);
            throw new DirectoryNotFoundException("WinDivert directory was not found: '" + full + "'.");
        }

        return TryFindBundledDirectory(applicationDirectory)
            ?? throw new WinDivertSupplyException($"Bundled WinDivert {WinDivertSupply.Version} x64 ({DllFileName} and {DriverFileName}) was not found beside the application or in its '{SubdirectoryName}' subdirectory. Reinstall the Windows x64 archive or set an explicit WinDivert directory.");
    }

    /// <summary>Validates the bundled WinDivert files (pinned SHA-256 and driver Authenticode) and returns the directory.</summary>
    public static string ValidateBundledDirectory(string? applicationDirectory = null)
    {
        string directory = ResolveDirectory(null, applicationDirectory);
        WinDivertSupply.ValidateDirectory(directory);
        return directory;
    }
}
