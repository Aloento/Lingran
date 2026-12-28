namespace TsubasaSharp.V1.Config;

/// <summary>Desktop platforms for which local data locations can be planned.</summary>
public enum ConfigPlatform
{
    Windows,
    MacOS,
    Linux,
}

/// <summary>
/// Inputs for <see cref="LocalDataPathPlanner"/>. Paths are plain strings for a
/// target platform; nothing is resolved against the current machine or file
/// system. Overrides correspond to the platform's standard location variables.
/// </summary>
public sealed record LocalDataPathEnvironment
{
    public required ConfigPlatform Platform { get; init; }

    /// <summary>An absolute home directory for the target platform.</summary>
    public required string HomeDirectory { get; init; }

    /// <summary>Windows only: absolute LOCALAPPDATA override; defaults to HomeDirectory\AppData\Local.</summary>
    public string? LocalAppDataDirectory { get; init; }

    /// <summary>Linux only: XDG_CONFIG_HOME override (ignored when relative or unsafe).</summary>
    public string? XdgConfigHome { get; init; }

    /// <summary>Linux only: XDG_DATA_HOME override (ignored when relative or unsafe).</summary>
    public string? XdgDataHome { get; init; }

    /// <summary>Linux only: XDG_CACHE_HOME override (ignored when relative or unsafe).</summary>
    public string? XdgCacheHome { get; init; }

    /// <summary>Linux only: XDG_STATE_HOME override (ignored when relative or unsafe).</summary>
    public string? XdgStateHome { get; init; }
}

/// <summary>Planned, not-yet-created local locations for configuration and runtime data.</summary>
public sealed record LocalDataPathPlan
{
    public required ConfigPlatform Platform { get; init; }

    public required string ConfigFile { get; init; }

    public required string SnapshotDirectory { get; init; }

    public required string RuleSetDirectory { get; init; }

    public required string CacheDirectory { get; init; }

    public required string LogDirectory { get; init; }
}

/// <summary>
/// Pure local-data path policy. It never creates directories, reads files or
/// inspects the host OS; the requested platform controls separators and layout.
/// Defaults stay in per-user application locations, never the repository or a
/// shared-public folder. The caller decides whether to create the directories.
/// </summary>
public static class LocalDataPathPlanner
{
    public const string DirectoryName = "TsubasaSharp";
    public const string ConfigFileName = "config.json";

    /// <summary>Plans default locations for a platform and absolute home directory.</summary>
    public static LocalDataPathPlan Plan(ConfigPlatform platform, string homeDirectory) =>
        Plan(new LocalDataPathEnvironment { Platform = platform, HomeDirectory = homeDirectory });

    /// <summary>Plans locations from a platform-specific environment description.</summary>
    public static LocalDataPathPlan Plan(LocalDataPathEnvironment environment)
    {
        ArgumentNullException.ThrowIfNull(environment);
        return environment.Platform switch
        {
            ConfigPlatform.Windows => PlanWindows(environment),
            ConfigPlatform.MacOS => PlanMacOS(environment),
            ConfigPlatform.Linux => PlanLinux(environment),
            _ => throw new ArgumentOutOfRangeException(nameof(environment.Platform), "The platform identifier is not supported."),
        };
    }

    private static LocalDataPathPlan PlanWindows(LocalDataPathEnvironment environment)
    {
        var home = RequireWindowsAbsolute(environment.HomeDirectory, nameof(environment.HomeDirectory));
        var localAppData = string.IsNullOrEmpty(environment.LocalAppDataDirectory)
            ? AppendWindows(home, "AppData", "Local")
            : RequireWindowsAbsolute(environment.LocalAppDataDirectory, nameof(environment.LocalAppDataDirectory));
        var application = AppendWindows(localAppData, DirectoryName);
        return new LocalDataPathPlan
        {
            Platform = ConfigPlatform.Windows,
            ConfigFile = AppendWindows(application, ConfigFileName),
            SnapshotDirectory = AppendWindows(application, "snapshots"),
            RuleSetDirectory = AppendWindows(application, "rulesets"),
            CacheDirectory = AppendWindows(application, "cache"),
            LogDirectory = AppendWindows(application, "logs"),
        };
    }

    private static LocalDataPathPlan PlanMacOS(LocalDataPathEnvironment environment)
    {
        var home = RequireUnixAbsolute(environment.HomeDirectory, nameof(environment.HomeDirectory));
        var application = AppendUnix(home, "Library", "Application Support", DirectoryName);
        return new LocalDataPathPlan
        {
            Platform = ConfigPlatform.MacOS,
            ConfigFile = AppendUnix(application, ConfigFileName),
            SnapshotDirectory = AppendUnix(application, "snapshots"),
            RuleSetDirectory = AppendUnix(application, "rulesets"),
            CacheDirectory = AppendUnix(home, "Library", "Caches", DirectoryName),
            LogDirectory = AppendUnix(home, "Library", "Logs", DirectoryName),
        };
    }

    private static LocalDataPathPlan PlanLinux(LocalDataPathEnvironment environment)
    {
        var home = RequireUnixAbsolute(environment.HomeDirectory, nameof(environment.HomeDirectory));
        var configRoot = XdgDirectory(environment.XdgConfigHome, home, [".config"]);
        var dataRoot = XdgDirectory(environment.XdgDataHome, home, [".local", "share"]);
        var cacheRoot = XdgDirectory(environment.XdgCacheHome, home, [".cache"]);
        var stateRoot = XdgDirectory(environment.XdgStateHome, home, [".local", "state"]);
        var config = AppendUnix(configRoot, DirectoryName);
        var data = AppendUnix(dataRoot, DirectoryName);
        var cache = AppendUnix(cacheRoot, DirectoryName);
        var state = AppendUnix(stateRoot, DirectoryName);
        return new LocalDataPathPlan
        {
            Platform = ConfigPlatform.Linux,
            ConfigFile = AppendUnix(config, ConfigFileName),
            SnapshotDirectory = AppendUnix(data, "snapshots"),
            RuleSetDirectory = AppendUnix(data, "rulesets"),
            CacheDirectory = cache,
            LogDirectory = AppendUnix(state, "logs"),
        };
    }

    private static string XdgDirectory(string? value, string home, string[] fallback)
    {
        if (!string.IsNullOrEmpty(value) && TryNormalizeUnixAbsolute(value, out var normalized))
        {
            return normalized;
        }

        return AppendUnix(home, fallback);
    }

    private static string RequireWindowsAbsolute(string? value, string parameterName)
    {
        if (!TryNormalizeWindowsAbsolute(value, out var normalized))
        {
            throw new ArgumentException(
                "The value must be an absolute Windows path without '.' or '..' segments or control characters.",
                parameterName);
        }

        return normalized;
    }

    private static string RequireUnixAbsolute(string? value, string parameterName)
    {
        if (!TryNormalizeUnixAbsolute(value, out var normalized))
        {
            throw new ArgumentException(
                "The value must be an absolute POSIX path without '.' or '..' segments or control characters.",
                parameterName);
        }

        return normalized;
    }

    private static string AppendUnix(string root, params string[] parts)
    {
        var suffix = string.Join('/', parts);
        return root == "/" ? "/" + suffix : root + "/" + suffix;
    }

    private static string AppendWindows(string root, params string[] parts)
    {
        var suffix = string.Join('\\', parts);
        return root.EndsWith('\\') ? root + suffix : root + "\\" + suffix;
    }

    private static bool ContainsControl(string value)
    {
        foreach (var c in value)
        {
            if (char.IsControl(c))
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryNormalizeUnixAbsolute(string? value, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrEmpty(value) || value[0] != '/' || ContainsControl(value))
        {
            return false;
        }

        var segments = new List<string>();
        foreach (var part in value.Split('/'))
        {
            if (part.Length == 0)
            {
                continue;
            }

            if (part is "." or "..")
            {
                return false;
            }

            segments.Add(part);
        }

        normalized = segments.Count == 0 ? "/" : "/" + string.Join('/', segments);
        return true;
    }

    private static bool TryNormalizeWindowsAbsolute(string? value, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrEmpty(value) || ContainsControl(value))
        {
            return false;
        }

        var candidate = value.Replace('/', '\\');
        if (candidate.Length >= 3
            && char.IsAsciiLetter(candidate[0])
            && candidate[1] == ':'
            && candidate[2] == '\\')
        {
            if (!TrySplitWindowsSegments(candidate[3..], out var driveSegments))
            {
                return false;
            }

            var drive = char.ToUpperInvariant(candidate[0]);
            normalized = drive + ":\\" + string.Join('\\', driveSegments);
            return true;
        }

        if (candidate.StartsWith("\\\\", StringComparison.Ordinal))
        {
            if (candidate.StartsWith("\\\\?\\", StringComparison.Ordinal)
                || candidate.StartsWith("\\\\.\\", StringComparison.Ordinal))
            {
                return false;
            }

            var parts = candidate[2..].Split('\\', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2)
            {
                return false;
            }

            foreach (var part in parts)
            {
                if (part is "." or "..")
                {
                    return false;
                }
            }

            normalized = "\\\\" + string.Join('\\', parts);
            return true;
        }

        return false;
    }

    private static bool TrySplitWindowsSegments(string remainder, out string[] segments)
    {
        var parts = remainder.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        foreach (var part in parts)
        {
            if (part is "." or "..")
            {
                segments = [];
                return false;
            }
        }

        segments = parts;
        return true;
    }
}
