using System.Globalization;

namespace Lingran.Privileges;

/// <summary>The effective operating-system privilege class needed by an operation.</summary>
public enum PrivilegeCapability
{
    /// <summary>A full administrator/root token (for example TUN, UAC-managed services or system DNS).</summary>
    Administrator,
    /// <summary>CAP_NET_ADMIN on Linux, or Administrator on Windows; enough to open the FastTCP raw TUN device.</summary>
    NetworkAdministrator,
}

/// <summary>Reads whether the current process already holds a required privilege without changing it.</summary>
public static class PrivilegeEnvironment
{
    /// <summary>Set to 1 to disable automatic UAC/sudo requests; callers then print the explicit manual command.</summary>
    public const string DisableEnvironmentVariable = "LINGRAN_NO_ELEVATION";

    /// <summary>Marks a process that was already started by the elevation helper.</summary>
    public const string AttemptEnvironmentVariable = "LINGRAN_ELEVATION_ATTEMPT";

    private const int LinuxNetAdminCapability = 12;

    /// <summary>True when automatic elevation was explicitly disabled for this environment.</summary>
    public static bool IsElevationDisabled =>
        string.Equals(Environment.GetEnvironmentVariable(DisableEnvironmentVariable), "1", StringComparison.Ordinal)
        || string.Equals(Environment.GetEnvironmentVariable(DisableEnvironmentVariable), "true", StringComparison.OrdinalIgnoreCase);

    /// <summary>True when the current process has an administrator or root token.</summary>
    public static bool IsElevated => Environment.IsPrivilegedProcess;

    /// <summary>True when this process was started by the elevation helper and must not request elevation again.</summary>
    public static bool IsElevationAttempt =>
        string.Equals(Environment.GetEnvironmentVariable(AttemptEnvironmentVariable), "1", StringComparison.Ordinal);

    /// <summary>Checks whether the current process can perform an operation with the requested privilege class.</summary>
    public static bool HasPrivilege(PrivilegeCapability capability)
    {
        if (Environment.IsPrivilegedProcess)
            return true;
        return capability == PrivilegeCapability.NetworkAdministrator
            && OperatingSystem.IsLinux()
            && HasCurrentLinuxEffectiveCapability(LinuxNetAdminCapability);
    }

    /// <summary>Parses a Linux CapEff mask (as printed in /proc/self/status) and tests one capability bit.</summary>
    public static bool HasLinuxEffectiveCapability(string procStatusText, int capability)
    {
        ArgumentNullException.ThrowIfNull(procStatusText);
        if (capability < 0 || capability >= 64)
            return false;
        foreach (string rawLine in procStatusText.Split('\n'))
        {
            string line = rawLine.TrimEnd('\r');
            const string prefix = "CapEff:";
            if (!line.StartsWith(prefix, StringComparison.Ordinal))
                continue;
            string value = line[prefix.Length..].Trim();
            if (!ulong.TryParse(value, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out ulong mask))
                return false;
            return (mask & (1UL << capability)) != 0;
        }
        return false;
    }

    private static bool HasCurrentLinuxEffectiveCapability(int capability)
    {
        try
        {
            return HasLinuxEffectiveCapability(File.ReadAllText("/proc/self/status"), capability);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return false;
        }
    }
}
