namespace Lingran.SystemDns.Host;

/// <summary>Selects the live platform DNS backend and validates platform-specific target options.</summary>
public static class SystemDnsBackendFactory
{
    /// <summary>Creates a backend for the supplied platform, target options, and injected command executor.</summary>
    public static SystemDnsBackendSelection Create(
        SystemDnsPlatform platform,
        ISystemDnsProcessExecutor executor,
        string? interfaceName = null,
        string? serviceName = null)
    {
        ArgumentNullException.ThrowIfNull(executor);
        switch (platform)
        {
            case SystemDnsPlatform.Windows:
                if (serviceName is not null)
                    return new SystemDnsBackendSelection(null, "The network service option (--system-dns-service) is supported only on macOS.");
                if (interfaceName is not null && !WindowsSystemDnsBackend.IsValidInterfaceName(interfaceName))
                    return new SystemDnsBackendSelection(null, "The Windows interface name is not valid: use a non-empty interface name without leading or trailing whitespace or control characters.");
                return new SystemDnsBackendSelection(new WindowsSystemDnsBackend(executor, interfaceName), null);
            case SystemDnsPlatform.Linux:
                if (interfaceName is not null)
                    return new SystemDnsBackendSelection(null, "The interface option (--system-dns-interface) is supported only on Windows.");
                if (serviceName is not null)
                    return new SystemDnsBackendSelection(null, "The network service option (--system-dns-service) is supported only on macOS.");
                return new SystemDnsBackendSelection(new LinuxSystemDnsBackend(new PhysicalSystemDnsFileSystem(), "/etc/resolv.conf"), null);
            case SystemDnsPlatform.MacOs:
                if (interfaceName is not null)
                    return new SystemDnsBackendSelection(null, "The interface option (--system-dns-interface) is supported only on Windows.");
                if (!MacOsSystemDnsBackend.IsValidServiceName(serviceName))
                    return new SystemDnsBackendSelection(null, "macOS system DNS takeover requires an explicit enabled network service name (--system-dns-service), for example \"Wi-Fi\".");
                return new SystemDnsBackendSelection(new MacOsSystemDnsBackend(executor, serviceName!), null);
            default:
                return new SystemDnsBackendSelection(null, "System DNS takeover is supported only on Windows, Linux, and macOS.");
        }
    }

    /// <summary>Creates a backend for the operating system this process is running on.</summary>
    public static SystemDnsBackendSelection CreateForCurrentPlatform(
        ISystemDnsProcessExecutor executor,
        string? interfaceName = null,
        string? serviceName = null)
    {
        if (OperatingSystem.IsWindows())
            return Create(SystemDnsPlatform.Windows, executor, interfaceName, serviceName);
        if (OperatingSystem.IsLinux())
            return Create(SystemDnsPlatform.Linux, executor, interfaceName, serviceName);
        if (OperatingSystem.IsMacOS())
            return Create(SystemDnsPlatform.MacOs, executor, interfaceName, serviceName);
        return new SystemDnsBackendSelection(null, "System DNS takeover is supported only on Windows, Linux, and macOS.");
    }
}
