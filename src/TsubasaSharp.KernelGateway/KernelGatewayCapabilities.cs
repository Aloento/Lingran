using System.Globalization;

namespace TsubasaSharp.KernelGateway;

public sealed record KernelGatewayProbeInput(bool IsLinux, bool TunDevicePresent, bool NftPresent, bool IpPresent, bool HasNetAdmin,
    bool IptablesPresent = false, bool Ip6tablesPresent = false);

public sealed record KernelGatewayCapability(
    bool Available,
    bool IsLinux,
    bool TunDevicePresent,
    bool NftPresent,
    bool IpPresent,
    bool HasNetAdmin,
    string? UnavailableReason,
    bool IptablesPresent = false,
    bool Ip6tablesPresent = false);

/// <summary>Explicit capability reporting for selecting or falling back from the kernel gateway.</summary>
public static class KernelGatewayCapabilities
{
    public const int NetAdminCapability = 12;
    public const string TunDevicePath = "/dev/net/tun";
    public const string ProcStatusPath = "/proc/self/status";

    public static KernelGatewayCapability Evaluate(KernelGatewayProbeInput input)
    {
        ArgumentNullException.ThrowIfNull(input);
        var reasons = new List<string>();
        if (!input.IsLinux)
        {
            reasons.Add("the Linux kernel gateway requires Linux (TUN, netfilter, and iproute2); this host is not Linux");
        }
        else
        {
            if (!input.TunDevicePresent) reasons.Add("/dev/net/tun is not available");
            if (!input.NftPresent) reasons.Add("the nft executable was not found in PATH");
            if (!input.IpPresent) reasons.Add("the ip executable was not found in PATH");
            if (!input.HasNetAdmin) reasons.Add("CAP_NET_ADMIN is not effective (run as root or grant the capability)");
            // Host FORWARD policy is commonly DROP (especially with a userspace WARP client). The owned
            // filter-FORWARD rules for our TUN interface are the compatibility hook that lets gateway traffic
            // traverse that policy without editing, flushing, or reordering any host rule.
            if (!input.IptablesPresent) reasons.Add("the iptables executable was not found in PATH (needed for the TUN filter-FORWARD allow rules)");
            if (!input.Ip6tablesPresent) reasons.Add("the ip6tables executable was not found in PATH (needed for the TUN filter-FORWARD allow rules)");
        }
        return new KernelGatewayCapability(reasons.Count == 0, input.IsLinux, input.TunDevicePresent, input.NftPresent,
            input.IpPresent, input.HasNetAdmin, reasons.Count == 0 ? null : string.Join("; ", reasons),
            input.IptablesPresent, input.Ip6tablesPresent);
    }

    /// <summary>Probes the current process and host without changing any host state.</summary>
    public static KernelGatewayCapability Probe()
    {
        bool linux = OperatingSystem.IsLinux();
        bool tun = linux && File.Exists(TunDevicePath);
        bool nft = linux && ExecutableExists("nft");
        bool ip = linux && ExecutableExists("ip");
        bool netAdmin = linux && HasEffectiveNetAdmin(ProcStatusPath);
        bool iptables = linux && ExecutableExists("iptables");
        bool ip6tables = linux && ExecutableExists("ip6tables");
        return Evaluate(new KernelGatewayProbeInput(linux, tun, nft, ip, netAdmin, iptables, ip6tables));
    }

    private static bool ExecutableExists(string name)
    {
        string? path = Environment.GetEnvironmentVariable("PATH");
        if (string.IsNullOrEmpty(path)) return false;
        foreach (string directory in path.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            try { if (File.Exists(Path.Combine(directory, name))) return true; }
            catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException) { }
        }
        return false;
    }

    private static bool HasEffectiveNetAdmin(string procStatusPath)
    {
        try { return ParseEffectiveNetAdmin(File.ReadAllText(procStatusPath)); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }

    /// <summary>Reads CapEff from /proc/self/status content and tests CAP_NET_ADMIN (bit 12).</summary>
    public static bool ParseEffectiveNetAdmin(string procStatus)
    {
        ArgumentNullException.ThrowIfNull(procStatus);
        foreach (string line in procStatus.Split('\n'))
        {
            if (!line.StartsWith("CapEff:", StringComparison.Ordinal)) continue;
            string value = line["CapEff:".Length..].Trim();
            if (!ulong.TryParse(value, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out ulong mask)) return false;
            return (mask & (1UL << NetAdminCapability)) != 0;
        }
        return false;
    }
}
