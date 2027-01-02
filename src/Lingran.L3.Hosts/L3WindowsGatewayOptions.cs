using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace Lingran.L3.Hosts;

/// <summary>
/// Explicit options for the Windows L3 kernel gateway. Everything owned (Wintun adapter, WFP provider/sublayer and
/// filters, WinNAT instances, pool routes, forwarding switches) is derived from these values and journaled.
/// </summary>
public sealed record L3WindowsGatewayOptions
{
    /// <summary>Default WFP provider key for the Lingran L3 gateway (journaled; configurable for parallel deployments).</summary>
    public static readonly Guid DefaultWfpProviderKey = new("3d6b0f6a-9f0e-4f37-9f3a-5a4d7c2e8b11");
    /// <summary>Default WFP sublayer key for the Lingran L3 gateway (journaled; configurable for parallel deployments).</summary>
    public static readonly Guid DefaultWfpSublayerKey = new("3d6b0f6a-9f0e-4f37-9f3a-5a4d7c2e8b12");

    public required string StateDirectory { get; init; }
    public required string EgressInterface { get; init; }
    public string TunName { get; init; } = "tsl3s0";
    public string TunTunnelType { get; init; } = "Lingran-L3-Gateway";
    /// <summary>Optional absolute path to the official wintun.dll; null loads only the DLL next to the application.</summary>
    public string? WintunDllPath { get; init; }
    /// <summary>WinDivert backend only: absolute directory holding the pinned official WinDivert.dll and WinDivert64.sys; Windows archives stage both files in the server directory.</summary>
    public string? WinDivertDllDirectory { get; init; }
    /// <summary>WinDivert backend only: optional explicit external NAT IPv4 address on the egress interface (null = first usable egress address).</summary>
    public IPAddress? WinDivertExternalIpv4 { get; init; }
    /// <summary>WinDivert backend only: optional explicit external NAT IPv6 address on the egress interface (null = first usable egress address).</summary>
    public IPAddress? WinDivertExternalIpv6 { get; init; }
    /// <summary>WFP sublayer weight used by the WinDivert backend (must stay below WinDivert's fixed UINT16_MAX sublayer weight).</summary>
    public ushort WinDivertWfpSublayerWeight { get; init; } = 32768;
    /// <summary>WinDivert engine: idle timeout in seconds for UDP flow mappings (1..3600; default 60).</summary>
    public int WinDivertUdpIdleSeconds { get; init; } = 60;
    /// <summary>WinDivert engine: idle timeout in seconds for TCP flow mappings (1..3600; default 300).</summary>
    public int WinDivertTcpIdleSeconds { get; init; } = 300;
    /// <summary>WinDivert engine: idle timeout in seconds for ICMP echo identifier mappings (1..3600; default 60).</summary>
    public int WinDivertIcmpIdleSeconds { get; init; } = 60;
    /// <summary>WinDivert engine: inclusive first external port for stateful TCP/UDP mappings (1024..65535; default 49152).</summary>
    public ushort WinDivertPortRangeStart { get; init; } = 49152;
    /// <summary>WinDivert engine: inclusive last external port for stateful TCP/UDP mappings (winDivertPortRangeStart..65535; default 65535).</summary>
    public ushort WinDivertPortRangeEnd { get; init; } = 65535;
    public required L3LeaseOptions LeaseOptions { get; init; }
    public required L3PolicyTable Policy { get; init; }
    public string WfpProviderName { get; init; } = "Lingran L3 Gateway";
    public string WfpSublayerName { get; init; } = "Lingran L3 Gateway Filters";
    public Guid WfpProviderKey { get; init; } = DefaultWfpProviderKey;
    public Guid WfpSublayerKey { get; init; } = DefaultWfpSublayerKey;
    /// <summary>WFP sublayer weight (1..65535). Higher weights are evaluated first; 65535 is the maximum.</summary>
    public ushort WfpSublayerWeight { get; init; } = ushort.MaxValue;
    /// <summary>Base WinNAT instance name; per-family instances are named &lt;NatName&gt;-v4 and &lt;NatName&gt;-v6.</summary>
    public string NatName { get; init; } = "Lingran-L3-Gateway";
    /// <summary>Route metric used for the owned pool routes pointing at the Wintun adapter.</summary>
    public int RouteMetric { get; init; } = 4242;
    public string PowerShellPath { get; init; } = "powershell.exe";
    public string LockFileName { get; init; } = "gateway.lock";
    public string JournalFileName { get; init; } = "gateway-journal.json";

    internal bool HasIpv4 => (LeaseOptions.EnabledFamilies & L3AddressFamilies.IPv4) != 0;
    internal bool HasIpv6 => (LeaseOptions.EnabledFamilies & L3AddressFamilies.IPv6) != 0;

    internal string NatNameFor(bool ipv6) => NatName + (ipv6 ? "-v6" : "-v4");

    /// <summary>Validates every option invariant without touching kernel state or creating directories/adapters.</summary>
    public void Validate()
    {
        ArgumentNullException.ThrowIfNull(LeaseOptions);
        ArgumentNullException.ThrowIfNull(Policy);
        ValidateAbsolutePath(StateDirectory, nameof(StateDirectory));
        ValidateFileName(LockFileName, nameof(LockFileName));
        ValidateFileName(JournalFileName, nameof(JournalFileName));
        if (LockFileName == JournalFileName) throw new ArgumentException("The lock and journal file names must differ.");
        if (!Regex.IsMatch(TunName, "^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$", RegexOptions.CultureInvariant))
            throw new ArgumentException("TunName must match ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ (a Windows adapter alias without spaces or quotes).", nameof(TunName));
        if (!Regex.IsMatch(TunTunnelType, "^[A-Za-z0-9][A-Za-z0-9 _().-]{0,63}$", RegexOptions.CultureInvariant))
            throw new ArgumentException("TunTunnelType must match ^[A-Za-z0-9][A-Za-z0-9 _().-]{0,63}$.", nameof(TunTunnelType));
        // Adapter aliases are user-controlled and localized on non-English Windows (for example '以太网');
        // the host scripts only ever address interfaces by InterfaceIndex, never by alias.
        if (string.IsNullOrWhiteSpace(EgressInterface) || EgressInterface.Length > 128 || EgressInterface.Any(char.IsControl)
            || !Regex.IsMatch(EgressInterface, "^[\\p{L}\\p{N}][\\p{L}\\p{N} _().#+@&*,-]{0,127}$", RegexOptions.CultureInvariant))
            throw new ArgumentException("EgressInterface must be a single-line Windows adapter alias: 1..128 letters/digits (Unicode), space, '_', '(', ')', '.', '#', '+', '@', '&', '*', ',' or '-', starting with a letter or digit.", nameof(EgressInterface));
        if (string.Equals(EgressInterface, TunName, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("EgressInterface must differ from TunName.", nameof(EgressInterface));
        ValidateDisplayName(WfpProviderName, nameof(WfpProviderName));
        ValidateDisplayName(WfpSublayerName, nameof(WfpSublayerName));
        if (WfpProviderKey == Guid.Empty) throw new ArgumentException("WfpProviderKey must not be empty.", nameof(WfpProviderKey));
        if (WfpSublayerKey == Guid.Empty) throw new ArgumentException("WfpSublayerKey must not be empty.", nameof(WfpSublayerKey));
        if (WfpProviderKey == WfpSublayerKey) throw new ArgumentException("WfpProviderKey and WfpSublayerKey must differ.", nameof(WfpSublayerKey));
        if (WfpSublayerWeight == 0) throw new ArgumentOutOfRangeException(nameof(WfpSublayerWeight), "WfpSublayerWeight must be 1..65535.");
        if (!Regex.IsMatch(NatName, "^[A-Za-z0-9][A-Za-z0-9_.-]{0,40}$", RegexOptions.CultureInvariant))
            throw new ArgumentException("NatName must match ^[A-Za-z0-9][A-Za-z0-9_.-]{0,40}$.", nameof(NatName));
        if (RouteMetric is < 1 or > 65_535) throw new ArgumentOutOfRangeException(nameof(RouteMetric), "RouteMetric must be 1..65535.");
        ValidateExecutable(PowerShellPath, nameof(PowerShellPath));
        if (WintunDllPath is not null)
        {
            ValidateAbsolutePath(WintunDllPath, nameof(WintunDllPath));
            if (WintunDllPath.EndsWith(Path.DirectorySeparatorChar) || WintunDllPath.EndsWith(Path.AltDirectorySeparatorChar))
                throw new ArgumentException("WintunDllPath must name a file, not a directory.", nameof(WintunDllPath));
        }
        if (WinDivertDllDirectory is not null)
        {
            ValidateAbsolutePath(WinDivertDllDirectory, nameof(WinDivertDllDirectory));
            if (WinDivertDllDirectory.EndsWith(Path.DirectorySeparatorChar) || WinDivertDllDirectory.EndsWith(Path.AltDirectorySeparatorChar))
                throw new ArgumentException("WinDivertDllDirectory must name a directory path without a trailing separator.", nameof(WinDivertDllDirectory));
        }
        if (WinDivertExternalIpv4 is not null && (WinDivertExternalIpv4.AddressFamily != AddressFamily.InterNetwork || WinDivertExternalIpv4.Equals(IPAddress.Any) || IPAddress.IsLoopback(WinDivertExternalIpv4)))
            throw new ArgumentException("WinDivertExternalIpv4 must be a non-loopback IPv4 unicast address.", nameof(WinDivertExternalIpv4));
        if (WinDivertExternalIpv6 is not null && (WinDivertExternalIpv6.AddressFamily != AddressFamily.InterNetworkV6 || WinDivertExternalIpv6.Equals(IPAddress.IPv6Any) || IPAddress.IsLoopback(WinDivertExternalIpv6) || WinDivertExternalIpv6.IsIPv6LinkLocal || WinDivertExternalIpv6.IsIPv6Multicast))
            throw new ArgumentException("WinDivertExternalIpv6 must be a non-loopback, non-link-local, non-multicast IPv6 unicast address.", nameof(WinDivertExternalIpv6));
        if (WinDivertWfpSublayerWeight is 0 or 65535)
            throw new ArgumentOutOfRangeException(nameof(WinDivertWfpSublayerWeight), "WinDivertWfpSublayerWeight must be 1..65534 so the WinDivert callout sublayer (65535) is evaluated first.");
        if (WinDivertUdpIdleSeconds is < 1 or > 3600) throw new ArgumentOutOfRangeException(nameof(WinDivertUdpIdleSeconds), "WinDivertUdpIdleSeconds must be 1..3600.");
        if (WinDivertTcpIdleSeconds is < 1 or > 3600) throw new ArgumentOutOfRangeException(nameof(WinDivertTcpIdleSeconds), "WinDivertTcpIdleSeconds must be 1..3600.");
        if (WinDivertIcmpIdleSeconds is < 1 or > 3600) throw new ArgumentOutOfRangeException(nameof(WinDivertIcmpIdleSeconds), "WinDivertIcmpIdleSeconds must be 1..3600.");
        if (WinDivertPortRangeStart < 1024 || WinDivertPortRangeEnd > 65535 || WinDivertPortRangeStart > WinDivertPortRangeEnd)
            throw new ArgumentOutOfRangeException(nameof(WinDivertPortRangeStart), "WinDivertPortRangeStart/End must satisfy 1024 <= start <= end <= 65535.");
        if (!L3AddressFamilies.IsValidMask(LeaseOptions.EnabledFamilies))
            throw new ArgumentOutOfRangeException(nameof(LeaseOptions), "EnabledFamilies must be a non-empty subset of IPv4|IPv6.");
        _ = new L3LeaseManager(LeaseOptions);
        if (HasIpv4 && (LeaseOptions.Ipv4Pool is null || LeaseOptions.Ipv4Gateway is null))
            throw new ArgumentException("IPv4 pool and gateway are required when IPv4 is enabled.", nameof(LeaseOptions));
        if (HasIpv6 && (LeaseOptions.Ipv6Pool is null || LeaseOptions.Ipv6Gateway is null))
            throw new ArgumentException("IPv6 pool and gateway are required when IPv6 is enabled.", nameof(LeaseOptions));
    }

    private static void ValidateAbsolutePath(string path, string name)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path, name);
        if (path.Contains('\0') || !Path.IsPathFullyQualified(path))
            throw new ArgumentException("Path must be absolute and contain no NUL.", name);
    }

    private static void ValidateFileName(string value, string name)
    {
        if (string.IsNullOrEmpty(value) || value is "." or ".." || value.Length > 64 || value.IndexOfAny(['/', '\\', '\0']) >= 0 || value.Any(char.IsControl))
            throw new ArgumentException("Expected a plain file name without directory separators.", name);
    }

    private static void ValidateDisplayName(string value, string name)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 128 || value.Contains('\0') || value.Any(char.IsControl))
            throw new ArgumentException("Display names must be 1..128 characters without control characters.", name);
    }

    private static void ValidateExecutable(string value, string name)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 260 || value.Contains('\0') || value.Any(char.IsControl))
            throw new ArgumentException("Expected an executable name or absolute path.", name);
        if (value.IndexOfAny(['/', '\\']) >= 0 && !Path.IsPathFullyQualified(value))
            throw new ArgumentException("An executable path containing a directory separator must be absolute.", name);
    }
}
