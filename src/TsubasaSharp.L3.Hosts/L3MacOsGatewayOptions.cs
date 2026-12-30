using System.Globalization;
using System.Text.RegularExpressions;

namespace TsubasaSharp.L3.Hosts;

/// <summary>
/// Explicit options for the macOS (Darwin) dual-stack L3 kernel gateway. The deployment owns one utun interface, one PF
/// filter anchor plus derived NAT and scrub (MSS clamp) anchors, its owned pool routes and the forwarding sysctl for
/// each enabled family. PF anchors are hooked into the system pf.conf through a journaled, reversible insertion; no
/// default route or DNS setting is changed. Egress traffic is pinned to <see cref="EgressInterface"/> by PF rules and
/// NAT; the configured egress must have a usable address per enabled family, while default routes are only recorded and
/// verified unchanged (a routed egress without a default route is valid when scoped routes cover its policy targets).
/// </summary>
public sealed record L3MacOsGatewayOptions
{
    public required string StateDirectory { get; init; }
    public required string EgressInterface { get; init; }
    /// <summary>Either "auto" (the kernel assigns a fresh exclusive utunN) or an explicit canonical utun0..utun65534.</summary>
    public string TunName { get; init; } = "auto";
    /// <summary>Owned PF filter anchor name; the NAT anchor is this name plus "_nat" and the scrub anchor plus "_scrub".</summary>
    public string PfAnchorName { get; init; } = "tsl3gw";
    public required L3LeaseOptions LeaseOptions { get; init; }
    public required L3PolicyTable Policy { get; init; }
    public string PfConfPath { get; init; } = "/etc/pf.conf";
    public string PfctlPath { get; init; } = "/sbin/pfctl";
    public string IfconfigPath { get; init; } = "/sbin/ifconfig";
    public string RoutePath { get; init; } = "/sbin/route";
    public string LockFileName { get; init; } = "gateway.lock";
    public string JournalFileName { get; init; } = "gateway-journal.json";

    internal bool HasIpv4 => (LeaseOptions.EnabledFamilies & L3AddressFamilies.IPv4) != 0;
    internal bool HasIpv6 => (LeaseOptions.EnabledFamilies & L3AddressFamilies.IPv6) != 0;
    internal string PfNatAnchorName => PfAnchorName + "_nat";
    internal string PfScrubAnchorName => PfAnchorName + "_scrub";

    public void Validate()
    {
        ArgumentNullException.ThrowIfNull(LeaseOptions);
        ArgumentNullException.ThrowIfNull(Policy);
        ValidateAbsolutePath(StateDirectory, nameof(StateDirectory));
        ValidateAbsolutePath(PfConfPath, nameof(PfConfPath));
        ValidateAbsolutePath(PfctlPath, nameof(PfctlPath));
        ValidateAbsolutePath(IfconfigPath, nameof(IfconfigPath));
        ValidateAbsolutePath(RoutePath, nameof(RoutePath));
        ValidateFileName(LockFileName, nameof(LockFileName));
        ValidateFileName(JournalFileName, nameof(JournalFileName));
        if (LockFileName == JournalFileName) throw new ArgumentException("The lock and journal file names must differ.");
        if (!string.Equals(TunName, "auto", StringComparison.Ordinal) && !TryParseCanonicalUtun(TunName))
            throw new ArgumentException("TunName must be 'auto' or a canonical utun0..utun65534 interface name.", nameof(TunName));
        if (!Regex.IsMatch(PfAnchorName ?? string.Empty, "^[a-z][a-z0-9_]{0,18}$", RegexOptions.CultureInvariant))
            throw new ArgumentException("PfAnchorName must match ^[a-z][a-z0-9_]{0,18}$ (the derived NAT anchor adds '_nat').", nameof(PfAnchorName));
        if (!Regex.IsMatch(EgressInterface ?? string.Empty, "^[A-Za-z0-9_.-]{1,15}$", RegexOptions.CultureInvariant) || EgressInterface is "." or "..")
            throw new ArgumentException("EgressInterface must be a valid macOS interface name (1..15 ASCII letters, digits, '_', '.', '-').", nameof(EgressInterface));
        if (TunName != "auto" && string.Equals(EgressInterface, TunName, StringComparison.Ordinal))
            throw new ArgumentException("EgressInterface must differ from TunName.", nameof(EgressInterface));
        if (!L3AddressFamilies.IsValidMask(LeaseOptions.EnabledFamilies))
            throw new ArgumentOutOfRangeException(nameof(LeaseOptions), "EnabledFamilies must be a non-empty subset of IPv4|IPv6.");
        _ = new L3LeaseManager(LeaseOptions);
        if (HasIpv4 && (LeaseOptions.Ipv4Pool is null || LeaseOptions.Ipv4Gateway is null))
            throw new ArgumentException("IPv4 pool and gateway are required when IPv4 is enabled.", nameof(LeaseOptions));
        if (HasIpv6 && (LeaseOptions.Ipv6Pool is null || LeaseOptions.Ipv6Gateway is null))
            throw new ArgumentException("IPv6 pool and gateway are required when IPv6 is enabled.", nameof(LeaseOptions));
    }

    internal static bool TryParseCanonicalUtun(string? name)
    {
        if (name is null || !name.StartsWith("utun", StringComparison.Ordinal) || name.Length <= 4 || name.Length > 14) return false;
        if (!int.TryParse(name.AsSpan(4), NumberStyles.None, CultureInfo.InvariantCulture, out int unit) || unit is < 0 or > 65534) return false;
        return string.Equals(name, "utun" + unit.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal);
    }

    private static void ValidateAbsolutePath(string path, string name)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path, name);
        bool posixAbsolute = path.Length > 1 && path[0] == '/' && path[1] != '/';
        if (path.Contains('\0') || !(Path.IsPathFullyQualified(path) || posixAbsolute))
            throw new ArgumentException("Path must be absolute and contain no NUL.", name);
    }

    private static void ValidateFileName(string value, string name)
    {
        if (string.IsNullOrEmpty(value) || value is "." or ".." || value.Length > 64 || value.IndexOfAny(['/', '\\', '\0']) >= 0 || value.Any(char.IsControl))
            throw new ArgumentException("Expected a plain file name without directory separators.", name);
    }
}
