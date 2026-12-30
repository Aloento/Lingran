using System.Text.RegularExpressions;

namespace TsubasaSharp.L3.Hosts;

/// <summary>Explicit options for the Linux L3 kernel gateway. Everything owned (TUN, nft table, route table, rule priority, sysctls) is derived from these values and recorded in a journal.</summary>
public sealed record L3LinuxGatewayOptions
{
    public required string StateDirectory { get; init; }
    public required string EgressInterface { get; init; }
    public string TunName { get; init; } = "tsl3s0";
    public string NftTableName { get; init; } = "tsl3";
    /// <summary>Dedicated routing table number (1..252 or 256..2000000000, never 253/254/255); no default route is ever changed.</summary>
    public int RouteTable { get; init; } = 4242;
    /// <summary>Dedicated ip-rule priority (1..32765) steering traffic to the pool into the routing table.</summary>
    public int RulePriority { get; init; } = 4240;
    public required L3LeaseOptions LeaseOptions { get; init; }
    public required L3PolicyTable Policy { get; init; }
    public string IpCommandPath { get; init; } = "/usr/sbin/ip";
    public string NftCommandPath { get; init; } = "/usr/sbin/nft";
    public string LockFileName { get; init; } = "gateway.lock";
    public string JournalFileName { get; init; } = "gateway-journal.json";

    internal bool HasIpv4 => (LeaseOptions.EnabledFamilies & L3AddressFamilies.IPv4) != 0;
    internal bool HasIpv6 => (LeaseOptions.EnabledFamilies & L3AddressFamilies.IPv6) != 0;

    internal void Validate()
    {
        ArgumentNullException.ThrowIfNull(LeaseOptions);
        ArgumentNullException.ThrowIfNull(Policy);
        ValidateAbsolutePath(StateDirectory, nameof(StateDirectory));
        ValidateAbsolutePath(IpCommandPath, nameof(IpCommandPath));
        ValidateAbsolutePath(NftCommandPath, nameof(NftCommandPath));
        ValidateFileName(LockFileName, nameof(LockFileName));
        ValidateFileName(JournalFileName, nameof(JournalFileName));
        if (LockFileName == JournalFileName) throw new ArgumentException("The lock and journal file names must differ.");
        if (!Regex.IsMatch(TunName, "^[a-z][a-z0-9_]{0,14}$", RegexOptions.CultureInvariant)) throw new ArgumentException("TunName must match ^[a-z][a-z0-9_]{0,14}$.", nameof(TunName));
        if (!Regex.IsMatch(NftTableName, "^[a-z][a-z0-9_]{0,20}$", RegexOptions.CultureInvariant)) throw new ArgumentException("NftTableName must match ^[a-z][a-z0-9_]{0,20}$.", nameof(NftTableName));
        if (!Regex.IsMatch(EgressInterface, "^[A-Za-z0-9_.-]{1,15}$", RegexOptions.CultureInvariant) || EgressInterface is "." or "..") throw new ArgumentException("EgressInterface must be a valid Linux interface name (1..15 ASCII letters, digits, '_', '.', '-').", nameof(EgressInterface));
        if (string.Equals(EgressInterface, TunName, StringComparison.Ordinal)) throw new ArgumentException("EgressInterface must differ from TunName.", nameof(EgressInterface));
        if (RouteTable is < 1 or > 2_000_000_000 || RouteTable is 253 or 254 or 255) throw new ArgumentOutOfRangeException(nameof(RouteTable), "RouteTable must be 1..252 or 256..2000000000 (253=default, 254=main and 255=local are reserved).");
        if (RulePriority is < 1 or > 32765) throw new ArgumentOutOfRangeException(nameof(RulePriority), "RulePriority must be 1..32765.");
        if (!L3AddressFamilies.IsValidMask(LeaseOptions.EnabledFamilies)) throw new ArgumentOutOfRangeException(nameof(LeaseOptions), "EnabledFamilies must be a non-empty subset of IPv4|IPv6.");
        _ = new L3LeaseManager(LeaseOptions);
        if (HasIpv4 && (LeaseOptions.Ipv4Pool is null || LeaseOptions.Ipv4Gateway is null)) throw new ArgumentException("IPv4 pool and gateway are required when IPv4 is enabled.", nameof(LeaseOptions));
        if (HasIpv6 && (LeaseOptions.Ipv6Pool is null || LeaseOptions.Ipv6Gateway is null)) throw new ArgumentException("IPv6 pool and gateway are required when IPv6 is enabled.", nameof(LeaseOptions));
    }

    private static void ValidateAbsolutePath(string path, string name)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path, name);
        bool posixAbsolute = path.Length > 1 && path[0] == '/' && path[1] != '/';
        if (path.Contains('\0') || !(Path.IsPathFullyQualified(path) || posixAbsolute)) throw new ArgumentException("Path must be absolute and contain no NUL.", name);
    }

    private static void ValidateFileName(string value, string name)
    {
        if (string.IsNullOrEmpty(value) || value is "." or ".." || value.Length > 64 || value.IndexOfAny(['/', '\\', '\0']) >= 0 || value.Any(char.IsControl))
            throw new ArgumentException("Expected a plain file name without directory separators.", name);
    }
}
