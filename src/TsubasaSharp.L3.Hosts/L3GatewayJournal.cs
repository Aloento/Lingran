using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace TsubasaSharp.L3.Hosts;

/// <summary>
/// Durable identity of every kernel object this gateway created (v2). Recovery only proceeds when the
/// recorded deployment identity matches current options; rollback deletes exactly the recorded table, rule,
/// pool route and sysctls. Journal sysctl keys are restricted to the fixed set this gateway owns.
/// </summary>
internal sealed class L3GatewayJournal
{
    public const int CurrentVersion = 2;

    public int Version { get; set; } = CurrentVersion;
    public string TunName { get; set; } = string.Empty;
    public string EgressInterface { get; set; } = string.Empty;
    public string NftTableName { get; set; } = string.Empty;
    public int RouteTable { get; set; }
    public int RulePriority { get; set; }
    public byte EnabledFamilies { get; set; }
    public int MaxSessions { get; set; }
    public ushort Mtu { get; set; }
    public ushort TtlSeconds { get; set; }
    public string? Ipv4Pool { get; set; }
    public string? Ipv4Gateway { get; set; }
    public string? Ipv6Pool { get; set; }
    public string? Ipv6Gateway { get; set; }
    public int EgressMtu { get; set; }
    public int? Ipv4Mss { get; set; }
    public int? Ipv6Mss { get; set; }
    public List<L3SysctlJournalEntry> Sysctls { get; set; } = [];
    public DateTimeOffset UpdatedAtUtc { get; set; }

    public static L3GatewayJournal Create(L3LinuxGatewayOptions options, int egressMtu)
    {
        ArgumentNullException.ThrowIfNull(options);
        L3NftTablePlan plan = L3LinuxNftables.BuildPlan(options, egressMtu);
        bool hasV4 = options.HasIpv4;
        bool hasV6 = options.HasIpv6;
        return new L3GatewayJournal
        {
            Version = CurrentVersion,
            TunName = options.TunName,
            EgressInterface = options.EgressInterface,
            NftTableName = options.NftTableName,
            RouteTable = options.RouteTable,
            RulePriority = options.RulePriority,
            EnabledFamilies = options.LeaseOptions.EnabledFamilies,
            MaxSessions = options.LeaseOptions.MaxSessions,
            Mtu = options.LeaseOptions.Mtu,
            TtlSeconds = options.LeaseOptions.TtlSeconds,
            Ipv4Pool = hasV4 ? options.LeaseOptions.Ipv4Pool?.ToString() : null,
            Ipv4Gateway = hasV4 ? options.LeaseOptions.Ipv4Gateway?.ToString() : null,
            Ipv6Pool = hasV6 ? options.LeaseOptions.Ipv6Pool?.ToString() : null,
            Ipv6Gateway = hasV6 ? options.LeaseOptions.Ipv6Gateway?.ToString() : null,
            EgressMtu = plan.EgressMtu,
            Ipv4Mss = plan.Ipv4Mss,
            Ipv6Mss = plan.Ipv6Mss,
        };
    }

    public bool Matches(L3LinuxGatewayOptions options)
    {
        if (options is null || !TryValidate(out _)) return false;
        bool hasV4 = (EnabledFamilies & L3AddressFamilies.IPv4) != 0;
        bool hasV6 = (EnabledFamilies & L3AddressFamilies.IPv6) != 0;
        return Version == CurrentVersion
            && string.Equals(TunName, options.TunName, StringComparison.Ordinal)
            && string.Equals(EgressInterface, options.EgressInterface, StringComparison.Ordinal)
            && string.Equals(NftTableName, options.NftTableName, StringComparison.Ordinal)
            && RouteTable == options.RouteTable
            && RulePriority == options.RulePriority
            && EnabledFamilies == options.LeaseOptions.EnabledFamilies
            && MaxSessions == options.LeaseOptions.MaxSessions
            && Mtu == options.LeaseOptions.Mtu
            && TtlSeconds == options.LeaseOptions.TtlSeconds
            && (!hasV4 || (string.Equals(Ipv4Pool, options.LeaseOptions.Ipv4Pool?.ToString(), StringComparison.Ordinal)
                && string.Equals(Ipv4Gateway, options.LeaseOptions.Ipv4Gateway?.ToString(), StringComparison.Ordinal)))
            && (!hasV6 || (string.Equals(Ipv6Pool, options.LeaseOptions.Ipv6Pool?.ToString(), StringComparison.Ordinal)
                && string.Equals(Ipv6Gateway, options.LeaseOptions.Ipv6Gateway?.ToString(), StringComparison.Ordinal)));
    }

    public static L3GatewayJournal Deserialize(string json)
    {
        L3GatewayJournal? journal;
        try { journal = JsonSerializer.Deserialize<L3GatewayJournal>(json); }
        catch (JsonException ex) { throw new L3GatewayException("The gateway journal is corrupt: " + ex.Message, ex); }
        if (journal is null) throw new L3GatewayException("The gateway journal is corrupt or empty.");
        if (!journal.TryValidate(out string? error)) throw new L3GatewayException("The gateway journal is invalid: " + error);
        return journal;
    }

    internal bool TryValidate(out string? error)
    {
        try { Validate(); error = null; return true; }
        catch (Exception ex) when (ex is ArgumentException or FormatException or InvalidOperationException) { error = ex.Message; return false; }
    }

    private void Validate()
    {
        if (Version != CurrentVersion) throw new InvalidOperationException("Unsupported gateway journal version " + Version.ToString(CultureInfo.InvariantCulture) + ".");
        if (!Regex.IsMatch(TunName ?? string.Empty, "^[a-z][a-z0-9_]{0,14}$", RegexOptions.CultureInvariant)) throw new InvalidOperationException("Invalid TUN name.");
        if (!Regex.IsMatch(NftTableName ?? string.Empty, "^[a-z][a-z0-9_]{0,20}$", RegexOptions.CultureInvariant)) throw new InvalidOperationException("Invalid nftables table name.");
        if (!Regex.IsMatch(EgressInterface ?? string.Empty, "^[A-Za-z0-9_.-]{1,15}$", RegexOptions.CultureInvariant) || EgressInterface is "." or "..") throw new InvalidOperationException("Invalid egress interface name.");
        if (string.Equals(EgressInterface, TunName, StringComparison.Ordinal)) throw new InvalidOperationException("Egress interface equals TUN.");
        if (RouteTable is < 1 or > 2_000_000_000 || RouteTable is 253 or 254 or 255) throw new InvalidOperationException("Invalid route table.");
        if (RulePriority is < 1 or > 32765) throw new InvalidOperationException("Invalid rule priority.");
        if (!L3AddressFamilies.IsValidMask(EnabledFamilies)) throw new InvalidOperationException("Invalid enabled family mask.");
        bool hasV4 = (EnabledFamilies & L3AddressFamilies.IPv4) != 0;
        bool hasV6 = (EnabledFamilies & L3AddressFamilies.IPv6) != 0;
        if (Mtu is < 1280 or > 1500) throw new InvalidOperationException("Invalid TUN MTU.");
        if (EgressMtu is < 576 or > 65_535) throw new InvalidOperationException("Invalid egress MTU.");
        if (TtlSeconds is < 1 or > 300) throw new InvalidOperationException("Invalid lease TTL.");
        if (MaxSessions is < 1 or > 32) throw new InvalidOperationException("Invalid MaxSessions.");
        int effective = Math.Min(Mtu, EgressMtu);
        if (hasV4)
        {
            if (Ipv4Pool is null || Ipv4Gateway is null) throw new InvalidOperationException("IPv4 pool/gateway missing from journal.");
            if (!IPAddress.TryParse(Ipv4Gateway, out IPAddress? gateway) || gateway.AddressFamily != AddressFamily.InterNetwork || gateway.ToString() != Ipv4Gateway) throw new InvalidOperationException("Invalid IPv4 gateway.");
            _ = ParsePrefix(Ipv4Pool, AddressFamily.InterNetwork);
            if (Ipv4Mss != effective - 40) throw new InvalidOperationException("IPv4 MSS clamp does not match journal MTUs.");
        }
        else if (Ipv4Pool is not null || Ipv4Gateway is not null || Ipv4Mss is not null)
        {
            throw new InvalidOperationException("IPv4 fields present while IPv4 is disabled.");
        }
        if (hasV6)
        {
            if (Ipv6Pool is null || Ipv6Gateway is null) throw new InvalidOperationException("IPv6 pool/gateway missing from journal.");
            if (!IPAddress.TryParse(Ipv6Gateway, out IPAddress? gateway) || gateway.AddressFamily != AddressFamily.InterNetworkV6 || gateway.ToString() != Ipv6Gateway) throw new InvalidOperationException("Invalid IPv6 gateway.");
            _ = ParsePrefix(Ipv6Pool, AddressFamily.InterNetworkV6);
            if (Ipv6Mss != effective - 60 || EgressMtu < 1280) throw new InvalidOperationException("IPv6 MSS clamp does not match journal MTUs.");
        }
        else if (Ipv6Pool is not null || Ipv6Gateway is not null || Ipv6Mss is not null)
        {
            throw new InvalidOperationException("IPv6 fields present while IPv6 is disabled.");
        }
        // Reuse the core lease validator to reject overlapping/invalid pools, gateways and allocatable sizes.
        var leaseOptions = new L3LeaseOptions
        {
            EnabledFamilies = EnabledFamilies,
            MaxSessions = MaxSessions,
            Mtu = Mtu,
            TtlSeconds = TtlSeconds,
            Ipv4Pool = hasV4 ? ParsePrefix(Ipv4Pool!, AddressFamily.InterNetwork) : null,
            Ipv4Gateway = hasV4 ? IPAddress.Parse(Ipv4Gateway!) : null,
            Ipv6Pool = hasV6 ? ParsePrefix(Ipv6Pool!, AddressFamily.InterNetworkV6) : null,
            Ipv6Gateway = hasV6 ? IPAddress.Parse(Ipv6Gateway!) : null,
        };
        _ = new L3LeaseManager(leaseOptions);
        if (Sysctls is null) throw new InvalidOperationException("Sysctl journal is missing.");
        HashSet<string> allowed = AllowedSysctlKeys();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (L3SysctlJournalEntry entry in Sysctls)
        {
            if (entry is null || string.IsNullOrEmpty(entry.Key) || !allowed.Contains(entry.Key) || !seen.Add(entry.Key))
                throw new InvalidOperationException("The gateway journal contains an invalid or duplicate sysctl entry.");
            if (!IsNumeric(entry.Original) || !IsNumeric(entry.Applied)) throw new InvalidOperationException("The gateway journal contains a non-numeric sysctl value.");
            if (!string.Equals(entry.Applied, PlannedSysctlValue(entry.Key), StringComparison.Ordinal)) throw new InvalidOperationException("The gateway journal contains an unexpected sysctl applied value.");
        }
    }

    private static L3IpPrefix ParsePrefix(string text, AddressFamily family)
    {
        int slash = text.IndexOf('/');
        if (slash <= 0 || slash == text.Length - 1) throw new InvalidOperationException("Invalid prefix.");
        if (!IPAddress.TryParse(text.AsSpan(0, slash), out IPAddress? address) || address.AddressFamily != family) throw new InvalidOperationException("Invalid prefix address.");
        if (!int.TryParse(text.AsSpan(slash + 1), NumberStyles.None, CultureInfo.InvariantCulture, out int length)) throw new InvalidOperationException("Invalid prefix length.");
        var prefix = new L3IpPrefix(address, length);
        if (prefix.ToString() != text) throw new InvalidOperationException("Prefix is not in canonical form.");
        return prefix;
    }

    internal HashSet<string> AllowedSysctlKeys()
    {
        var keys = new HashSet<string>(StringComparer.Ordinal);
        if ((EnabledFamilies & L3AddressFamilies.IPv4) != 0)
        {
            keys.Add("net.ipv4.ip_forward");
            keys.Add($"net.ipv4.conf.{TunName}.rp_filter");
        }
        if ((EnabledFamilies & L3AddressFamilies.IPv6) != 0)
        {
            keys.Add("net.ipv6.conf.all.forwarding");
            keys.Add($"net.ipv6.conf.{TunName}.accept_ra");
            keys.Add($"net.ipv6.conf.{TunName}.autoconf");
        }
        else
        {
            keys.Add($"net.ipv4.conf.{TunName}.disable_ipv6");
        }
        return keys;
    }

    internal static string PlannedSysctlValue(string key)
    {
        if (key.StartsWith("net.ipv4.conf.", StringComparison.Ordinal) && key.EndsWith(".rp_filter", StringComparison.Ordinal)) return "2";
        if (key.StartsWith("net.ipv4.conf.", StringComparison.Ordinal) && key.EndsWith(".disable_ipv6", StringComparison.Ordinal)) return "1";
        if (key.StartsWith("net.ipv6.conf.", StringComparison.Ordinal) && (key.EndsWith(".accept_ra", StringComparison.Ordinal) || key.EndsWith(".autoconf", StringComparison.Ordinal))) return "0";
        if (key is "net.ipv4.ip_forward" or "net.ipv6.conf.all.forwarding") return "1";
        throw new InvalidOperationException("Unexpected sysctl key.");
    }

    internal bool IsPerTunSysctl(string key) =>
        key == $"net.ipv4.conf.{TunName}.rp_filter" || key == $"net.ipv4.conf.{TunName}.disable_ipv6"
        || key == $"net.ipv6.conf.{TunName}.accept_ra" || key == $"net.ipv6.conf.{TunName}.autoconf";

    private static bool IsNumeric(string value) => value.Length is > 0 and <= 16 && value.All(char.IsAsciiDigit);
}

internal sealed class L3SysctlJournalEntry
{
    public string Key { get; set; } = string.Empty;
    public string Original { get; set; } = string.Empty;
    public string Applied { get; set; } = string.Empty;
}

/// <summary>Failure of gateway preparation, application, verification, recovery or rollback.</summary>
public sealed class L3GatewayException : Exception
{
    public L3GatewayException(string message) : base(message) { }
    public L3GatewayException(string message, Exception innerException) : base(message, innerException) { }
}
