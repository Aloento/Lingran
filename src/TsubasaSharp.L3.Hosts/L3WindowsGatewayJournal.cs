using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace TsubasaSharp.L3.Hosts;

/// <summary>
/// Durable identity of every Windows kernel object this gateway owns. Recovery/rollback proceeds only when the
/// recorded deployment identity matches current options and touches only recorded identities. The Windows journal
/// uses version 1 (Linux journals use version 2), so a backend refuses a journal written for another platform.
/// </summary>
internal sealed class L3WindowsGatewayJournal
{
    public const int CurrentVersion = 1;
    public const string PlatformName = "windows";
    private static readonly TimeSpan FutureSkew = TimeSpan.FromMinutes(5);

    public int Version { get; set; } = CurrentVersion;
    public string Platform { get; set; } = PlatformName;
    public string TunName { get; set; } = string.Empty;
    public string TunTunnelType { get; set; } = string.Empty;
    public string EgressInterface { get; set; } = string.Empty;
    public byte EnabledFamilies { get; set; }
    public int MaxSessions { get; set; }
    public ushort Mtu { get; set; }
    public ushort TtlSeconds { get; set; }
    public string? Ipv4Pool { get; set; }
    public string? Ipv4Gateway { get; set; }
    public string? Ipv6Pool { get; set; }
    public string? Ipv6Gateway { get; set; }
    public int EgressMtu { get; set; }
    public string WfpProviderName { get; set; } = string.Empty;
    public string WfpSublayerName { get; set; } = string.Empty;
    public Guid WfpProviderKey { get; set; }
    public Guid WfpSublayerKey { get; set; }
    public ushort WfpSublayerWeight { get; set; }
    public string NatName { get; set; } = string.Empty;
    /// <summary>True when the WinDivert data-plane backend owns translation and no WinNAT instances are created.</summary>
    public bool WinDivert { get; set; }
    public int RouteMetric { get; set; }
    public uint? TunInterfaceIndex { get; set; }
    public ulong? TunNetLuid { get; set; }
    public Guid? TunAdapterGuid { get; set; }
    public List<L3WindowsJournalFilterEntry> Filters { get; set; } = [];
    public List<L3WindowsJournalInterfaceEntry> Interfaces { get; set; } = [];
    public List<L3WindowsJournalNatEntry> Nats { get; set; } = [];
    public DateTimeOffset CreatedAtUtc { get; set; }
    public DateTimeOffset UpdatedAtUtc { get; set; }

    public static L3WindowsGatewayJournal Create(L3WindowsGatewayOptions options, int egressMtu, bool winDivert = false)
    {
        ArgumentNullException.ThrowIfNull(options);
        bool hasV4 = options.HasIpv4;
        bool hasV6 = options.HasIpv6;
        var journal = new L3WindowsGatewayJournal
        {
            Version = CurrentVersion,
            Platform = PlatformName,
            TunName = options.TunName,
            TunTunnelType = options.TunTunnelType,
            EgressInterface = options.EgressInterface,
            EnabledFamilies = options.LeaseOptions.EnabledFamilies,
            MaxSessions = options.LeaseOptions.MaxSessions,
            Mtu = options.LeaseOptions.Mtu,
            TtlSeconds = options.LeaseOptions.TtlSeconds,
            Ipv4Pool = hasV4 ? options.LeaseOptions.Ipv4Pool?.ToString() : null,
            Ipv4Gateway = hasV4 ? options.LeaseOptions.Ipv4Gateway?.ToString() : null,
            Ipv6Pool = hasV6 ? options.LeaseOptions.Ipv6Pool?.ToString() : null,
            Ipv6Gateway = hasV6 ? options.LeaseOptions.Ipv6Gateway?.ToString() : null,
            EgressMtu = egressMtu,
            WfpProviderName = options.WfpProviderName,
            WfpSublayerName = options.WfpSublayerName,
            WfpProviderKey = options.WfpProviderKey,
            WfpSublayerKey = options.WfpSublayerKey,
            WfpSublayerWeight = options.WfpSublayerWeight,
            NatName = options.NatName,
            WinDivert = winDivert,
            RouteMetric = options.RouteMetric,
            CreatedAtUtc = DateTimeOffset.UtcNow,
            UpdatedAtUtc = DateTimeOffset.UtcNow,
        };
        // Pre-populate planned NAT identities so a crash between New-NetNat and the next journal write is recoverable.
        // The WinDivert backend never creates WinNAT instances, so its journal records no NAT ownership at all.
        if (!winDivert)
        {
            if (hasV4) journal.Nats.Add(new L3WindowsJournalNatEntry { Name = options.NatNameFor(false), InternalPrefix = options.LeaseOptions.Ipv4Pool!.ToString(), AddressFamily = "IPv4" });
            if (hasV6) journal.Nats.Add(new L3WindowsJournalNatEntry { Name = options.NatNameFor(true), InternalPrefix = options.LeaseOptions.Ipv6Pool!.ToString(), AddressFamily = "IPv6" });
        }
        return journal;
    }

    public bool Matches(L3WindowsGatewayOptions options)
    {
        if (options is null || !TryValidate(out _)) return false;
        bool hasV4 = (EnabledFamilies & L3AddressFamilies.IPv4) != 0;
        bool hasV6 = (EnabledFamilies & L3AddressFamilies.IPv6) != 0;
        return Version == CurrentVersion
            && string.Equals(Platform, PlatformName, StringComparison.Ordinal)
            && string.Equals(TunName, options.TunName, StringComparison.Ordinal)
            && string.Equals(TunTunnelType, options.TunTunnelType, StringComparison.Ordinal)
            && string.Equals(EgressInterface, options.EgressInterface, StringComparison.OrdinalIgnoreCase)
            && EnabledFamilies == options.LeaseOptions.EnabledFamilies
            && MaxSessions == options.LeaseOptions.MaxSessions
            && Mtu == options.LeaseOptions.Mtu
            && TtlSeconds == options.LeaseOptions.TtlSeconds
            && (!hasV4 || (string.Equals(Ipv4Pool, options.LeaseOptions.Ipv4Pool?.ToString(), StringComparison.Ordinal)
                && string.Equals(Ipv4Gateway, options.LeaseOptions.Ipv4Gateway?.ToString(), StringComparison.Ordinal)))
            && (!hasV6 || (string.Equals(Ipv6Pool, options.LeaseOptions.Ipv6Pool?.ToString(), StringComparison.Ordinal)
                && string.Equals(Ipv6Gateway, options.LeaseOptions.Ipv6Gateway?.ToString(), StringComparison.Ordinal)))
            && string.Equals(WfpProviderName, options.WfpProviderName, StringComparison.Ordinal)
            && string.Equals(WfpSublayerName, options.WfpSublayerName, StringComparison.Ordinal)
            && WfpProviderKey == options.WfpProviderKey
            && WfpSublayerKey == options.WfpSublayerKey
            && WfpSublayerWeight == options.WfpSublayerWeight
            && string.Equals(NatName, options.NatName, StringComparison.Ordinal)
            && RouteMetric == options.RouteMetric;
    }

    public static L3WindowsGatewayJournal Deserialize(string json)
    {
        L3WindowsGatewayJournal? journal;
        try { journal = JsonSerializer.Deserialize<L3WindowsGatewayJournal>(json); }
        catch (JsonException ex) { throw new L3GatewayException("The Windows gateway journal is corrupt: " + ex.Message, ex); }
        if (journal is null) throw new L3GatewayException("The Windows gateway journal is corrupt or empty.");
        if (!journal.TryValidate(out string? error)) throw new L3GatewayException("The Windows gateway journal is invalid: " + error);
        return journal;
    }

    internal bool TryValidate(out string? error)
    {
        try { Validate(); error = null; return true; }
        catch (Exception ex) when (ex is ArgumentException or FormatException or InvalidOperationException) { error = ex.Message; return false; }
    }

    private void Validate()
    {
        if (Version != CurrentVersion) throw new InvalidOperationException("Unsupported Windows gateway journal version " + Version.ToString(CultureInfo.InvariantCulture) + ".");
        if (!string.Equals(Platform, PlatformName, StringComparison.Ordinal)) throw new InvalidOperationException("Gateway journal was not written by the Windows backend.");
        if (!Regex.IsMatch(TunName ?? string.Empty, "^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$", RegexOptions.CultureInvariant)) throw new InvalidOperationException("Invalid TUN name.");
        if (!Regex.IsMatch(TunTunnelType ?? string.Empty, "^[A-Za-z0-9][A-Za-z0-9 _().-]{0,63}$", RegexOptions.CultureInvariant)) throw new InvalidOperationException("Invalid TUN tunnel type.");
        if (string.IsNullOrWhiteSpace(EgressInterface) || EgressInterface.Length > 128 || EgressInterface.Any(char.IsControl)
            || !Regex.IsMatch(EgressInterface, "^[\\p{L}\\p{N}][\\p{L}\\p{N} _().#+@&*,-]{0,127}$", RegexOptions.CultureInvariant)) throw new InvalidOperationException("Invalid egress interface name.");
        if (string.Equals(EgressInterface, TunName, StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("Egress interface equals TUN.");
        if (!L3AddressFamilies.IsValidMask(EnabledFamilies)) throw new InvalidOperationException("Invalid enabled family mask.");
        bool hasV4 = (EnabledFamilies & L3AddressFamilies.IPv4) != 0;
        bool hasV6 = (EnabledFamilies & L3AddressFamilies.IPv6) != 0;
        if (Mtu is < 1280 or > 1500) throw new InvalidOperationException("Invalid TUN MTU.");
        if (EgressMtu is < 576 or > 65_535) throw new InvalidOperationException("Invalid egress MTU.");
        if (TtlSeconds is < 1 or > 300) throw new InvalidOperationException("Invalid lease TTL.");
        if (MaxSessions is < 1 or > 32) throw new InvalidOperationException("Invalid MaxSessions.");
        if (hasV6 && EgressMtu < 1280) throw new InvalidOperationException("IPv6 forwarding requires an egress MTU of at least 1280.");
        if (hasV4)
        {
            if (Ipv4Pool is null || Ipv4Gateway is null) throw new InvalidOperationException("IPv4 pool/gateway missing from journal.");
            if (!IPAddress.TryParse(Ipv4Gateway, out IPAddress? gateway) || gateway.AddressFamily != AddressFamily.InterNetwork || gateway.ToString() != Ipv4Gateway) throw new InvalidOperationException("Invalid IPv4 gateway.");
            _ = ParsePrefix(Ipv4Pool, AddressFamily.InterNetwork);
        }
        else if (Ipv4Pool is not null || Ipv4Gateway is not null)
        {
            throw new InvalidOperationException("IPv4 fields present while IPv4 is disabled.");
        }
        if (hasV6)
        {
            if (Ipv6Pool is null || Ipv6Gateway is null) throw new InvalidOperationException("IPv6 pool/gateway missing from journal.");
            if (!IPAddress.TryParse(Ipv6Gateway, out IPAddress? gateway) || gateway.AddressFamily != AddressFamily.InterNetworkV6 || gateway.ToString() != Ipv6Gateway) throw new InvalidOperationException("Invalid IPv6 gateway.");
            _ = ParsePrefix(Ipv6Pool, AddressFamily.InterNetworkV6);
        }
        else if (Ipv6Pool is not null || Ipv6Gateway is not null)
        {
            throw new InvalidOperationException("IPv6 fields present while IPv6 is disabled.");
        }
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
        if (string.IsNullOrWhiteSpace(WfpProviderName) || WfpProviderName.Length > 128 || WfpProviderName.Any(char.IsControl)) throw new InvalidOperationException("Invalid WFP provider name.");
        if (string.IsNullOrWhiteSpace(WfpSublayerName) || WfpSublayerName.Length > 128 || WfpSublayerName.Any(char.IsControl)) throw new InvalidOperationException("Invalid WFP sublayer name.");
        if (WfpProviderKey == Guid.Empty || WfpSublayerKey == Guid.Empty || WfpProviderKey == WfpSublayerKey) throw new InvalidOperationException("Invalid WFP provider/sublayer keys.");
        if (WfpSublayerWeight == 0) throw new InvalidOperationException("Invalid WFP sublayer weight.");
        if (!Regex.IsMatch(NatName ?? string.Empty, "^[A-Za-z0-9][A-Za-z0-9_.-]{0,40}$", RegexOptions.CultureInvariant)) throw new InvalidOperationException("Invalid NAT name.");
        if (RouteMetric is < 1 or > 65_535) throw new InvalidOperationException("Invalid route metric.");
        if (TunInterfaceIndex is 0) throw new InvalidOperationException("Invalid TUN interface index.");
        if (Filters is null || Interfaces is null || Nats is null) throw new InvalidOperationException("Journal collections are missing.");
        var filterKeys = new HashSet<Guid>();
        var filterIds = new HashSet<ulong>();
        foreach (L3WindowsJournalFilterEntry entry in Filters)
        {
            if (entry is null || string.IsNullOrWhiteSpace(entry.Tag) || entry.Tag.Length > 200 || entry.Tag.Any(char.IsControl)) throw new InvalidOperationException("Invalid journal filter tag.");
            if (entry.Key == Guid.Empty || entry.FilterId == 0) throw new InvalidOperationException("Invalid journal filter key or id.");
            if (!filterKeys.Add(entry.Key) || !filterIds.Add(entry.FilterId)) throw new InvalidOperationException("Duplicate journal filter key or id.");
        }
        var interfaceKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (L3WindowsJournalInterfaceEntry entry in Interfaces)
        {
            if (entry is null || string.IsNullOrWhiteSpace(entry.InterfaceAlias) || entry.InterfaceAlias.Length > 128 || entry.InterfaceAlias.Any(char.IsControl)) throw new InvalidOperationException("Invalid journal interface alias.");
            if (entry.InterfaceIndex == 0) throw new InvalidOperationException("Invalid journal interface index.");
            if (entry.AddressFamily is not ("IPv4" or "IPv6")) throw new InvalidOperationException("Invalid journal interface address family.");
            if (string.Equals(entry.InterfaceAlias, EgressInterface, StringComparison.OrdinalIgnoreCase) == false && string.Equals(entry.InterfaceAlias, TunName, StringComparison.Ordinal) == false)
                throw new InvalidOperationException("Journal interface is neither the TUN nor the egress interface.");
            if (!interfaceKeys.Add(entry.InterfaceAlias + "|" + entry.AddressFamily)) throw new InvalidOperationException("Duplicate journal interface entry.");
        }
        if (WinDivert)
        {
            if (Nats.Count != 0) throw new InvalidOperationException("A WinDivert journal must not contain WinNAT entries.");
        }
        else if (Nats.Count != (hasV4 ? 1 : 0) + (hasV6 ? 1 : 0)) throw new InvalidOperationException("Journal NAT entries do not match enabled families.");
        var natNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (L3WindowsJournalNatEntry entry in Nats)
        {
            if (entry is null) throw new InvalidOperationException("Null journal NAT entry.");
            bool ipv6 = entry.AddressFamily == "IPv6";
            if (entry.AddressFamily is not ("IPv4" or "IPv6")) throw new InvalidOperationException("Invalid journal NAT address family.");
            if (ipv6 ? !hasV6 : !hasV4) throw new InvalidOperationException("Disabled-family NAT entry in journal.");
            if (!string.Equals(entry.Name, NatName + (ipv6 ? "-v6" : "-v4"), StringComparison.Ordinal) || !natNames.Add(entry.Name)) throw new InvalidOperationException("Invalid journal NAT name.");
            if (!string.Equals(entry.InternalPrefix, ipv6 ? Ipv6Pool : Ipv4Pool, StringComparison.Ordinal)) throw new InvalidOperationException("Journal NAT prefix does not match the lease pool.");
        }
        if (CreatedAtUtc == default) throw new InvalidOperationException("Journal creation time is missing.");
        if (UpdatedAtUtc < CreatedAtUtc || UpdatedAtUtc > DateTimeOffset.UtcNow + FutureSkew) throw new InvalidOperationException("Journal timestamps are inconsistent.");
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
}

internal sealed class L3WindowsJournalFilterEntry
{
    public string Tag { get; set; } = string.Empty;
    public Guid Key { get; set; }
    public ulong FilterId { get; set; }
}

internal sealed class L3WindowsJournalInterfaceEntry
{
    public string InterfaceAlias { get; set; } = string.Empty;
    public uint InterfaceIndex { get; set; }
    public string AddressFamily { get; set; } = "IPv4";
    public bool OriginalForwarding { get; set; }
    public bool AppliedForwarding { get; set; }
    public bool Changed { get; set; }
}

internal sealed class L3WindowsJournalNatEntry
{
    public string Name { get; set; } = string.Empty;
    public string InternalPrefix { get; set; } = string.Empty;
    public string AddressFamily { get; set; } = "IPv4";
}
