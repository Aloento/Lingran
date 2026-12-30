using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace TsubasaSharp.L3.Hosts;

/// <summary>
/// Durable identity of every macOS object this gateway owns (v1): the kernel-assigned/explicit utun, filter, NAT and
/// scrub (MSS clamp) anchor names, routes/sysctls, PF enable token, and the exact original/applied pf.conf bytes. Recovery only touches
/// objects recorded here and refuses to overwrite pf.conf if it changed outside this deployment.
/// </summary>
internal sealed class L3MacOsGatewayJournal
{
    public const int CurrentVersion = 1;
    internal const int MaxPfConfBytes = 1024 * 1024;

    public int Version { get; set; } = CurrentVersion;
    public string TunNameRequested { get; set; } = string.Empty;
    public string? TunNameActual { get; set; }
    public string EgressInterface { get; set; } = string.Empty;
    public string PfAnchorName { get; set; } = string.Empty;
    public byte EnabledFamilies { get; set; }
    public int MaxSessions { get; set; }
    public ushort Mtu { get; set; }
    public ushort TtlSeconds { get; set; }
    public string? Ipv4Pool { get; set; }
    public string? Ipv4Gateway { get; set; }
    public string? Ipv6Pool { get; set; }
    public string? Ipv6Gateway { get; set; }
    public int EgressMtu { get; set; }
    public string PfConfPath { get; set; } = string.Empty;
    public string PfConfOriginalBase64 { get; set; } = string.Empty;
    public string PfConfOriginalSha256 { get; set; } = string.Empty;
    public string PfConfAppliedSha256 { get; set; } = string.Empty;
    public bool PfConfTouched { get; set; }
    public bool PfEnableRequested { get; set; }
    public string? PfToken { get; set; }
    public List<L3SysctlJournalEntry> Sysctls { get; set; } = [];
    public DateTimeOffset UpdatedAtUtc { get; set; }

    public static L3MacOsGatewayJournal Create(L3MacOsGatewayOptions options, int egressMtu, byte[] originalPfConf, string appliedPfConf)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(originalPfConf);
        ArgumentNullException.ThrowIfNull(appliedPfConf);
        options.Validate();
        string original = new UTF8Encoding(false, true).GetString(originalPfConf);
        bool hasV4 = options.HasIpv4;
        bool hasV6 = options.HasIpv6;
        return new L3MacOsGatewayJournal
        {
            Version = CurrentVersion,
            TunNameRequested = options.TunName,
            TunNameActual = null,
            EgressInterface = options.EgressInterface,
            PfAnchorName = options.PfAnchorName,
            EnabledFamilies = options.LeaseOptions.EnabledFamilies,
            MaxSessions = options.LeaseOptions.MaxSessions,
            Mtu = options.LeaseOptions.Mtu,
            TtlSeconds = options.LeaseOptions.TtlSeconds,
            Ipv4Pool = hasV4 ? options.LeaseOptions.Ipv4Pool?.ToString() : null,
            Ipv4Gateway = hasV4 ? options.LeaseOptions.Ipv4Gateway?.ToString() : null,
            Ipv6Pool = hasV6 ? options.LeaseOptions.Ipv6Pool?.ToString() : null,
            Ipv6Gateway = hasV6 ? options.LeaseOptions.Ipv6Gateway?.ToString() : null,
            EgressMtu = egressMtu,
            PfConfPath = options.PfConfPath,
            PfConfOriginalBase64 = Convert.ToBase64String(originalPfConf),
            PfConfOriginalSha256 = Sha256Hex(originalPfConf),
            PfConfAppliedSha256 = Sha256Hex(new UTF8Encoding(false, true).GetBytes(appliedPfConf)),
            UpdatedAtUtc = DateTimeOffset.UtcNow,
        };
    }

    public bool Matches(L3MacOsGatewayOptions options)
    {
        if (options is null || !TryValidate(out _)) return false;
        bool hasV4 = (EnabledFamilies & L3AddressFamilies.IPv4) != 0;
        bool hasV6 = (EnabledFamilies & L3AddressFamilies.IPv6) != 0;
        if (TunNameActual is not null && TunNameRequested != "auto"
            && !string.Equals(TunNameActual, options.TunName, StringComparison.Ordinal)) return false;
        return Version == CurrentVersion
            && string.Equals(TunNameRequested, options.TunName, StringComparison.Ordinal)
            && string.Equals(EgressInterface, options.EgressInterface, StringComparison.Ordinal)
            && string.Equals(PfAnchorName, options.PfAnchorName, StringComparison.Ordinal)
            && string.Equals(PfConfPath, options.PfConfPath, StringComparison.Ordinal)
            && EnabledFamilies == options.LeaseOptions.EnabledFamilies
            && MaxSessions == options.LeaseOptions.MaxSessions
            && Mtu == options.LeaseOptions.Mtu
            && TtlSeconds == options.LeaseOptions.TtlSeconds
            && (!hasV4 || (string.Equals(Ipv4Pool, options.LeaseOptions.Ipv4Pool?.ToString(), StringComparison.Ordinal)
                && string.Equals(Ipv4Gateway, options.LeaseOptions.Ipv4Gateway?.ToString(), StringComparison.Ordinal)))
            && (!hasV6 || (string.Equals(Ipv6Pool, options.LeaseOptions.Ipv6Pool?.ToString(), StringComparison.Ordinal)
                && string.Equals(Ipv6Gateway, options.LeaseOptions.Ipv6Gateway?.ToString(), StringComparison.Ordinal)));
    }

    public static L3MacOsGatewayJournal Deserialize(string json)
    {
        L3MacOsGatewayJournal? journal;
        try { journal = JsonSerializer.Deserialize<L3MacOsGatewayJournal>(json); }
        catch (JsonException ex) { throw new L3GatewayException("The gateway journal is corrupt: " + ex.Message, ex); }
        if (journal is null) throw new L3GatewayException("The gateway journal is corrupt or empty.");
        if (!journal.TryValidate(out string? error)) throw new L3GatewayException("The gateway journal is invalid: " + error);
        return journal;
    }

    internal bool TryValidate(out string? error)
    {
        try { Validate(); error = null; return true; }
        catch (Exception ex) when (ex is ArgumentException or FormatException or InvalidOperationException or CryptographicException)
        {
            error = ex.Message;
            return false;
        }
    }

    internal byte[] OriginalPfConfBytes()
    {
        try { return Convert.FromBase64String(PfConfOriginalBase64); }
        catch (FormatException ex) { throw new L3GatewayException("The gateway journal contains an invalid pf.conf backup.", ex); }
    }

    internal string PfNatAnchorName => PfAnchorName + "_nat";
    internal string PfScrubAnchorName => PfAnchorName + "_scrub";

    private void Validate()
    {
        if (Version != CurrentVersion) throw new InvalidOperationException("Unsupported gateway journal version " + Version.ToString(CultureInfo.InvariantCulture) + ".");
        if (TunNameRequested != "auto" && !L3MacOsGatewayOptions.TryParseCanonicalUtun(TunNameRequested)) throw new InvalidOperationException("Invalid requested TUN name.");
        if (TunNameActual is not null && !L3MacOsGatewayOptions.TryParseCanonicalUtun(TunNameActual)) throw new InvalidOperationException("Invalid actual TUN name.");
        if (TunNameActual is not null && TunNameRequested != "auto" && !string.Equals(TunNameActual, TunNameRequested, StringComparison.Ordinal))
            throw new InvalidOperationException("Actual TUN name does not match the requested explicit name.");
        if (!Regex.IsMatch(EgressInterface ?? string.Empty, "^[A-Za-z0-9_.-]{1,15}$", RegexOptions.CultureInvariant) || EgressInterface is "." or "..")
            throw new InvalidOperationException("Invalid egress interface name.");
        if (TunNameActual is not null && string.Equals(EgressInterface, TunNameActual, StringComparison.Ordinal))
            throw new InvalidOperationException("Egress interface equals TUN.");
        if (!Regex.IsMatch(PfAnchorName ?? string.Empty, "^[a-z][a-z0-9_]{0,18}$", RegexOptions.CultureInvariant)) throw new InvalidOperationException("Invalid PF anchor name.");
        if (!L3AddressFamilies.IsValidMask(EnabledFamilies)) throw new InvalidOperationException("Invalid enabled family mask.");
        bool hasV4 = (EnabledFamilies & L3AddressFamilies.IPv4) != 0;
        bool hasV6 = (EnabledFamilies & L3AddressFamilies.IPv6) != 0;
        if (Mtu is < 1280 or > 1500) throw new InvalidOperationException("Invalid TUN MTU.");
        if (EgressMtu is < 576 or > 65_535) throw new InvalidOperationException("Invalid egress MTU.");
        if (hasV6 && EgressMtu < 1280) throw new InvalidOperationException("IPv6 gateway requires an egress MTU of at least 1280.");
        if (TtlSeconds is < 1 or > 300) throw new InvalidOperationException("Invalid lease TTL.");
        if (MaxSessions is < 1 or > 32) throw new InvalidOperationException("Invalid MaxSessions.");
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

        if (string.IsNullOrWhiteSpace(PfConfPath) || PfConfPath.Contains('\0')) throw new InvalidOperationException("Invalid pf.conf path.");
        byte[] originalBytes;
        try { originalBytes = Convert.FromBase64String(PfConfOriginalBase64 ?? string.Empty); }
        catch (FormatException) { throw new InvalidOperationException("Invalid pf.conf backup encoding."); }
        if (originalBytes.Length > MaxPfConfBytes) throw new InvalidOperationException("pf.conf backup exceeds the size limit.");
        string originalText = new UTF8Encoding(false, true).GetString(originalBytes);
        if (!IsLowerHexSha256(PfConfOriginalSha256) || !IsLowerHexSha256(PfConfAppliedSha256)) throw new InvalidOperationException("Invalid pf.conf hash.");
        if (!string.Equals(PfConfOriginalSha256, Sha256Hex(originalBytes), StringComparison.Ordinal)) throw new InvalidOperationException("pf.conf backup hash mismatch.");
        string applied;
        string anchorName = PfAnchorName ?? string.Empty;
        try { applied = L3MacOsPfPlanBuilder.InjectAnchorHooks(originalText, anchorName, anchorName + "_nat", anchorName + "_scrub"); }
        catch (L3GatewayException ex) { throw new InvalidOperationException("Journal pf.conf backup is inconsistent with its anchors: " + ex.Message, ex); }
        if (!string.Equals(PfConfAppliedSha256, Sha256Hex(new UTF8Encoding(false, true).GetBytes(applied)), StringComparison.Ordinal))
            throw new InvalidOperationException("Applied pf.conf hash mismatch.");
        if (PfToken is not null && (PfToken.Length is < 1 or > 24 || PfToken.Any(static c => c is < '0' or > '9')))
            throw new InvalidOperationException("Invalid PF enable token.");

        if (Sysctls is null) throw new InvalidOperationException("Sysctl journal is missing.");
        var allowed = PlannedSysctlKeys(EnabledFamilies);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (L3SysctlJournalEntry entry in Sysctls)
        {
            if (entry is null || string.IsNullOrEmpty(entry.Key) || !allowed.Contains(entry.Key) || !seen.Add(entry.Key))
                throw new InvalidOperationException("The gateway journal contains an invalid or duplicate sysctl entry.");
            if (!IsCanonicalNumeric(entry.Original) || entry.Applied != "1")
                throw new InvalidOperationException("The gateway journal contains an invalid sysctl value.");
        }
    }

    internal static HashSet<string> PlannedSysctlKeys(byte families)
    {
        var keys = new HashSet<string>(StringComparer.Ordinal);
        if ((families & L3AddressFamilies.IPv4) != 0) keys.Add("net.inet.ip.forwarding");
        if ((families & L3AddressFamilies.IPv6) != 0) keys.Add("net.inet6.ip6.forwarding");
        return keys;
    }

    internal static string PlannedSysctlValue(string key) => key switch
    {
        "net.inet.ip.forwarding" or "net.inet6.ip6.forwarding" => "1",
        _ => throw new InvalidOperationException("Unexpected sysctl key."),
    };

    private static bool IsCanonicalNumeric(string? value) =>
        value is not null && value.Length is > 0 and <= 12 && value.All(char.IsAsciiDigit)
        && (value.Length == 1 || value[0] != '0')
        && long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out long parsed) && parsed <= int.MaxValue;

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

    private static bool IsLowerHexSha256(string? value) => value is not null && value.Length == 64 && value.All(static c => c is >= '0' and <= '9' or >= 'a' and <= 'f');

    internal static string Sha256Hex(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
}
