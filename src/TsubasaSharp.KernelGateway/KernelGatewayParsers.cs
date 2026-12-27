using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using TsubasaSharp.KernelGateway;

namespace TsubasaSharp.KernelGateway;

public sealed record ParsedIpRule(int Priority, AddressFamily Family, string? Destination, int? DestinationPrefixLength, string? Table);

/// <summary>Parsers for the JSON output of iproute2 and nft. They validate shape but never mutate state.</summary>
public static class KernelGatewayParsers
{
    public static IReadOnlyList<ParsedIpRule> ParseIpRules(string json, AddressFamily family)
    {
        int bits = MaxBits(family);
        using JsonDocument document = JsonDocument.Parse(json);
        if (document.RootElement.ValueKind != JsonValueKind.Array)
            throw new FormatException("ip rule JSON must be an array.");
        var result = new List<ParsedIpRule>();
        foreach (JsonElement item in document.RootElement.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object) throw new FormatException("ip rule entry must be an object.");
            if (!item.TryGetProperty("priority", out JsonElement priorityElement) ||
                priorityElement.ValueKind != JsonValueKind.Number || !priorityElement.TryGetInt32(out int priority))
                throw new FormatException("ip rule entry is missing an integer priority.");
            string? destination = null;
            int? prefix = null;
            if (item.TryGetProperty("dst", out JsonElement dstElement) && dstElement.ValueKind != JsonValueKind.Null)
            {
                if (dstElement.ValueKind != JsonValueKind.String) throw new FormatException("ip rule dst must be a string.");
                destination = dstElement.GetString();
                if (item.TryGetProperty("dstlen", out JsonElement lenElement) && lenElement.ValueKind != JsonValueKind.Null)
                {
                    if (lenElement.ValueKind != JsonValueKind.Number || !lenElement.TryGetInt32(out int length) || length < 0 || length > bits)
                        throw new FormatException("ip rule dstlen is invalid.");
                    prefix = length;
                }
                else prefix = bits;
            }
            string? table = null;
            if (item.TryGetProperty("table", out JsonElement tableElement) && tableElement.ValueKind != JsonValueKind.Null)
            {
                table = tableElement.ValueKind switch
                {
                    JsonValueKind.String => tableElement.GetString(),
                    JsonValueKind.Number => tableElement.GetRawText(),
                    _ => throw new FormatException("ip rule table must be a string or number."),
                };
            }
            result.Add(new ParsedIpRule(priority, family, destination, prefix, table));
        }
        return result;
    }

    public static bool RuleMatches(ParsedIpRule rule, KernelGatewayRuleSpec specification)
    {
        ArgumentNullException.ThrowIfNull(rule);
        ArgumentNullException.ThrowIfNull(specification);
        if (rule.Family != specification.Family || rule.Priority != specification.Priority) return false;
        if (!long.TryParse(rule.Table, NumberStyles.None, CultureInfo.InvariantCulture, out long table) || table != specification.RouteTable) return false;
        return TryGetRuleDestination(rule, out KernelGatewayCidr? cidr) && cidr is not null &&
            string.Equals(cidr.ToString(), NormalizeCidr(specification.Destination), StringComparison.Ordinal);
    }

    public static bool TryGetRuleDestination(ParsedIpRule rule, out KernelGatewayCidr? cidr)
    {
        cidr = null;
        if (rule.Destination is null)
            return KernelGatewayCidr.TryParse(rule.Family == AddressFamily.InterNetwork ? "0.0.0.0/0" : "::/0", out cidr);
        string text = rule.Destination;
        if (!text.Contains('/', StringComparison.Ordinal))
        {
            if (!IPAddress.TryParse(text, out IPAddress? address) || address.AddressFamily != rule.Family) return false;
            text += "/" + (rule.DestinationPrefixLength ?? MaxBits(rule.Family)).ToString(CultureInfo.InvariantCulture);
        }
        return KernelGatewayCidr.TryParse(text, out cidr) && cidr!.AddressFamily == rule.Family;
    }

    private static string NormalizeCidr(string text) => KernelGatewayCidr.TryParse(text, out KernelGatewayCidr? cidr) ? cidr!.ToString() : text;

    public static bool HasAnyRoute(string json)
    {
        using JsonDocument document = JsonDocument.Parse(json);
        if (document.RootElement.ValueKind != JsonValueKind.Array) throw new FormatException("ip route JSON must be an array.");
        return document.RootElement.GetArrayLength() > 0;
    }

    /// <summary>
    /// Classifies `ip -j route show table N` before attempting JSON parsing. iproute2 5.15 exits
    /// non-zero with "FIB table does not exist" and partial stdout "[" for an unused table, which is
    /// equivalent to an empty table; a successful non-empty array returns false so the caller can
    /// report the existing routes.
    /// </summary>
    public static bool IsEmptyRouteTableResult(KernelCommandResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        if (result.ExitCode != 0)
        {
            string text = result.StdErr + "\n" + result.StdOut;
            return text.Contains("FIB table does not exist", StringComparison.OrdinalIgnoreCase) ||
                text.Contains("No such file or directory", StringComparison.OrdinalIgnoreCase);
        }
        string stdout = result.StdOut.Trim();
        if (stdout.Length == 0) return true;
        if (!stdout.StartsWith('[')) throw new FormatException("ip route JSON must be an array.");
        return !HasAnyRoute(stdout);
    }

    public static IReadOnlyList<string> ParseRouteDestinations(string json)
    {
        using JsonDocument document = JsonDocument.Parse(json);
        if (document.RootElement.ValueKind != JsonValueKind.Array) throw new FormatException("ip route JSON must be an array.");
        var result = new List<string>();
        foreach (JsonElement item in document.RootElement.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object) throw new FormatException("ip route entry must be an object.");
            if (!item.TryGetProperty("dst", out JsonElement dst) || dst.ValueKind != JsonValueKind.String)
                throw new FormatException("ip route entry is missing dst.");
            result.Add(dst.GetString()!);
        }
        return result;
    }

    public static IReadOnlyList<IPAddress> ParseLocalAddresses(string json)
    {
        using JsonDocument document = JsonDocument.Parse(json);
        if (document.RootElement.ValueKind != JsonValueKind.Array) throw new FormatException("ip addr JSON must be an array.");
        var result = new List<IPAddress>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (JsonElement item in document.RootElement.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object || !item.TryGetProperty("addr_info", out JsonElement infos) || infos.ValueKind != JsonValueKind.Array) continue;
            foreach (JsonElement info in infos.EnumerateArray())
            {
                if (info.ValueKind != JsonValueKind.Object || !info.TryGetProperty("local", out JsonElement local) || local.ValueKind != JsonValueKind.String) continue;
                if (!IPAddress.TryParse(local.GetString(), out IPAddress? address)) continue;
                if (seen.Add(address.ToString())) result.Add(address);
            }
        }
        return result;
    }

    public static IReadOnlyList<string> ParseNftTableNames(string json, string family = "inet")
    {
        using JsonDocument document = JsonDocument.Parse(json);
        JsonElement items = RequireNftablesArray(document.RootElement);
        var result = new List<string>();
        foreach (JsonElement item in items.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object || !item.TryGetProperty("table", out JsonElement table) || table.ValueKind != JsonValueKind.Object) continue;
            if (!table.TryGetProperty("family", out JsonElement tableFamily) || tableFamily.ValueKind != JsonValueKind.String ||
                !table.TryGetProperty("name", out JsonElement name) || name.ValueKind != JsonValueKind.String) continue;
            if (string.Equals(tableFamily.GetString(), family, StringComparison.Ordinal)) result.Add(name.GetString()!);
        }
        return result;
    }

    /// <summary>
    /// True only when nft JSON describes exactly the empty filter table auto-created by iptables-nft:
    /// the table plus its single empty built-in FORWARD chain. Any other chain, rule, set or table means we must not remove it.
    /// </summary>
    public static bool IsOnlyEmptyFilterForwardTable(string json, string family)
    {
        if (family is not ("ip" or "ip6")) throw new ArgumentOutOfRangeException(nameof(family));
        using JsonDocument document = JsonDocument.Parse(json);
        JsonElement items = RequireNftablesArray(document.RootElement);
        bool sawTable = false;
        bool sawForward = false;
        foreach (JsonElement item in items.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object) return false;
            if (item.TryGetProperty("metainfo", out _)) continue;
            if (item.TryGetProperty("table", out JsonElement table) && table.ValueKind == JsonValueKind.Object)
            {
                if (sawTable || table.TryGetProperty("family", out JsonElement tf) && tf.ValueKind == JsonValueKind.String && tf.GetString() != family ||
                    !table.TryGetProperty("name", out JsonElement tn) || tn.ValueKind != JsonValueKind.String || tn.GetString() != "filter") return false;
                sawTable = true;
                continue;
            }
            if (item.TryGetProperty("chain", out JsonElement chain) && chain.ValueKind == JsonValueKind.Object)
            {
                if (sawForward || !chain.TryGetProperty("family", out JsonElement cf) || cf.ValueKind != JsonValueKind.String || cf.GetString() != family ||
                    !chain.TryGetProperty("table", out JsonElement ct) || ct.ValueKind != JsonValueKind.String || ct.GetString() != "filter" ||
                    !chain.TryGetProperty("name", out JsonElement cn) || cn.ValueKind != JsonValueKind.String || cn.GetString() != "FORWARD" ||
                    !chain.TryGetProperty("type", out JsonElement ctype) || ctype.ValueKind != JsonValueKind.String || ctype.GetString() != "filter" ||
                    !chain.TryGetProperty("hook", out JsonElement hook) || hook.ValueKind != JsonValueKind.String || hook.GetString() != "forward" ||
                    !chain.TryGetProperty("policy", out JsonElement policy) || policy.ValueKind != JsonValueKind.String || policy.GetString() != "accept") return false;
                sawForward = true;
                continue;
            }
            // Any rule, set, map, counter, flowtable or unknown object belongs to someone else.
            return false;
        }
        return sawTable && sawForward;
    }
    public static bool NftTableOwned(string json, string ownershipMarker)
    {
        ArgumentException.ThrowIfNullOrEmpty(ownershipMarker);
        using JsonDocument document = JsonDocument.Parse(json);
        JsonElement items = RequireNftablesArray(document.RootElement);
        foreach (JsonElement item in items.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object || !item.TryGetProperty("rule", out JsonElement rule) || rule.ValueKind != JsonValueKind.Object) continue;
            if (rule.TryGetProperty("comment", out JsonElement comment) && comment.ValueKind == JsonValueKind.String &&
                string.Equals(comment.GetString(), ownershipMarker, StringComparison.Ordinal)) return true;
        }
        return false;
    }

    private static JsonElement RequireNftablesArray(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("nftables", out JsonElement items) || items.ValueKind != JsonValueKind.Array)
            throw new FormatException("nft JSON must contain an nftables array.");
        return items;
    }

    private static int MaxBits(AddressFamily family) => family switch
    {
        AddressFamily.InterNetwork => 32,
        AddressFamily.InterNetworkV6 => 128,
        _ => throw new ArgumentOutOfRangeException(nameof(family)),
    };
}
