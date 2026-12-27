using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace TsubasaSharp.Firewall;

/// <summary>Builds every nft script and command argument from validated integers and canonical IP addresses only.</summary>
internal static class NftFloodTableScript
{
    internal const string Executable = "nft";
    internal const string Marker = "tsubasa-sharp-flood-v1";
    internal const string Flood4Set = "flood4";
    internal const string Flood6Set = "flood6";
    internal const string Trusted4Set = "trusted4";
    internal const string Trusted6Set = "trusted6";

    internal static string TableName(int port)
    {
        if (port is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(port), "must be in 1..65535.");
        return "tsubasa_" + port.ToString(CultureInfo.InvariantCulture);
    }

    /// <summary>
    /// Returns one nft transaction: add then delete the table so the script works with no table or an existing
    /// instance of our own table, followed by a fresh table definition. The chain sees only TCP/UDP packets
    /// addressed to the server port and never changes policy or any other table.
    /// </summary>
    internal static string BuildCreateScript(int port, FloodProtectionLimits limits)
    {
        ArgumentNullException.ThrowIfNull(limits);
        limits.Validate();
        string table = TableName(port);
        string portText = port.ToString(CultureInfo.InvariantCulture);
        var script = new StringBuilder(1536);
        script.Append("add table inet ").Append(table).Append('\n');
        script.Append("delete table inet ").Append(table).Append('\n');
        script.Append("table inet ").Append(table).AppendLine(" {");
        script.Append("    comment \"").Append(Marker).AppendLine("\"");
        AppendFloodSet(script, Flood4Set, "ipv4_addr", limits.FloodEntryTimeout, limits.FloodSetSize);
        AppendFloodSet(script, Flood6Set, "ipv6_addr", limits.FloodEntryTimeout, limits.FloodSetSize);
        AppendTrustedSet(script, Trusted4Set, "ipv4_addr", limits);
        AppendTrustedSet(script, Trusted6Set, "ipv6_addr", limits);
        script.AppendLine("    chain input {");
        script.AppendLine("        type filter hook input priority -10; policy accept;");
        string match = "meta l4proto { tcp, udp } th dport " + portText;
        script.Append("        ").Append(match).AppendLine(" ct state established,related accept");
        script.Append("        ").Append(match).AppendLine(" meta nfproto ipv4 ip saddr @trusted4 accept");
        script.Append("        ").Append(match).AppendLine(" meta nfproto ipv6 ip6 saddr @trusted6 accept");
        script.Append("        ").Append(match).Append(" meta nfproto ipv4 add @flood4 { ip saddr limit rate over ")
            .Append(limits.PerSourcePacketsPerSecond.ToString(CultureInfo.InvariantCulture))
            .Append("/second burst ").Append(limits.PerSourceBurst.ToString(CultureInfo.InvariantCulture))
            .AppendLine(" packets } drop");
        script.Append("        ").Append(match)
            .Append(" meta nfproto ipv6 add @flood6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over ")
            .Append(limits.PerSourcePacketsPerSecond.ToString(CultureInfo.InvariantCulture))
            .Append("/second burst ").Append(limits.PerSourceBurst.ToString(CultureInfo.InvariantCulture))
            .AppendLine(" packets } drop");
        script.Append("        ").Append(match).Append(" limit rate over ")
            .Append(limits.GlobalPacketsPerSecond.ToString(CultureInfo.InvariantCulture))
            .Append("/second burst ").Append(limits.GlobalBurst.ToString(CultureInfo.InvariantCulture))
            .AppendLine(" packets drop");
        script.AppendLine("    }");
        script.AppendLine("}");
        return script.ToString();
    }

    private static void AppendFloodSet(StringBuilder script, string name, string type, TimeSpan timeout, int size)
    {
        script.Append("    set ").Append(name).AppendLine(" {");
        script.Append("        type ").AppendLine(type);
        script.AppendLine("        flags dynamic,timeout");
        script.Append("        timeout ").Append(Seconds(timeout)).AppendLine("s");
        script.Append("        size ").Append(size.ToString(CultureInfo.InvariantCulture)).AppendLine();
        script.AppendLine("    }");
    }

    private static void AppendTrustedSet(StringBuilder script, string name, string type, FloodProtectionLimits limits)
    {
        script.Append("    set ").Append(name).AppendLine(" {");
        script.Append("        type ").AppendLine(type);
        script.AppendLine("        flags timeout");
        script.Append("        timeout ").Append(Seconds(limits.TrustedEntryTimeout)).AppendLine("s");
        script.Append("        size ").Append(limits.TrustedSetSize.ToString(CultureInfo.InvariantCulture)).AppendLine();
        script.AppendLine("    }");
    }

    internal static string BuildAddTrustedElementScript(int port, IPAddress address, TimeSpan timeout)
        => BuildTrustedElementScript(port, address, timeout, add: true);

    internal static string BuildDeleteTrustedElementScript(int port, IPAddress address)
        => BuildTrustedElementScript(port, address, TimeSpan.Zero, add: false);

    private static string BuildTrustedElementScript(int port, IPAddress address, TimeSpan timeout, bool add)
    {
        ArgumentNullException.ThrowIfNull(address);
        string table = TableName(port);
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        IPAddress canonical = new(address.GetAddressBytes());
        if (canonical.AddressFamily == AddressFamily.InterNetwork)
        {
            return add
                ? $"add element inet {table} {Trusted4Set} {{ {canonical} timeout {Seconds(timeout)}s }}\n"
                : $"delete element inet {table} {Trusted4Set} {{ {canonical} }}\n";
        }
        if (canonical.AddressFamily == AddressFamily.InterNetworkV6)
        {
            return add
                ? $"add element inet {table} {Trusted6Set} {{ {canonical} timeout {Seconds(timeout)}s }}\n"
                : $"delete element inet {table} {Trusted6Set} {{ {canonical} }}\n";
        }
        throw new ArgumentException("Only IPv4 and IPv6 addresses can be exempted.", nameof(address));
    }

    internal static bool IsOwnedTableOutput(string output)
        => output.Contains("comment \"" + Marker + "\"", StringComparison.Ordinal);

    internal static bool IsMissingObjectError(string stderr)
        => stderr.Contains("No such file or directory", StringComparison.OrdinalIgnoreCase)
            || stderr.Contains("does not exist", StringComparison.OrdinalIgnoreCase)
            || stderr.Contains("not found", StringComparison.OrdinalIgnoreCase);

    private static long Seconds(TimeSpan timeout)
    {
        if (timeout < TimeSpan.FromSeconds(1) || timeout.Ticks % TimeSpan.TicksPerSecond != 0)
            throw new ArgumentOutOfRangeException(nameof(timeout), "must be a whole number of seconds and at least one second.");
        return (long)timeout.TotalSeconds;
    }
}
