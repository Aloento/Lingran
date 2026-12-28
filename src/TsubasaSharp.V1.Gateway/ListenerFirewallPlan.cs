using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace TsubasaSharp.V1.Gateway;

public enum GatewayAcmeChallengeKind
{
    Http01,
    TlsAlpn01,
}

/// <summary>
/// A short-lived ACME challenge exemption. It has its own owner tag and expiry, never becomes a permanent
/// listener rule, and is ignored by the planner once expired.
/// </summary>
public sealed record ListenerFirewallLease(
    string Id,
    GatewayAcmeChallengeKind Challenge,
    IPAddress? BindAddress,
    string? InterfaceName,
    DateTimeOffset ExpiresAt)
{
    public int Port => Challenge switch
    {
        GatewayAcmeChallengeKind.Http01 => 80,
        GatewayAcmeChallengeKind.TlsAlpn01 => 443,
        _ => throw new InvalidOperationException("Unsupported ACME challenge kind."),
    };
}

public enum ListenerFirewallRuleKind
{
    Listener,
    AcmeHttp01,
    AcmeTlsAlpn01,
}

public sealed record ListenerFirewallRule(string RuleText, ListenerFirewallRuleKind Kind, string? LeaseId)
{
    public bool IsTemporary => LeaseId is not null;
}

/// <summary>
/// An nft-only, per-gateway firewall plan. The table name and ownership marker are derived from the validated
/// owner id; only rules rendered from listener declarations or unexpired ACME leases appear here. The plan has
/// no side effects and contains no user path, shell, or socket operations.
/// </summary>
public sealed class ListenerFirewallPlan
{
    private readonly ListenerFirewallRule[] _rules;

    internal ListenerFirewallPlan(
        string ownerId,
        string tableName,
        string ownershipMarker,
        ListenerFirewallRule[] rules,
        int temporaryRuleCount,
        DateTimeOffset? nextLeaseExpiry,
        bool hasIpv6Rules)
    {
        OwnerId = ownerId;
        TableName = tableName;
        OwnershipMarker = ownershipMarker;
        _rules = rules;
        TemporaryRuleCount = temporaryRuleCount;
        NextLeaseExpiry = nextLeaseExpiry;
        HasIpv6Rules = hasIpv6Rules;
    }

    public string OwnerId { get; }
    public string TableName { get; }
    public string OwnershipMarker { get; }
    public IReadOnlyList<ListenerFirewallRule> Rules => _rules;
    public int TemporaryRuleCount { get; }
    public DateTimeOffset? NextLeaseExpiry { get; }
    public bool HasIpv6Rules { get; }

    /// <summary>Complete script for creating the owned table when it does not exist yet.</summary>
    public string BuildCreateScript()
    {
        var script = new StringBuilder(1024);
        script.Append("table inet ").Append(TableName).Append(" {\n");
        script.Append("    comment ").Append(ListenerFirewallNaming.Quote(OwnershipMarker)).Append('\n');
        script.Append("    chain input {\n");
        script.Append("        type filter hook input priority -20; policy accept;\n");
        foreach (ListenerFirewallRule rule in _rules)
        {
            script.Append("        ").Append(rule.RuleText).Append('\n');
        }
        script.Append("    }\n");
        script.Append("}\n");
        return script.ToString();
    }

    /// <summary>
    /// Replaces only the input chain inside the already-proven-owned table. The caller must verify ownership
    /// before using this script; a missing table is not implicitly created here.
    /// </summary>
    public string BuildReplaceScript()
    {
        var script = new StringBuilder(1024);
        script.Append("flush chain inet ").Append(TableName).Append(" input\n");
        foreach (ListenerFirewallRule rule in _rules)
        {
            script.Append("add rule inet ").Append(TableName).Append(" input ").Append(rule.RuleText).Append('\n');
        }
        return script.ToString();
    }
}

/// <summary>Turns the validated listener manifest into rules owned by one gateway instance.</summary>
public static class ListenerFirewallPlanBuilder
{
    public static ListenerFirewallPlan Build(
        GatewayListenerManifest manifest,
        string ownerId,
        IReadOnlyList<ListenerFirewallLease>? leases = null,
        DateTimeOffset? utcNow = null)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        manifest.Validate();
        string tableName = ListenerFirewallNaming.TableName(ownerId);
        string marker = ListenerFirewallNaming.Marker(ownerId);
        DateTimeOffset now = (utcNow ?? DateTimeOffset.UtcNow).ToUniversalTime();

        var rules = new List<ListenerFirewallRule>();
        bool hasIpv6 = false;

        foreach (GatewayListenerSpec listener in manifest.Listeners)
        {
            if (!listener.Enabled || listener.Reachability == GatewayListenerReachability.Loopback) continue;
            string comment = "tsubasa-sharp-listener-v1 listener=" + listener.Id;
            (string text, bool ipv6) = RenderRule(listener.BindAddress, listener.InterfaceName,
                listener.Network, listener.Port, comment);
            rules.Add(new ListenerFirewallRule(text, ListenerFirewallRuleKind.Listener, null));
            hasIpv6 |= ipv6;
        }

        DateTimeOffset? nextExpiry = null;
        if (leases is not null)
        {
            var seenLeaseIds = new HashSet<string>(StringComparer.Ordinal);
            foreach (ListenerFirewallLease lease in leases)
            {
                ValidateLease(lease);
                if (!seenLeaseIds.Add(lease.Id))
                {
                    throw new GatewayListenerSchemaException("the ACME lease list contains a duplicate id.");
                }
                if (lease.ExpiresAt.ToUniversalTime() <= now) continue;

                GatewayAcmeChallengeKind challenge = lease.Challenge;
                int port = challenge == GatewayAcmeChallengeKind.Http01 ? 80 : 443;
                ListenerFirewallRuleKind kind = challenge == GatewayAcmeChallengeKind.Http01
                    ? ListenerFirewallRuleKind.AcmeHttp01
                    : ListenerFirewallRuleKind.AcmeTlsAlpn01;
                string comment = "tsubasa-sharp-acme-v1 id=" + lease.Id + " expires=" +
                    lease.ExpiresAt.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
                (string text, bool ipv6) = RenderRule(lease.BindAddress, lease.InterfaceName,
                    GatewayListenerNetwork.Tcp, port, comment);
                rules.Add(new ListenerFirewallRule(text, kind, lease.Id));
                hasIpv6 |= ipv6;
                DateTimeOffset expiry = lease.ExpiresAt.ToUniversalTime();
                if (nextExpiry is null || expiry < nextExpiry.Value) nextExpiry = expiry;
            }
        }

        rules.Sort(static (left, right) => string.CompareOrdinal(left.RuleText, right.RuleText));
        return new ListenerFirewallPlan(ownerId, tableName, marker, rules.ToArray(),
            rules.Count(static rule => rule.IsTemporary), nextExpiry, hasIpv6);
    }

    private static void ValidateLease(ListenerFirewallLease lease)
    {
        if (lease is null) throw new GatewayListenerSchemaException("the ACME lease list contains a null entry.");
        try
        {
            GatewayListenerManifest.ValidateId(lease.Id, "lease-id");
            if (lease.BindAddress is null && lease.InterfaceName is null)
            {
                throw new GatewayListenerSchemaException("lease must declare bind or interface.");
            }
            if (lease.BindAddress is not null)
            {
                GatewayListenerManifest.ValidateBindAddress(lease.BindAddress, "lease.bind");
            }
            if (lease.InterfaceName is not null)
            {
                GatewayListenerManifest.ValidateInterface(lease.InterfaceName, "lease.interface");
            }
            if (lease.Challenge is not (GatewayAcmeChallengeKind.Http01 or GatewayAcmeChallengeKind.TlsAlpn01))
            {
                throw new GatewayListenerSchemaException("lease.challenge is not supported.");
            }
        }
        catch (GatewayListenerSchemaException)
        {
            throw;
        }
    }

    private static (string RuleText, bool HasIpv6) RenderRule(
        IPAddress? bind,
        string? interfaceName,
        GatewayListenerNetwork network,
        int port,
        string comment)
    {
        var parts = new List<string>(6);
        bool ipv6 = true;
        if (interfaceName is not null)
        {
            GatewayListenerManifest.ValidateInterface(interfaceName, "rule.interface");
            parts.Add("iifname " + ListenerFirewallNaming.Quote(interfaceName));
        }
        if (bind is not null)
        {
            GatewayListenerManifest.ValidateBindAddress(bind, "rule.bind");
            if (bind.Equals(IPAddress.Any))
            {
                parts.Add("meta nfproto ipv4");
                ipv6 = false;
            }
            else if (bind.Equals(IPAddress.IPv6Any))
            {
                parts.Add("meta nfproto ipv6");
                ipv6 = true;
            }
            else if (bind.AddressFamily == AddressFamily.InterNetwork)
            {
                parts.Add("ip daddr " + bind.ToString());
                ipv6 = false;
            }
            else if (bind.AddressFamily == AddressFamily.InterNetworkV6)
            {
                parts.Add("ip6 daddr " + bind.ToString());
                ipv6 = true;
            }
            else
            {
                throw new GatewayListenerSchemaException("rule.bind must be an IPv4 or IPv6 address.");
            }
        }

        if (port is < 1 or > 65535) throw new GatewayListenerSchemaException("rule port is out of range.");
        string portText = port.ToString(CultureInfo.InvariantCulture);
        switch (network)
        {
            case GatewayListenerNetwork.Tcp:
                parts.Add("tcp dport " + portText);
                break;
            case GatewayListenerNetwork.Udp:
                parts.Add("udp dport " + portText);
                break;
            default:
                throw new GatewayListenerSchemaException("rule transport is not supported.");
        }
        parts.Add("accept");
        parts.Add("comment " + ListenerFirewallNaming.Quote(comment));
        return (string.Join(' ', parts), ipv6);
    }
}

internal static class ListenerFirewallNaming
{
    internal const string MarkerPrefix = "tsubasa-sharp-listener-v1";
    private const string TablePrefix = "tsubasa_listener_";

    internal static void ValidateOwner(string ownerId)
    {
        if (string.IsNullOrEmpty(ownerId) || ownerId.Length > 32)
        {
            throw new ArgumentException("An owner id must be 1..32 characters.", nameof(ownerId));
        }
        char first = ownerId[0];
        if (!((first >= 'a' && first <= 'z') || (first >= '0' && first <= '9')))
        {
            throw new ArgumentException("An owner id starts with a lowercase ASCII letter or digit.", nameof(ownerId));
        }
        foreach (char c in ownerId)
        {
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c is '_' or '-'))
            {
                throw new ArgumentException("An owner id uses lowercase ASCII letters, digits, underscore, and hyphen.", nameof(ownerId));
            }
        }
    }

    internal static string TableName(string ownerId)
    {
        ValidateOwner(ownerId);
        return TablePrefix + ownerId;
    }

    internal static string Marker(string ownerId)
    {
        ValidateOwner(ownerId);
        return MarkerPrefix + " owner=" + ownerId;
    }

    /// <summary>Quotes an nft string. Control characters are rejected, not rewritten.</summary>
    internal static string Quote(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var builder = new StringBuilder(value.Length + 2);
        builder.Append('"');
        foreach (char c in value)
        {
            if (char.IsControl(c)) throw new ArgumentException("Nft strings cannot contain control characters.", nameof(value));
            switch (c)
            {
                case '\\':
                    builder.Append("\\\\");
                    break;
                case '"':
                    builder.Append("\\\"");
                    break;
                default:
                    builder.Append(c);
                    break;
            }
        }
        builder.Append('"');
        return builder.ToString();
    }
}
