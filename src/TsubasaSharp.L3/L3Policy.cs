using System.Net;
using System.Net.Sockets;

namespace TsubasaSharp.L3;

[Flags]
public enum L3TransportProtocols : byte
{
    None = 0,
    Tcp = 1,
    Udp = 2,
    Icmp = 4,
    Icmpv6 = 8,
    All = Tcp | Udp | Icmp | Icmpv6,
}

public readonly record struct L3PortRange(ushort From, ushort To)
{
    public static L3PortRange Any => new(0, ushort.MaxValue);

    public bool IsAny => From == 0 && To == ushort.MaxValue;

    public bool Contains(ushort port) => port >= From && port <= To;
}

/// <summary>
/// Static destination policy rule. Protocol/port constraints describe the server kernel filter; the user-space
/// L3 core only evaluates the destination prefix (it never parses inner TCP/UDP/ICMP headers).
/// </summary>
public sealed record L3PolicyRule(L3IpPrefix Destination, L3TransportProtocols Protocols, L3PortRange? Ports = null);

public enum L3PolicyVerdict
{
    Allowed,
    DeniedSpecial,
    DeniedNoRule,
}

/// <summary>
/// v1 public-only destination allowlist. Special-purpose destinations are always denied before allow rules, so
/// a rule such as 0.0.0.0/0 or ::/0 means all public destinations only. Rules are validated for the kernel
/// protocol/port shape, but packet-time evaluation here is destination-only by design.
/// </summary>
public sealed class L3PolicyTable
{
    public const int MaxRules = L3Protocol.MaxPolicyRules;

    private readonly L3PolicyRule[] _rules;
    private readonly IReadOnlyList<L3PolicyRule> _rulesView;

    private L3PolicyTable(L3PolicyRule[] rules)
    {
        _rules = rules;
        _rulesView = Array.AsReadOnly(rules);
    }

    public IReadOnlyList<L3PolicyRule> Rules => _rulesView;

    public static L3PolicyTable Create(IEnumerable<L3PolicyRule> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        List<L3PolicyRule> materialized = [];
        foreach (L3PolicyRule rule in rules)
        {
            if (materialized.Count >= MaxRules)
            {
                throw new ArgumentException("At most 256 policy rules are allowed.", nameof(rules));
            }

            ArgumentNullException.ThrowIfNull(rule);
            ArgumentNullException.ThrowIfNull(rule.Destination);
            if (rule.Protocols == L3TransportProtocols.None || (rule.Protocols & ~L3TransportProtocols.All) != 0)
            {
                throw new ArgumentException("Policy protocols must be a non-empty subset of Tcp|Udp|Icmp|Icmpv6.", nameof(rules));
            }

            bool portCapable = (rule.Protocols & (L3TransportProtocols.Tcp | L3TransportProtocols.Udp)) != 0;
            if (rule.Ports is L3PortRange ports)
            {
                if (!portCapable)
                {
                    throw new ArgumentException("Port ranges are only valid with TCP or UDP protocol rules.", nameof(rules));
                }

                if (ports.From > ports.To)
                {
                    throw new ArgumentException("Port range From must not exceed To.", nameof(rules));
                }
            }
            else if (portCapable)
            {
                throw new ArgumentException("TCP/UDP rules must express ports explicitly; use L3PortRange.Any for all ports.", nameof(rules));
            }

            if (L3SpecialAddresses.IsPrefixEntirelySpecial(rule.Destination))
            {
                throw new ArgumentException("A policy rule destination must not be entirely inside a special-purpose range: " + rule.Destination.ToString(), nameof(rules));
            }

            bool ipv6Destination = rule.Destination.Network.AddressFamily == AddressFamily.InterNetworkV6;
            if ((rule.Protocols & L3TransportProtocols.Icmp) != 0 && ipv6Destination)
            {
                throw new ArgumentException("ICMPv4 policy rules require an IPv4 destination; use Icmpv6 for IPv6 destinations.", nameof(rules));
            }
            if ((rule.Protocols & L3TransportProtocols.Icmpv6) != 0 && !ipv6Destination)
            {
                throw new ArgumentException("ICMPv6 policy rules require an IPv6 destination; use Icmp for IPv4 destinations.", nameof(rules));
            }

            materialized.Add(rule);
        }

        return new L3PolicyTable([.. materialized]);
    }

    public L3PolicyVerdict EvaluateDestination(IPAddress destination)
    {
        ArgumentNullException.ThrowIfNull(destination);
        if (destination.AddressFamily is not AddressFamily.InterNetwork and not AddressFamily.InterNetworkV6)
        {
            throw new ArgumentException("Only IPv4 and IPv6 destinations are supported.", nameof(destination));
        }

        if (L3SpecialAddresses.IsSpecial(destination))
        {
            return L3PolicyVerdict.DeniedSpecial;
        }

        foreach (L3PolicyRule rule in _rules)
        {
            if (rule.Destination.Contains(destination))
            {
                return L3PolicyVerdict.Allowed;
            }
        }

        return L3PolicyVerdict.DeniedNoRule;
    }

    public bool IsAllowedDestination(IPAddress destination) => EvaluateDestination(destination) == L3PolicyVerdict.Allowed;
}
