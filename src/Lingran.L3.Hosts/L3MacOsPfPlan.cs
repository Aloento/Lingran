using System.Globalization;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace Lingran.L3.Hosts;

/// <summary>
/// Structured rendering of the macOS PF anchors for one deployment. The scrub anchor clamps TCP MSS to the effective
/// tunnel/egress path MTU on the owned utun. The filter anchor performs mandatory drops (host self, special/pool/gateway
/// destinations, redirects/RA/DHCP from the tunnel), the public-only allowlist with an explicit egress-interface
/// outbound match, default deny on the tunnel, and stateful egress-only NAT. Inbound pass rules deliberately create no
/// state: state is created only by the egress outbound rule, and every stateful outbound rule is explicitly
/// <c>if-bound</c> so a floating state created on the egress interface can never be matched on another interface after
/// a route or default-route change. The NAT anchor performs stateful NAT44/NAT66 only on the configured egress.
/// </summary>
internal sealed record L3MacOsPfPlan(
    string ScrubRules,
    string FilterRules,
    string NatRules,
    IReadOnlyList<string> ScrubRuleSignatures,
    IReadOnlyList<string> FilterLabels,
    IReadOnlyList<string> NatRuleSignatures,
    int EgressMtu,
    int? Ipv4Mss,
    int? Ipv6Mss);

internal static class L3MacOsPfPlanBuilder
{
    internal static L3MacOsPfPlan Build(L3MacOsGatewayOptions options, int egressMtu)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        if (!options.HasIpv4 && !options.HasIpv6) throw new InvalidOperationException("At least one address family must be enabled.");
        if (egressMtu is < 576 or > 65_535) throw new ArgumentOutOfRangeException(nameof(egressMtu), "Egress MTU must be in 576..65535.");
        if (options.HasIpv6 && egressMtu < 1280) throw new ArgumentOutOfRangeException(nameof(egressMtu), "IPv6 forwarding requires an egress MTU of at least 1280.");

        string tun = options.TunName;
        if (tun == "auto")
        {
            // Names are not known until the utun is opened. The real filters are rendered after opening the
            // device with the kernel-assigned utunN name; Build uses the requested name only when explicit.
            throw new InvalidOperationException("PF rules require the concrete utunN name; build them after opening the TUN device.");
        }

        return BuildForTun(options, tun, egressMtu);
    }

    internal static L3MacOsPfPlan BuildForTun(L3MacOsGatewayOptions options, string tun, int egressMtu)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        if (!L3MacOsGatewayOptions.TryParseCanonicalUtun(tun)) throw new ArgumentException("A concrete canonical utunN name is required.", nameof(tun));
        if (tun == options.EgressInterface) throw new ArgumentException("The TUN and egress interface must differ.", nameof(tun));
        if (egressMtu is < 576 or > 65_535) throw new ArgumentOutOfRangeException(nameof(egressMtu));
        if (options.HasIpv6 && egressMtu < 1280) throw new ArgumentOutOfRangeException(nameof(egressMtu), "IPv6 forwarding requires an egress MTU of at least 1280.");
        string egress = options.EgressInterface;

        // Clamp both directions on the owned tunnel: client SYNs arriving from a lease and return SYN-ACKs leaving
        // toward the lease. The value is derived from the effective path MTU exactly as the Linux backend does
        // (min(lease MTU, egress MTU) minus the IP + TCP headers). PF scrub can only lower an advertised MSS.
        int effectiveMtu = Math.Min(options.LeaseOptions.Mtu, egressMtu);
        int? mss4 = options.HasIpv4 ? effectiveMtu - 40 : null;
        int? mss6 = options.HasIpv6 ? effectiveMtu - 60 : null;
        if (mss4 is < 536 or > 1460)
            throw new ArgumentOutOfRangeException(nameof(egressMtu), "Computed IPv4 MSS clamp must be in 536..1460.");
        if (mss6 is < 1220 or > 1440)
            throw new ArgumentOutOfRangeException(nameof(egressMtu), "Computed IPv6 MSS clamp must be in 1220..1440.");
        var scrub = new List<string>();
        var scrubSignatures = new List<string>();
        void AddScrub(string family, int mss)
        {
            foreach (string direction in new[] { "in", "out" })
            {
                string mssText = mss.ToString(CultureInfo.InvariantCulture);
                scrub.Add($"scrub {direction} on {tun} {family} proto tcp from any to any max-mss {mssText}");
                // Canonical readback observed from macOS pfctl: "from any to any" is elided to "all" and the default
                // "fragment reassemble" normalization option is printed explicitly.
                scrubSignatures.Add($"scrub {direction} on {tun} {family} proto tcp all max-mss {mssText} fragment reassemble");
            }
        }
        if (mss4 is { } mss4Value) AddScrub("inet", mss4Value);
        if (mss6 is { } mss6Value) AddScrub("inet6", mss6Value);

        var rules = new List<string>();
        var labels = new List<string>();

        void Add(string body)
        {
            string label = "tsl3:v1:f:" + labels.Count.ToString("D3", CultureInfo.InvariantCulture);
            labels.Add(label);
            rules.Add(body + " label \"" + label + "\"");
        }

        // Control-plane traffic from a tunnel is never accepted even if a public allow rule would otherwise match.
        // Numeric ICMP types are used: macOS pfctl resolves 5 to "redir", 134 to "routeradv", 137 to "redir".
        if (options.HasIpv4)
        {
            Add($"block drop in quick on {tun} inet proto icmp icmp-type 5");
            Add($"block drop in quick on {tun} inet proto udp from any port {{ 67, 68 }} to any");
            Add($"block drop in quick on {tun} inet proto udp from any to any port {{ 67, 68 }}");
        }
        if (options.HasIpv6)
        {
            Add($"block drop in quick on {tun} inet6 proto icmp6 icmp6-type 134");
            Add($"block drop in quick on {tun} inet6 proto icmp6 icmp6-type 137");
            Add($"block drop in quick on {tun} inet6 proto udp from any port {{ 546, 547 }} to any");
            Add($"block drop in quick on {tun} inet6 proto udp from any to any port {{ 546, 547 }}");
        }

        // TUN-originated packets may never reach a host address (including loopback and the egress address).
        Add($"block drop in quick on {tun} from any to self");

        // Mandatory destination blocks precede every allow rule. A 0.0.0.0/0 or ::/0 allow rule therefore still
        // allows public destinations only. The pool and gateway are explicit even though they are also special.
        foreach (L3IpPrefix prefix in MandatoryDropPrefixes(options, ipv6: false))
            Add($"block drop in quick on {tun} inet from any to {prefix}");
        foreach (L3IpPrefix prefix in MandatoryDropPrefixes(options, ipv6: true))
            Add($"block drop in quick on {tun} inet6 from any to {prefix}");

        // The kernel generates some ICMP errors for forwarded tunnel packets itself (IPv4 Fragmentation Needed,
        // IPv6 Packet Too Big, TTL/hop-limit exceeded). Those errors are reflected locally off the tunnel interface,
        // so their outer source is the TUN gateway address (which lies inside the lease pool prefix) and they exit
        // through the tunnel outbound hook. They do not match an if-bound state created on the egress interface, so
        // without an explicit stateless pass they hit the pool outbound block below and are silently discarded. Only
        // error types sourced by our own TUN gateway toward the lease pool are admitted; lease-sourced traffic still
        // has no outbound path other than the allowlisted egress rules, and inbound tunnel traffic is still filtered by
        // the mandatory drops above. The kernel already quotes the pre-NAT original tuple in these errors.
        if (options.HasIpv4)
        {
            string gateway4 = options.LeaseOptions.Ipv4Gateway!.ToString();
            string pool4 = options.LeaseOptions.Ipv4Pool!.ToString();
            foreach (int icmpType in new[] { 3, 11, 12 })
                Add($"pass out quick on {tun} inet proto icmp from {gateway4}/32 to {pool4} icmp-type {icmpType} no state");
        }
        if (options.HasIpv6)
        {
            string gateway6 = options.LeaseOptions.Ipv6Gateway!.ToString();
            string pool6 = options.LeaseOptions.Ipv6Pool!.ToString();
            foreach (int icmp6Type in new[] { 1, 2, 3, 4 })
                Add($"pass out quick on {tun} inet6 proto icmp6 from {gateway6}/128 to {pool6} icmp6-type {icmp6Type} no state");
        }

        foreach (L3PolicyRule rule in options.Policy.Rules)
        {
            bool v4Rule = rule.Destination.Network.AddressFamily == AddressFamily.InterNetwork;
            if (v4Rule ? !options.HasIpv4 : !options.HasIpv6) continue;
            string family = v4Rule ? "inet" : "inet6";
            string pool = v4Rule ? options.LeaseOptions.Ipv4Pool!.ToString() : options.LeaseOptions.Ipv6Pool!.ToString();
            string destination = rule.Destination.ToString();
            if ((rule.Protocols & L3TransportProtocols.Tcp) != 0)
                AddTransport(Add, tun, egress, family, pool, destination, rule.Ports, "tcp");
            if ((rule.Protocols & L3TransportProtocols.Udp) != 0)
                AddTransport(Add, tun, egress, family, pool, destination, rule.Ports, "udp");
            if ((rule.Protocols & L3TransportProtocols.Icmp) != 0 && v4Rule)
                AddProtocol(Add, tun, egress, family, pool, destination, "icmp");
            if ((rule.Protocols & L3TransportProtocols.Icmpv6) != 0 && !v4Rule)
                AddProtocol(Add, tun, egress, family, pool, destination, "icmp6");
            // The shared QUIC-L3 server synthesizes one PMTU error (IPv4 type 3 code 4 / IPv6 type 2 code 0)
            // for an oversized downstream packet and injects it back through the gateway TUN. When the
            // policy rule does not already admit the matching ICMP protocol, pass only that PMTU error
            // type/code for this allowed destination; the outbound rule remains if-bound stateful, and
            // PF's related-state lookup/NAT translates only errors quoting an existing allowed flow.
            if (v4Rule && (rule.Protocols & L3TransportProtocols.Icmp) == 0)
            {
                Add($"pass in quick on {tun} {family} proto icmp from {pool} to {destination} icmp-type 3 code 4 no state");
                Add($"pass out quick on {egress} {family} proto icmp from {pool} to {destination} icmp-type 3 code 4 keep state (if-bound)");
            }
            if (!v4Rule && (rule.Protocols & L3TransportProtocols.Icmpv6) == 0)
            {
                Add($"pass in quick on {tun} {family} proto icmp6 from {pool} to {destination} icmp6-type 2 code 0 no state");
                Add($"pass out quick on {egress} {family} proto icmp6 from {pool} to {destination} icmp6-type 2 code 0 keep state (if-bound)");
            }
        }

        // Anything else arriving on the tunnel is dropped. Unsolicited traffic from the egress side to a lease pool
        // is dropped too; replies and related ICMP errors are passed by the PF state created on the egress rule.
        Add($"block drop in quick on {tun} from any to any");
        if (options.HasIpv4) Add($"block drop in quick on {egress} inet from any to {options.LeaseOptions.Ipv4Pool}");
        if (options.HasIpv6) Add($"block drop in quick on {egress} inet6 from any to {options.LeaseOptions.Ipv6Pool}");
        // Pool-sourced packets may leave only through the allowlisted egress rules above, never another interface.
        // This remains true whether or not the egress owns a (recorded, unmodified) default route.
        if (options.HasIpv4) Add($"block drop out quick inet from {options.LeaseOptions.Ipv4Pool} to any");
        if (options.HasIpv6) Add($"block drop out quick inet6 from {options.LeaseOptions.Ipv6Pool} to any");
        // Do not add a blanket outbound block on the tunnel: macOS PF performs state lookup once per packet and
        // NAT-translated return traffic reaching the tunnel's outbound hook is evaluated against anchor rules. A
        // quick out block there silently drops valid replies (observed in the real gate via rule counters + tcpdump).
        // Unsolicited egress-to-pool traffic is already dropped at the egress inbound hook above without state.

        var nat = new List<string>();
        var natSignatures = new List<string>();
        if (options.HasIpv4)
        {
            string pool4 = options.LeaseOptions.Ipv4Pool!.ToString();
            nat.Add($"nat on {egress} inet from {pool4} to any -> ({egress})");
            natSignatures.Add($"nat on {egress} inet from {pool4} to any -> ({egress})");
        }
        if (options.HasIpv6)
        {
            string pool6 = options.LeaseOptions.Ipv6Pool!.ToString();
            nat.Add($"nat on {egress} inet6 from {pool6} to any -> ({egress})");
            natSignatures.Add($"nat on {egress} inet6 from {pool6} to any -> ({egress})");
        }

        return new L3MacOsPfPlan(
            string.Join('\n', scrub) + "\n",
            string.Join('\n', rules) + "\n",
            string.Join('\n', nat) + "\n",
            scrubSignatures.AsReadOnly(),
            labels.AsReadOnly(),
            natSignatures.AsReadOnly(),
            egressMtu,
            mss4,
            mss6);
    }

    private static void AddProtocol(Action<string> add, string tun, string egress, string family, string pool, string destination, string protocol)
    {
        add($"pass in quick on {tun} {family} proto {protocol} from {pool} to {destination} no state");
        add($"pass out quick on {egress} {family} proto {protocol} from {pool} to {destination} keep state (if-bound)");
    }

    private static void AddTransport(Action<string> add, string tun, string egress, string family, string pool, string destination, L3PortRange? ports, string protocol)
    {
        string portClause = string.Empty;
        if (ports is { } range && !range.IsAny)
        {
            portClause = range.From == range.To
                ? " port " + range.From.ToString(CultureInfo.InvariantCulture)
                : " port " + range.From.ToString(CultureInfo.InvariantCulture) + ":" + range.To.ToString(CultureInfo.InvariantCulture);
        }
        string flags = protocol == "tcp" ? " flags S/SA" : string.Empty;
        add($"pass in quick on {tun} {family} proto {protocol} from {pool} to {destination}{portClause} no state");
        add($"pass out quick on {egress} {family} proto {protocol} from {pool} to {destination}{portClause}{flags} keep state (if-bound)");
    }

    internal static List<L3IpPrefix> MandatoryDropPrefixes(L3MacOsGatewayOptions options, bool ipv6)
    {
        AddressFamily family = ipv6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;
        if (ipv6 ? !options.HasIpv6 : !options.HasIpv4) return [];
        var seen = new HashSet<string>(StringComparer.Ordinal) { "0.0.0.0/0", "::/0" };
        var list = new List<L3IpPrefix>();
        void Consider(L3IpPrefix prefix)
        {
            if (prefix.Network.AddressFamily != family) return;
            string text = prefix.ToString();
            if (text is "0.0.0.0/0" or "::/0") return;
            if (seen.Add(text)) list.Add(prefix);
        }
        foreach (L3IpPrefix prefix in L3SpecialAddresses.GetSpecialPrefixes()) Consider(prefix);
        if (ipv6)
        {
            Consider(options.LeaseOptions.Ipv6Pool!);
            Consider(new L3IpPrefix(options.LeaseOptions.Ipv6Gateway!, 128));
        }
        else
        {
            Consider(options.LeaseOptions.Ipv4Pool!);
            Consider(new L3IpPrefix(options.LeaseOptions.Ipv4Gateway!, 32));
        }
        return list;
    }

    /// <summary>
    /// Inserts owned anchor hook directives into the exact system pf.conf text at section-correct positions:
    /// scrub-anchor before the first normalization directive, nat-anchor before the first translation directive, and
    /// anchor before the first filtering directive (or respectively before the next later section / at EOF when no
    /// directive exists). Existing content and line endings are preserved byte-for-byte around the inserted lines.
    /// </summary>
    internal static string InjectAnchorHooks(string original, string filterAnchor, string natAnchor, string scrubAnchor)
    {
        ArgumentNullException.ThrowIfNull(original);
        if (string.IsNullOrEmpty(filterAnchor) || string.IsNullOrEmpty(natAnchor) || string.IsNullOrEmpty(scrubAnchor))
            throw new ArgumentException("Anchor names are required.");
        if (filterAnchor == natAnchor || filterAnchor == scrubAnchor || natAnchor == scrubAnchor)
            throw new ArgumentException("Filter, NAT and scrub anchors must differ.");
        if (original.IndexOf('\0') >= 0) throw new ArgumentException("pf.conf contains a NUL character.", nameof(original));
        string filterHook = "anchor \"" + filterAnchor + "\"";
        string natHook = "nat-anchor \"" + natAnchor + "\"";
        string scrubHook = "scrub-anchor \"" + scrubAnchor + "\"";
        if (ContainsHook(original, "anchor", filterAnchor) || ContainsHook(original, "nat-anchor", natAnchor)
            || ContainsHook(original, "scrub-anchor", scrubAnchor))
            throw new L3GatewayException("pf.conf already contains a gateway anchor hook; refusing to take over a foreign PF configuration.");

        bool crlf = original.Contains("\r\n", StringComparison.Ordinal);
        var lines = original.Split('\n').ToList();
        int normalizationFirst = -1;
        int translationFirst = -1;
        int filterFirst = -1;
        for (int i = 0; i < lines.Count; i++)
        {
            string text = lines[i].TrimEnd('\r').Trim();
            if (text.Length == 0 || text.StartsWith('#')) continue;
            // Included rules can inject normalization/translation/filter rules ahead of our anchors, and a global
            // 'set skip' could bypass them on the utun. The insertion cannot prove ordering around those directives,
            // so fail closed instead of silently accepting a ruleset where the mandatory drops or MSS clamp may not
            // be first.
            if (Regex.IsMatch(text, @"^include(?:\s|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
                throw new L3GatewayException("pf.conf contains an include directive; refusing to guess anchor ordering around included rules.");
            if (Regex.IsMatch(text, @"^set\s+skip(?:\s|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
                throw new L3GatewayException("pf.conf contains 'set skip'; refusing to install gateway anchors that could be skipped.");
            if (normalizationFirst < 0 && IsNormalizationDirective(text)) normalizationFirst = i;
            if (translationFirst < 0 && IsTranslationDirective(text)) translationFirst = i;
            if (filterFirst < 0 && IsFilteringDirective(text)) filterFirst = i;
            if (normalizationFirst >= 0 && translationFirst >= 0 && filterFirst >= 0) break;
        }
        int end = lines.Count > 0 && lines[^1].Length == 0 ? lines.Count - 1 : lines.Count;
        int filterInsert = filterFirst >= 0 ? filterFirst : end;
        int natInsert = translationFirst >= 0 ? translationFirst : (filterFirst >= 0 ? filterFirst : end);
        int scrubInsert = normalizationFirst >= 0 ? normalizationFirst : natInsert;
        string Enc(string text) => crlf ? text + "\r" : text;
        // Insert later-section hooks first so earlier indices remain valid. When hooks share an insertion index the
        // filtering hook is inserted first, then NAT, then scrub: each later insert lands before the previous one,
        // yielding scrub-anchor, nat-anchor, anchor in that order.
        lines.Insert(filterInsert, Enc(filterHook));
        lines.Insert(natInsert, Enc(natHook));
        lines.Insert(scrubInsert, Enc(scrubHook));
        return string.Join('\n', lines);
    }

    private static bool ContainsHook(string config, string keyword, string anchor)
    {
        foreach (string raw in config.Split('\n'))
        {
            string text = raw.TrimEnd('\r').Trim();
            if (text.StartsWith("#", StringComparison.Ordinal)) continue;
            string prefix = keyword + " \"";
            if (!text.StartsWith(prefix, StringComparison.Ordinal)) continue;
            int endQuote = text.IndexOf('"', prefix.Length);
            if (endQuote > prefix.Length && string.Equals(text[prefix.Length..endQuote], anchor, StringComparison.Ordinal)) return true;
        }
        return false;
    }

    private static bool IsNormalizationDirective(string text)
    {
        foreach (string keyword in new[] { "scrub-anchor", "scrub", "no scrub" })
        {
            if (text.StartsWith(keyword, StringComparison.Ordinal)
                && (text.Length == keyword.Length || char.IsWhiteSpace(text[keyword.Length]) || text[keyword.Length] == '('))
                return true;
        }
        return false;
    }

    private static bool IsTranslationDirective(string text)
    {
        foreach (string keyword in new[] { "nat-anchor", "rdr-anchor", "binat-anchor", "dummynet-anchor", "nat", "rdr", "binat", "no nat", "no rdr", "no binat" })
        {
            if (text.StartsWith(keyword, StringComparison.Ordinal)
                && (text.Length == keyword.Length || char.IsWhiteSpace(text[keyword.Length]) || text[keyword.Length] == '('))
                return true;
        }
        return false;
    }

    private static bool IsFilteringDirective(string text)
    {
        foreach (string keyword in new[] { "anchor", "pass", "block", "match", "load anchor" })
        {
            if (text.StartsWith(keyword, StringComparison.Ordinal)
                && (text.Length == keyword.Length || char.IsWhiteSpace(text[keyword.Length]) || text[keyword.Length] == '('))
                return true;
        }
        return false;
    }
}
