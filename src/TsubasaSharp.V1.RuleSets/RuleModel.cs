using System.Text.RegularExpressions;

namespace TsubasaSharp.V1.RuleSets;

internal abstract class RuleNode
{
    public bool Invert { get; init; }

    public abstract MatchOutcome Evaluate(in MatchFacts facts);

    protected MatchOutcome ApplyInvert(MatchOutcome outcome)
    {
        if (!Invert || outcome == MatchOutcome.Skipped)
        {
            return outcome;
        }

        return outcome == MatchOutcome.Matched ? MatchOutcome.NotMatched : MatchOutcome.Matched;
    }

    public abstract int ChildCount { get; }

    public abstract int ConditionGroupCount { get; }
}

internal sealed class LogicalRuleNode : RuleNode
{
    public required bool IsAnd { get; init; }
    public required RuleNode[] Children { get; init; }

    public override int ChildCount => Children.Length;

    public override int ConditionGroupCount => 0;

    public override MatchOutcome Evaluate(in MatchFacts facts)
    {
        bool unknown = false;
        foreach (RuleNode child in Children)
        {
            MatchOutcome outcome = child.Evaluate(facts);
            if (IsAnd)
            {
                if (outcome == MatchOutcome.NotMatched)
                {
                    return ApplyInvert(MatchOutcome.NotMatched);
                }
            }
            else if (outcome == MatchOutcome.Matched)
            {
                return ApplyInvert(MatchOutcome.Matched);
            }

            if (outcome == MatchOutcome.Skipped)
            {
                unknown = true;
            }
        }

        MatchOutcome result = IsAnd
            ? (unknown ? MatchOutcome.Skipped : MatchOutcome.Matched)
            : (unknown ? MatchOutcome.Skipped : MatchOutcome.NotMatched);
        return ApplyInvert(result);
    }
}

internal sealed class InterfaceAddressCondition
{
    public required NetworkType Type { get; init; }
    public required IpRangeSet Addresses { get; init; }
}

internal sealed class DefaultRuleNode : RuleNode
{
    public DomainConditionSet? Domains { get; init; }
    public AdGuardMatcher? AdGuard { get; init; }
    public IpRangeSet? DestinationIps { get; init; }
    public IpRangeSet? SourceIps { get; init; }
    public PortSet? DestinationPorts { get; init; }
    public PortSet? SourcePorts { get; init; }
    public ushort[]? QueryTypes { get; init; }
    public string[]? Networks { get; init; }
    public string[]? ProcessNames { get; init; }
    public string[]? ProcessPaths { get; init; }
    public string[]? PackageNames { get; init; }
    public string[]? WifiSsids { get; init; }
    public string[]? WifiBssids { get; init; }
    public Regex[]? ProcessPathRegexes { get; init; }
    public Regex[]? PackageNameRegexes { get; init; }
    public NetworkType[]? NetworkTypes { get; init; }
    public bool IsExpensive { get; init; }
    public bool IsConstrained { get; init; }
    public InterfaceAddressCondition[]? InterfaceAddresses { get; init; }
    public IpRangeSet? DefaultInterfaceIps { get; init; }

    public override int ChildCount => 0;

    public override int ConditionGroupCount
    {
        get
        {
            int count = 0;
            if (Domains != null || AdGuard != null || DestinationIps != null) count++;
            if (DestinationPorts != null) count++;
            if (SourceIps != null) count++;
            if (SourcePorts != null) count++;
            if (QueryTypes != null) count++;
            if (Networks != null) count++;
            if (ProcessNames != null) count++;
            if (ProcessPaths != null) count++;
            if (PackageNames != null) count++;
            if (WifiSsids != null) count++;
            if (WifiBssids != null) count++;
            if (ProcessPathRegexes != null) count++;
            if (PackageNameRegexes != null) count++;
            if (NetworkTypes != null) count++;
            if (IsExpensive) count++;
            if (IsConstrained) count++;
            if (InterfaceAddresses != null) count++;
            if (DefaultInterfaceIps != null) count++;
            return count;
        }
    }

    public override MatchOutcome Evaluate(in MatchFacts facts)
    {
        bool unknown = false;

        if (Domains != null || AdGuard != null || DestinationIps != null)
        {
            MatchOutcome group = EvaluateAddressGroup(facts);
            if (group == MatchOutcome.NotMatched) return ApplyInvert(MatchOutcome.NotMatched);
            if (group == MatchOutcome.Skipped) unknown = true;
        }

        if (DestinationPorts != null)
        {
            MatchOutcome group = EvaluatePort(DestinationPorts, facts.DestinationPort);
            if (group == MatchOutcome.NotMatched) return ApplyInvert(MatchOutcome.NotMatched);
            if (group == MatchOutcome.Skipped) unknown = true;
        }

        if (SourceIps != null)
        {
            if (facts.SourceAddress == null) unknown = true;
            else if (!SourceIps.Contains(facts.SourceAddress)) return ApplyInvert(MatchOutcome.NotMatched);
        }

        if (SourcePorts != null)
        {
            MatchOutcome group = EvaluatePort(SourcePorts, facts.SourcePort);
            if (group == MatchOutcome.NotMatched) return ApplyInvert(MatchOutcome.NotMatched);
            if (group == MatchOutcome.Skipped) unknown = true;
        }

        if (QueryTypes != null)
        {
            if (facts.QueryType is ushort queryType)
            {
                if (Array.IndexOf(QueryTypes, queryType) < 0) return ApplyInvert(MatchOutcome.NotMatched);
            }
            else unknown = true;
        }

        if (Networks != null)
        {
            if (facts.Network != null)
            {
                string network = facts.Network.ToLowerInvariant();
                if (Array.IndexOf(Networks, network) < 0) return ApplyInvert(MatchOutcome.NotMatched);
            }
            else unknown = true;
        }

        if (ProcessNames != null)
        {
            if (facts.ProcessName == null) unknown = true;
            else if (Array.IndexOf(ProcessNames, facts.ProcessName) < 0) return ApplyInvert(MatchOutcome.NotMatched);
        }

        if (ProcessPaths != null)
        {
            if (facts.ProcessPath == null) unknown = true;
            else if (Array.IndexOf(ProcessPaths, facts.ProcessPath) < 0) return ApplyInvert(MatchOutcome.NotMatched);
        }

        if (PackageNames != null)
        {
            if (facts.PackageName == null) unknown = true;
            else if (Array.IndexOf(PackageNames, facts.PackageName) < 0) return ApplyInvert(MatchOutcome.NotMatched);
        }

        if (WifiSsids != null)
        {
            if (facts.WifiSsid == null) unknown = true;
            else if (Array.IndexOf(WifiSsids, facts.WifiSsid) < 0) return ApplyInvert(MatchOutcome.NotMatched);
        }

        if (WifiBssids != null)
        {
            if (facts.WifiBssid == null) unknown = true;
            else if (Array.IndexOf(WifiBssids, facts.WifiBssid.ToLowerInvariant()) < 0) return ApplyInvert(MatchOutcome.NotMatched);
        }

        if (ProcessPathRegexes != null)
        {
            if (facts.ProcessPath == null) unknown = true;
            else
            {
                bool timedOut = false;
                if (!MatchesAny(ProcessPathRegexes, facts.ProcessPath, ref timedOut))
                {
                    if (timedOut) unknown = true;
                    else return ApplyInvert(MatchOutcome.NotMatched);
                }
            }
        }

        if (PackageNameRegexes != null)
        {
            if (facts.PackageName == null) unknown = true;
            else
            {
                bool timedOut = false;
                if (!MatchesAny(PackageNameRegexes, facts.PackageName, ref timedOut))
                {
                    if (timedOut) unknown = true;
                    else return ApplyInvert(MatchOutcome.NotMatched);
                }
            }
        }

        if (NetworkTypes != null)
        {
            if (facts.NetworkType is NetworkType type)
            {
                if (Array.IndexOf(NetworkTypes, type) < 0) return ApplyInvert(MatchOutcome.NotMatched);
            }
            else unknown = true;
        }

        if (IsExpensive)
        {
            if (facts.NetworkIsExpensive is bool expensive)
            {
                if (!expensive) return ApplyInvert(MatchOutcome.NotMatched);
            }
            else unknown = true;
        }

        if (IsConstrained)
        {
            if (facts.NetworkIsConstrained is bool constrained)
            {
                if (!constrained) return ApplyInvert(MatchOutcome.NotMatched);
            }
            else unknown = true;
        }

        if (InterfaceAddresses != null)
        {
            MatchOutcome group = EvaluateInterfaceAddresses(InterfaceAddresses, facts.InterfaceAddresses);
            if (group == MatchOutcome.NotMatched) return ApplyInvert(MatchOutcome.NotMatched);
            if (group == MatchOutcome.Skipped) unknown = true;
        }

        if (DefaultInterfaceIps != null)
        {
            if (facts.DefaultInterfaceAddresses == null) unknown = true;
            else
            {
                bool found = false;
                foreach (System.Net.IPAddress address in facts.DefaultInterfaceAddresses)
                {
                    if (address != null && DefaultInterfaceIps.Contains(address))
                    {
                        found = true;
                        break;
                    }
                }

                if (!found) return ApplyInvert(MatchOutcome.NotMatched);
            }
        }

        return ApplyInvert(unknown ? MatchOutcome.Skipped : MatchOutcome.Matched);
    }

    private MatchOutcome EvaluateAddressGroup(in MatchFacts facts)
    {
        bool unknown = false;
        if (Domains != null || AdGuard != null)
        {
            if (facts.Domain != null && DomainText.TryNormalize(facts.Domain, out string domain))
            {
                bool regexTimedOut = false;
                if ((Domains != null && Domains.Matches(domain, ref regexTimedOut)) || (AdGuard != null && AdGuard.Matches(domain)))
                {
                    return MatchOutcome.Matched;
                }

                if (regexTimedOut) unknown = true;
            }
            else
            {
                unknown = true;
            }
        }

        if (DestinationIps != null)
        {
            if (facts.DestinationAddress != null)
            {
                if (DestinationIps.Contains(facts.DestinationAddress))
                {
                    return MatchOutcome.Matched;
                }
            }
            else
            {
                unknown = true;
            }
        }

        return unknown ? MatchOutcome.Skipped : MatchOutcome.NotMatched;
    }

    private static MatchOutcome EvaluatePort(PortSet ports, int? value)
    {
        if (value is not int port || port < 0 || port > 65535)
        {
            return MatchOutcome.Skipped;
        }

        return ports.Contains(port) ? MatchOutcome.Matched : MatchOutcome.NotMatched;
    }

    private static bool MatchesAny(Regex[] regexes, string value, ref bool timedOut)
    {
        foreach (Regex regex in regexes)
        {
            try
            {
                if (regex.IsMatch(value)) return true;
            }
            catch (RegexMatchTimeoutException)
            {
                timedOut = true;
            }
        }

        return false;
    }

    private static MatchOutcome EvaluateInterfaceAddresses(
        InterfaceAddressCondition[] conditions,
        IReadOnlyDictionary<NetworkType, IReadOnlyList<System.Net.IPAddress>>? facts)
    {
        if (facts == null)
        {
            return MatchOutcome.Skipped;
        }

        bool unknown = false;
        foreach (InterfaceAddressCondition condition in conditions)
        {
            if (!facts.TryGetValue(condition.Type, out IReadOnlyList<System.Net.IPAddress>? addresses) || addresses == null)
            {
                unknown = true;
                continue;
            }

            foreach (System.Net.IPAddress address in addresses)
            {
                if (address != null && condition.Addresses.Contains(address))
                {
                    return MatchOutcome.Matched;
                }
            }
        }

        return unknown ? MatchOutcome.Skipped : MatchOutcome.NotMatched;
    }
}
