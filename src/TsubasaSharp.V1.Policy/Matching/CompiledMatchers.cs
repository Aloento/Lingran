using System.Collections.Immutable;
using System.Net;
using System.Text.RegularExpressions;

namespace TsubasaSharp.V1.Policy;

internal abstract class CompiledMatcher
{
    public abstract MatcherTrace Evaluate(FlowFacts facts);

    protected MatcherTrace Result(MatcherTraceStatus status, string reason, string? detail = null) =>
        new(Kind, status, reason, detail);

    protected abstract string Kind { get; }
    internal virtual string FingerprintText => GetType().Name;
}

internal sealed class AllMatcher : CompiledMatcher
{
    protected override string Kind => "match-all";
    internal override string FingerprintText => "all";
    public override MatcherTrace Evaluate(FlowFacts facts) => Result(MatcherTraceStatus.True, "match-all");
}

internal sealed class AndMatcher(ImmutableArray<CompiledMatcher> operands) : CompiledMatcher
{
    protected override string Kind => "and";
    internal override string FingerprintText => "and(" + string.Join(",", operands.Select(static o => o.FingerprintText)) + ")";

    public override MatcherTrace Evaluate(FlowFacts facts)
    {
        ImmutableArray<MatcherTrace>.Builder children = ImmutableArray.CreateBuilder<MatcherTrace>(operands.Length);
        MatcherTrace? firstUnknown = null;
        for (int i = 0; i < operands.Length; i++)
        {
            MatcherTrace child = operands[i].Evaluate(facts);
            children.Add(child);
            if (child.Status is MatcherTraceStatus.False or MatcherTraceStatus.Unsupported or MatcherTraceStatus.Error)
            {
                string reason = child.Status == MatcherTraceStatus.False ? "and:operand-false" : "and:operand-error";
                return new MatcherTrace(Kind, child.Status == MatcherTraceStatus.False ? MatcherTraceStatus.False : child.Status, reason, $"operand {i}", children.ToImmutable());
            }

            if (child.Status == MatcherTraceStatus.Unknown && firstUnknown is null)
            {
                firstUnknown = child;
            }
        }

        if (firstUnknown is not null)
        {
            return new MatcherTrace(Kind, MatcherTraceStatus.Unknown, "and:operand-unknown", firstUnknown.Reason, children.ToImmutable());
        }

        return new MatcherTrace(Kind, MatcherTraceStatus.True, "and:all-true", null, children.ToImmutable());
    }
}

internal sealed class OrMatcher(ImmutableArray<CompiledMatcher> operands) : CompiledMatcher
{
    protected override string Kind => "or";
    internal override string FingerprintText => "or(" + string.Join(",", operands.Select(static o => o.FingerprintText)) + ")";

    public override MatcherTrace Evaluate(FlowFacts facts)
    {
        ImmutableArray<MatcherTrace>.Builder children = ImmutableArray.CreateBuilder<MatcherTrace>(operands.Length);
        MatcherTrace? firstUnknown = null;
        for (int i = 0; i < operands.Length; i++)
        {
            MatcherTrace child = operands[i].Evaluate(facts);
            children.Add(child);
            if (child.Status is MatcherTraceStatus.True or MatcherTraceStatus.Unsupported or MatcherTraceStatus.Error)
            {
                string reason = child.Status == MatcherTraceStatus.True ? "or:operand-true" : "or:operand-error";
                return new MatcherTrace(Kind, child.Status, reason, $"operand {i}", children.ToImmutable());
            }

            if (child.Status == MatcherTraceStatus.Unknown && firstUnknown is null)
            {
                firstUnknown = child;
            }
        }

        if (firstUnknown is not null)
        {
            return new MatcherTrace(Kind, MatcherTraceStatus.Unknown, "or:operand-unknown", firstUnknown.Reason, children.ToImmutable());
        }

        return new MatcherTrace(Kind, MatcherTraceStatus.False, "or:none-true", null, children.ToImmutable());
    }
}

internal sealed class NotMatcher(CompiledMatcher operand) : CompiledMatcher
{
    protected override string Kind => "not";
    internal override string FingerprintText => "not(" + operand.FingerprintText + ")";

    public override MatcherTrace Evaluate(FlowFacts facts)
    {
        MatcherTrace child = operand.Evaluate(facts);
        (MatcherTraceStatus status, string reason) = child.Status switch
        {
            MatcherTraceStatus.True => (MatcherTraceStatus.False, "not:operand-true"),
            MatcherTraceStatus.False => (MatcherTraceStatus.True, "not:operand-false"),
            MatcherTraceStatus.Unknown => (MatcherTraceStatus.Unknown, "not:operand-unknown"),
            MatcherTraceStatus.Unsupported => (MatcherTraceStatus.Unsupported, "not:operand-unsupported"),
            _ => (MatcherTraceStatus.Error, "not:operand-error"),
        };
        return new MatcherTrace(Kind, status, reason, child.Reason, [child]);
    }
}

internal sealed class DomainMatcher(DomainMatchKind kind, string pattern, Regex? regex) : CompiledMatcher
{
    protected override string Kind => "domain";
    internal override string FingerprintText => $"domain:{kind}:{pattern}";

    public override MatcherTrace Evaluate(FlowFacts facts)
    {
        DomainFact domain = facts.Domain;
        if (domain.IsAmbiguous)
        {
            string candidates = string.Join(", ", domain.Candidates.Select(c => $"{c.Source}:{c.Value}"));
            return Result(MatcherTraceStatus.Unknown, "domain:ambiguous", candidates);
        }

        if (domain.Value is null)
        {
            return Result(MatcherTraceStatus.Unknown, "missing:domain");
        }

        string value = domain.Value;
        string operatorName = kind.ToString().ToLowerInvariant();
        if (kind == DomainMatchKind.Regex)
        {
            try
            {
                bool matched = regex!.IsMatch(value);
                return Result(matched ? MatcherTraceStatus.True : MatcherTraceStatus.False, matched ? "domain:regex-match" : "domain:regex-mismatch", $"{operatorName}:{pattern}");
            }
            catch (RegexMatchTimeoutException)
            {
                return Result(MatcherTraceStatus.Error, "domain:regex-timeout", value);
            }
        }

        bool isMatch = kind switch
        {
            DomainMatchKind.Exact => string.Equals(value, pattern, StringComparison.Ordinal),
            DomainMatchKind.Suffix => string.Equals(value, pattern, StringComparison.Ordinal) || value.EndsWith("." + pattern, StringComparison.Ordinal),
            DomainMatchKind.Keyword => value.Contains(pattern, StringComparison.Ordinal),
            _ => false,
        };
        return Result(
            isMatch ? MatcherTraceStatus.True : MatcherTraceStatus.False,
            isMatch ? $"domain:{operatorName}-match" : $"domain:{operatorName}-mismatch",
            $"value={value}; pattern={pattern}");
    }
}

internal sealed class IpCidrMatcher(IpCidrSubject subject, IpPrefix prefix) : CompiledMatcher
{
    protected override string Kind => "ip-cidr";
    internal override string FingerprintText => $"ip:{subject}:{prefix}";

    public override MatcherTrace Evaluate(FlowFacts facts)
    {
        if (subject == IpCidrSubject.InterfaceAddresses)
        {
            if (facts.InterfaceAddresses.IsDefaultOrEmpty)
            {
                return Result(MatcherTraceStatus.Unknown, "missing:interface-address");
            }

            foreach (InterfaceAddressFact item in facts.InterfaceAddresses)
            {
                if (prefix.Contains(item.Address))
                {
                    return Result(MatcherTraceStatus.True, "ip:interface-in-prefix", item.Address.ToString());
                }
            }

            return Result(MatcherTraceStatus.False, "ip:interface-not-in-prefix", prefix.ToString());
        }

        FlowFact<IPAddress> fact = subject == IpCidrSubject.DestinationAddress ? facts.DestinationAddress : facts.SourceAddress;
        if (!fact.HasValue)
        {
            return Result(MatcherTraceStatus.Unknown, subject == IpCidrSubject.DestinationAddress ? "missing:destination-address" : "missing:source-address");
        }

        bool matched = prefix.Contains(fact.Value);
        return Result(
            matched ? MatcherTraceStatus.True : MatcherTraceStatus.False,
            matched ? "ip:in-prefix" : "ip:not-in-prefix",
            $"value={fact.Value}; prefix={prefix}");
    }
}

internal sealed class PortRangeMatcher(PortSubject subject, int start, int end) : CompiledMatcher
{
    protected override string Kind => "port-range";
    internal override string FingerprintText => $"port:{subject}:{start}:{end}";

    public override MatcherTrace Evaluate(FlowFacts facts)
    {
        FlowFact<int> fact = subject == PortSubject.DestinationPort ? facts.DestinationPort : facts.SourcePort;
        if (!fact.HasValue)
        {
            return Result(MatcherTraceStatus.Unknown, subject == PortSubject.DestinationPort ? "missing:destination-port" : "missing:source-port");
        }

        bool matched = fact.Value >= start && fact.Value <= end;
        return Result(
            matched ? MatcherTraceStatus.True : MatcherTraceStatus.False,
            matched ? "port:in-range" : "port:not-in-range",
            $"value={fact.Value}; range={start}-{end}");
    }
}

internal sealed class TransportMatcher(TransportProtocol protocol) : CompiledMatcher
{
    protected override string Kind => "transport";
    internal override string FingerprintText => $"transport:{(int)protocol}";

    public override MatcherTrace Evaluate(FlowFacts facts) =>
        facts.Transport.HasValue
            ? Result(facts.Transport.Value == protocol ? MatcherTraceStatus.True : MatcherTraceStatus.False, facts.Transport.Value == protocol ? "transport:match" : "transport:mismatch", $"value={facts.Transport.Value}; expected={protocol}")
            : Result(MatcherTraceStatus.Unknown, "missing:transport");
}

internal sealed class ApplicationProtocolMatcher(ApplicationProtocol protocol) : CompiledMatcher
{
    protected override string Kind => "application-protocol";
    internal override string FingerprintText => $"application:{(int)protocol}";

    public override MatcherTrace Evaluate(FlowFacts facts) =>
        facts.ApplicationProtocol.HasValue
            ? Result(facts.ApplicationProtocol.Value == protocol ? MatcherTraceStatus.True : MatcherTraceStatus.False, facts.ApplicationProtocol.Value == protocol ? "application:match" : "application:mismatch", $"value={facts.ApplicationProtocol.Value}; expected={protocol}")
            : Result(MatcherTraceStatus.Unknown, "missing:application-protocol");
}

internal sealed class NetworkTypeMatcher(NetworkType networkType) : CompiledMatcher
{
    protected override string Kind => "network-type";
    internal override string FingerprintText => $"network:{(int)networkType}";

    public override MatcherTrace Evaluate(FlowFacts facts) =>
        facts.NetworkType.HasValue
            ? Result(facts.NetworkType.Value == networkType ? MatcherTraceStatus.True : MatcherTraceStatus.False, facts.NetworkType.Value == networkType ? "network:match" : "network:mismatch", $"value={facts.NetworkType.Value}; expected={networkType}")
            : Result(MatcherTraceStatus.Unknown, "missing:network-type");
}

internal sealed class ProcessNameMatcher(string name) : CompiledMatcher
{
    protected override string Kind => "process-name";
    internal override string FingerprintText => $"process:{name.ToLowerInvariant()}";

    public static string Normalize(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return string.Empty;
        }

        string s = value.Trim();
        int separator = s.LastIndexOfAny(['/', '\\']);
        if (separator >= 0)
        {
            s = s[(separator + 1)..];
        }

        if (s.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            s = s[..^4];
        }

        return s;
    }

    public override MatcherTrace Evaluate(FlowFacts facts)
    {
        if (!facts.ProcessName.HasValue)
        {
            return Result(MatcherTraceStatus.Unknown, "missing:process-name");
        }

        bool matched = string.Equals(Normalize(facts.ProcessName.Value), name, StringComparison.OrdinalIgnoreCase);
        return Result(matched ? MatcherTraceStatus.True : MatcherTraceStatus.False, matched ? "process:match" : "process:mismatch", $"value={facts.ProcessName.Value}; expected={name}");
    }
}

internal sealed class PackageNameMatcher(string name) : CompiledMatcher
{
    protected override string Kind => "package-name";
    internal override string FingerprintText => $"package:{name.ToLowerInvariant()}";

    public override MatcherTrace Evaluate(FlowFacts facts)
    {
        if (!facts.PackageName.HasValue)
        {
            return Result(MatcherTraceStatus.Unknown, "missing:package-name");
        }

        bool matched = string.Equals(facts.PackageName.Value, name, StringComparison.OrdinalIgnoreCase);
        return Result(matched ? MatcherTraceStatus.True : MatcherTraceStatus.False, matched ? "package:match" : "package:mismatch", $"value={facts.PackageName.Value}; expected={name}");
    }
}

internal sealed class WifiSsidMatcher(string ssid) : CompiledMatcher
{
    protected override string Kind => "wifi-ssid";
    internal override string FingerprintText => $"ssid:{ssid}";

    public override MatcherTrace Evaluate(FlowFacts facts)
    {
        if (!facts.WifiSsid.HasValue)
        {
            return Result(MatcherTraceStatus.Unknown, "missing:wifi-ssid");
        }

        bool matched = string.Equals(facts.WifiSsid.Value, ssid, StringComparison.Ordinal);
        return Result(matched ? MatcherTraceStatus.True : MatcherTraceStatus.False, matched ? "wifi:ssid-match" : "wifi:ssid-mismatch", $"value={facts.WifiSsid.Value}; expected={ssid}");
    }
}

internal sealed class InterfaceNameMatcher(string name) : CompiledMatcher
{
    protected override string Kind => "interface-name";
    internal override string FingerprintText => $"interface:{name.ToLowerInvariant()}";

    public override MatcherTrace Evaluate(FlowFacts facts)
    {
        if (!facts.InterfaceName.HasValue)
        {
            return Result(MatcherTraceStatus.Unknown, "missing:interface-name");
        }

        bool matched = string.Equals(facts.InterfaceName.Value, name, StringComparison.OrdinalIgnoreCase);
        return Result(matched ? MatcherTraceStatus.True : MatcherTraceStatus.False, matched ? "interface:match" : "interface:mismatch", $"value={facts.InterfaceName.Value}; expected={name}");
    }
}

internal sealed class RuleSetMatcher(string ruleSetId, string version, IRuleSetMatcher matcher) : CompiledMatcher
{
    protected override string Kind => "ruleset";
    internal override string FingerprintText => $"ruleset:{ruleSetId}@{version}";

    public override MatcherTrace Evaluate(FlowFacts facts)
    {
        string detail = $"{ruleSetId}@{version}";
        RuleSetMatchResult result;
        try
        {
            result = matcher.Match(facts);
        }
        catch (Exception ex)
        {
            return Result(MatcherTraceStatus.Error, "ruleset:exception", $"{detail}: {ex.GetType().Name}: {ex.Message}");
        }

        if (result is null)
        {
            return Result(MatcherTraceStatus.Error, "ruleset:null-result", detail);
        }

        string? reason = FirstNonEmpty(result.Reason, result.Detail);
        string fullDetail = reason is null ? detail : $"{detail}: {reason}";
        return result.Status switch
        {
            RuleSetMatchStatus.Matched => Result(MatcherTraceStatus.True, "ruleset:matched", fullDetail),
            RuleSetMatchStatus.NotMatched => Result(MatcherTraceStatus.False, "ruleset:not-matched", fullDetail),
            RuleSetMatchStatus.Unknown => Result(MatcherTraceStatus.Unknown, "ruleset:unknown", fullDetail),
            RuleSetMatchStatus.Unsupported => Result(MatcherTraceStatus.Unsupported, "ruleset:unsupported", fullDetail),
            RuleSetMatchStatus.Failed => Result(MatcherTraceStatus.Error, "ruleset:failed", fullDetail),
            _ => Result(MatcherTraceStatus.Error, "ruleset:invalid-result", detail),
        };
    }

    private static string? FirstNonEmpty(string? first, string? second) =>
        !string.IsNullOrEmpty(first) ? first : !string.IsNullOrEmpty(second) ? second : null;
}

internal sealed class InvalidMatcher(string reason, string? detail = null) : CompiledMatcher
{
    protected override string Kind => "invalid";
    internal override string FingerprintText => $"invalid:{reason}:{detail}";

    public override MatcherTrace Evaluate(FlowFacts facts) => Result(MatcherTraceStatus.Error, "matcher:invalid", detail ?? reason);
}
