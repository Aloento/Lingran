using System.Collections.Immutable;

namespace TsubasaSharp.V1.Policy;

/// <summary>Declarative matcher tree. Instances are immutable descriptions, not executable matchers.</summary>
public abstract record MatcherDefinition;

/// <summary>Matches every flow and never needs a fact. Use as the terminal rule of a rule-based policy.</summary>
public sealed record AllMatcherDefinition : MatcherDefinition;

public sealed record AndMatcherDefinition(ImmutableArray<MatcherDefinition> Operands) : MatcherDefinition
{
    public AndMatcherDefinition(params MatcherDefinition[] operands) : this(ImmutableArray.CreateRange(operands))
    {
    }
}

public sealed record OrMatcherDefinition(ImmutableArray<MatcherDefinition> Operands) : MatcherDefinition
{
    public OrMatcherDefinition(params MatcherDefinition[] operands) : this(ImmutableArray.CreateRange(operands))
    {
    }
}

/// <summary>Three-valued negation: missing or unknown facts stay unknown.</summary>
public sealed record NotMatcherDefinition(MatcherDefinition Operand) : MatcherDefinition;

public enum DomainMatchKind
{
    Exact = 1,
    Suffix = 2,
    Keyword = 3,
    Regex = 4,
}

public sealed record DomainMatcherDefinition(DomainMatchKind Kind, string Pattern) : MatcherDefinition;

public enum IpCidrSubject
{
    DestinationAddress = 1,
    SourceAddress = 2,
    InterfaceAddresses = 3,
}

public sealed record IpCidrMatcherDefinition(IpCidrSubject Subject, string Prefix) : MatcherDefinition;

public enum PortSubject
{
    DestinationPort = 1,
    SourcePort = 2,
}

public sealed record PortRangeMatcherDefinition(PortSubject Subject, int Start, int End) : MatcherDefinition;

public sealed record TransportMatcherDefinition(TransportProtocol Protocol) : MatcherDefinition;
public sealed record ApplicationProtocolMatcherDefinition(ApplicationProtocol Protocol) : MatcherDefinition;
public sealed record NetworkTypeMatcherDefinition(NetworkType NetworkType) : MatcherDefinition;
public sealed record ProcessNameMatcherDefinition(string Name) : MatcherDefinition;
public sealed record PackageNameMatcherDefinition(string Name) : MatcherDefinition;
public sealed record WifiSsidMatcherDefinition(string Ssid) : MatcherDefinition;
public sealed record InterfaceNameMatcherDefinition(string Name) : MatcherDefinition;
public sealed record RuleSetMatcherDefinition(string RuleSetId, string? RequiredVersion = null) : MatcherDefinition;

/// <summary>Factories for the public matcher model. Malformed patterns are reported by the compiler, not here.</summary>
public static class PolicyMatcher
{
    public static MatcherDefinition MatchAll() => new AllMatcherDefinition();
    public static MatcherDefinition And(params MatcherDefinition[] operands) => new AndMatcherDefinition(ImmutableArray.CreateRange(operands));
    public static MatcherDefinition And(IEnumerable<MatcherDefinition> operands) => new AndMatcherDefinition(ImmutableArray.CreateRange(operands));
    public static MatcherDefinition Or(params MatcherDefinition[] operands) => new OrMatcherDefinition(ImmutableArray.CreateRange(operands));
    public static MatcherDefinition Or(IEnumerable<MatcherDefinition> operands) => new OrMatcherDefinition(ImmutableArray.CreateRange(operands));
    public static MatcherDefinition Not(MatcherDefinition operand) => new NotMatcherDefinition(operand);

    public static MatcherDefinition DomainExact(string pattern) => new DomainMatcherDefinition(DomainMatchKind.Exact, pattern);
    public static MatcherDefinition DomainSuffix(string suffix) => new DomainMatcherDefinition(DomainMatchKind.Suffix, suffix);
    public static MatcherDefinition DomainKeyword(string keyword) => new DomainMatcherDefinition(DomainMatchKind.Keyword, keyword);
    public static MatcherDefinition DomainRegex(string pattern) => new DomainMatcherDefinition(DomainMatchKind.Regex, pattern);

    public static MatcherDefinition DestinationPrefix(string prefix) => new IpCidrMatcherDefinition(IpCidrSubject.DestinationAddress, prefix);
    public static MatcherDefinition SourcePrefix(string prefix) => new IpCidrMatcherDefinition(IpCidrSubject.SourceAddress, prefix);
    public static MatcherDefinition InterfaceAddressPrefix(string prefix) => new IpCidrMatcherDefinition(IpCidrSubject.InterfaceAddresses, prefix);

    public static MatcherDefinition DestinationPortRange(int start, int end) => new PortRangeMatcherDefinition(PortSubject.DestinationPort, start, end);
    public static MatcherDefinition DestinationPort(int port) => new PortRangeMatcherDefinition(PortSubject.DestinationPort, port, port);
    public static MatcherDefinition SourcePortRange(int start, int end) => new PortRangeMatcherDefinition(PortSubject.SourcePort, start, end);
    public static MatcherDefinition SourcePort(int port) => new PortRangeMatcherDefinition(PortSubject.SourcePort, port, port);

    public static MatcherDefinition Transport(TransportProtocol protocol) => new TransportMatcherDefinition(protocol);
    public static MatcherDefinition ApplicationProtocol(ApplicationProtocol protocol) => new ApplicationProtocolMatcherDefinition(protocol);
    public static MatcherDefinition NetworkType(NetworkType networkType) => new NetworkTypeMatcherDefinition(networkType);
    public static MatcherDefinition ProcessName(string name) => new ProcessNameMatcherDefinition(name);
    public static MatcherDefinition PackageName(string name) => new PackageNameMatcherDefinition(name);
    public static MatcherDefinition WifiSsid(string ssid) => new WifiSsidMatcherDefinition(ssid);
    public static MatcherDefinition InterfaceName(string name) => new InterfaceNameMatcherDefinition(name);
    public static MatcherDefinition RuleSet(string ruleSetId, string? requiredVersion = null) =>
        new RuleSetMatcherDefinition(ruleSetId, requiredVersion);
}
