using TsubasaSharp.V1.RuleSets.Documents;

namespace TsubasaSharp.V1.RuleSets.Tool;

internal static class RuleConditionKindNames
{
    public static readonly RuleConditionKind[] All =
    [
        RuleConditionKind.Domain,
        RuleConditionKind.DomainSuffix,
        RuleConditionKind.DomainKeyword,
        RuleConditionKind.DomainRegex,
        RuleConditionKind.IpCidr,
    ];

    public static string ToJsonName(RuleConditionKind kind) => kind switch
    {
        RuleConditionKind.Domain => "domain",
        RuleConditionKind.DomainSuffix => "domainSuffix",
        RuleConditionKind.DomainKeyword => "domainKeyword",
        RuleConditionKind.DomainRegex => "domainRegex",
        RuleConditionKind.IpCidr => "ipCidr",
        _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, "Unknown condition kind."),
    };

    public static bool TryParseJsonName(string value, out RuleConditionKind kind)
    {
        switch (value)
        {
            case "domain":
                kind = RuleConditionKind.Domain;
                return true;
            case "domainSuffix":
                kind = RuleConditionKind.DomainSuffix;
                return true;
            case "domainKeyword":
                kind = RuleConditionKind.DomainKeyword;
                return true;
            case "domainRegex":
                kind = RuleConditionKind.DomainRegex;
                return true;
            case "ipCidr":
                kind = RuleConditionKind.IpCidr;
                return true;
            default:
                kind = default;
                return false;
        }
    }

    /// <summary>Maps the source JSON condition key to its kind. Only these five keys are accepted.</summary>
    public static bool TryParseSourceName(string value, out RuleConditionKind kind)
    {
        switch (value)
        {
            case "domain":
                kind = RuleConditionKind.Domain;
                return true;
            case "domain_suffix":
                kind = RuleConditionKind.DomainSuffix;
                return true;
            case "domain_keyword":
                kind = RuleConditionKind.DomainKeyword;
                return true;
            case "domain_regex":
                kind = RuleConditionKind.DomainRegex;
                return true;
            case "ip_cidr":
                kind = RuleConditionKind.IpCidr;
                return true;
            default:
                kind = default;
                return false;
        }
    }
}
