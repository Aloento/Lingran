using TsubasaSharp.V1.RuleSets.Documents;

namespace TsubasaSharp.V1.RuleSets.Tool;

internal static class RuleValueValidation
{
    /// <summary>
    /// Structural validation only. Values are retained exactly as supplied;
    /// domain wildcard-like text, leading-dot suffixes, and regex text are not rewritten.
    /// </summary>
    public static void Validate(RuleConditionKind kind, string value, string path, string context)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw JsonSupport.Error(context, path, "value must not be empty or whitespace");
        }

        if (value.Contains('\0'))
        {
            throw JsonSupport.Error(context, path, "value must not contain NUL");
        }

        if (kind == RuleConditionKind.IpCidr && !CidrSyntax.IsValid(value))
        {
            throw JsonSupport.Error(context, path, "invalid IPv4 or IPv6 CIDR value '" + value + "'");
        }
    }
}
