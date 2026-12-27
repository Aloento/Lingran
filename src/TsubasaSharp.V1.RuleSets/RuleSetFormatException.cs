namespace TsubasaSharp.V1.RuleSets;

public enum RuleSetErrorCode
{
    InvalidMagic,
    UnsupportedVersion,
    Truncated,
    MalformedVarint,
    InvalidCompression,
    TrailingBytes,
    InvalidUtf8,
    UnknownRuleType,
    UnknownRuleItem,
    UnknownEnum,
    InvalidBoolean,
    InvalidDomainMatcher,
    InvalidDomainPattern,
    InvalidIpSet,
    InvalidCidr,
    InvalidPortRange,
    InvalidRegex,
    UnsupportedRegex,
    UnsupportedFeature,
    InvalidNetwork,
    InvalidStructure,
    LimitExceeded,
}

/// <summary>Every malformed or over-budget rule set is rejected as a whole with this exception.</summary>
public sealed class RuleSetFormatException : Exception
{
    public RuleSetFormatException(RuleSetErrorCode code, string message, Exception? inner = null)
        : base(message, inner)
    {
        Code = code;
    }

    public RuleSetErrorCode Code { get; }
    public int? ByteOffset { get; internal set; }
    public int? RuleIndex { get; internal set; }
    public string? Field { get; internal set; }
}
