namespace TsubasaSharp.V1.RuleSets.Builtin;

/// <summary>Stable reason codes for rejecting the embedded built-in release as a whole.</summary>
public enum BuiltinRuleSetErrorCode
{
    ManifestMissing,
    ManifestHashMismatch,
    ManifestMalformed,
    ManifestInvalid,
    ResourceMissing,
    ResourceSizeMismatch,
    ResourceHashMismatch,
    RuleSetRejected,
    RuleCountMismatch,
}

/// <summary>
/// The embedded built-in release could not be validated in full. No partially loaded catalog is
/// returned. <see cref="RuleSetFormatException"/> remains the inner exception when the product
/// <see cref="SrsV5"/> loader rejects a set.
/// </summary>
public sealed class BuiltinRuleSetLoadException : Exception
{
    internal BuiltinRuleSetLoadException(
        BuiltinRuleSetErrorCode code,
        string message,
        string? ruleSetId = null,
        string? field = null,
        Exception? innerException = null)
        : base(message, innerException)
    {
        Code = code;
        RuleSetId = ruleSetId;
        Field = field;
    }

    public BuiltinRuleSetErrorCode Code { get; }

    /// <summary>The affected built-in id when the failure is specific to one set; otherwise null.</summary>
    public string? RuleSetId { get; }

    /// <summary>The manifest field or embedded resource family involved, when available.</summary>
    public string? Field { get; }
}
