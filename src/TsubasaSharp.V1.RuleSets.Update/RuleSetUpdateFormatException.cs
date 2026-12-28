namespace TsubasaSharp.V1.RuleSets.Update;

/// <summary>A validation/format error carrying the stable reason code reported by the update service.</summary>
public sealed class RuleSetUpdateFormatException : Exception
{
    public RuleSetUpdateReason Reason { get; }

    public RuleSetUpdateFormatException(RuleSetUpdateReason reason, string message, Exception? inner = null)
        : base(message, inner)
    {
        Reason = reason;
    }
}

/// <summary>A store-level failure (bundle invalid, absent previous bundle, state IO error).</summary>
public sealed class RuleSetBundleException : Exception
{
    public RuleSetUpdateReason Reason { get; }

    public RuleSetBundleException(RuleSetUpdateReason reason, string message, Exception? inner = null)
        : base(message, inner)
    {
        Reason = reason;
    }
}
