namespace TsubasaSharp.V1.RuleSets.Tool;

/// <summary>Raised when an input bundle, source rule set, or RuleDocument violates the strict profile.</summary>
internal sealed class RuleFormatException : Exception
{
    public RuleFormatException(string message)
        : base(message)
    {
    }
}
