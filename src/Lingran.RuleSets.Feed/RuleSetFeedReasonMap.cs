using Lingran.RuleSets.Update;

namespace Lingran.RuleSets.Feed;

internal static class RuleSetFeedReasonMap
{
    public static RuleSetFeedReason FromUpdate(RuleSetUpdateReason reason) =>
        Enum.TryParse(reason.ToString(), ignoreCase: false, out RuleSetFeedReason mapped) ? mapped : RuleSetFeedReason.InternalError;
}
