namespace TsubasaSharp.V1.RuleSets.Update.Tests.TestSupport;

internal static class TestAssert
{
    public static void Result(RuleSetUpdateResult result, RuleSetUpdateStatus status, RuleSetUpdateReason reason)
    {
        Assert.True(result.Status == status && result.Reason == reason,
            "Expected " + status + "/" + reason + " but got " + result.Status + "/" + result.Reason
            + " (HTTP " + result.HttpStatusCode + "): " + result.Detail);
    }

    public static void Failed(RuleSetUpdateResult result, RuleSetUpdateReason reason) =>
        Result(result, RuleSetUpdateStatus.Failed, reason);

    public static void Updated(RuleSetUpdateResult result) => Result(result, RuleSetUpdateStatus.Updated, RuleSetUpdateReason.Updated);

    public static void NoUpdate(RuleSetUpdateResult result, RuleSetUpdateReason reason) => Result(result, RuleSetUpdateStatus.NoUpdate, reason);
}
