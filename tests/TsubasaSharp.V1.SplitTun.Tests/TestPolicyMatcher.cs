using TsubasaSharp.V1.SplitTun.Routing;

namespace TsubasaSharp.V1.SplitTun.Tests;

internal sealed class RecordingPolicyMatcher : IFlowPolicyMatcher
{
    public List<CapturedFlowFacts> Calls { get; } = [];
    public int CallCount => Calls.Count;
    public Func<CapturedFlowFacts, PolicyAttribution?> Behavior { get; set; } = static flow => new PolicyAttribution
    {
        Action = PolicyAction.Route,
        RuleId = "test.route",
        Policy = "recording-policy",
        Reason = "test attribution",
    };

    public PolicyAttribution Match(CapturedFlowFacts flow)
    {
        Calls.Add(flow);
        return Behavior(flow)!;
    }
}