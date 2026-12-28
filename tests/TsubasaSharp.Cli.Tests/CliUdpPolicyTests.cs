using System.Net;
using System.Text.Json.Nodes;
using TsubasaSharp.ClientHost;
using TsubasaSharp.Policy;

namespace TsubasaSharp.Cli.Tests;

public sealed class CliUdpPolicyTests
{
    [Fact]
    public void Policy_bridge_accepts_a_udp_route_and_its_probe_facts_are_truthful()
    {
        JsonObject document = CliTestConfig.TwoNodes();
        document["policy"]!["defaultPool"] = "secondary";
        ClientHostConfigResult config = ClientHostConfigLoader.Parse(document.ToJsonString());
        Assert.True(config.IsValid, string.Join(" | ", config.Diagnostics));

        CliPolicyBuild build = CliPolicyBridge.Build(config.GetPlanOrThrow());

        Assert.True(build.IsValid, string.Join(" | ", build.Errors));
        Assert.True(build.Probe?.UsesPolicyExit);
        Assert.True(build.UdpProbe?.UsesPolicyExit);
        Assert.Equal("secondary", build.UdpProbe?.Exit?.PoolId);
        Assert.Equal("edge-b", build.UdpProbe?.Exit?.SelectedNodeId);

        FlowFacts facts = CliPolicyBridge.CreateUdpProbeFacts();
        Assert.True(facts.Transport.TryGet(out TransportProtocol transport));
        Assert.Equal(TransportProtocol.Udp, transport);
        Assert.Equal(IPAddress.Parse("203.0.113.10"), facts.DestinationAddress.Value);
        Assert.Equal(53, facts.DestinationPort.Value);
        Assert.Equal(IPAddress.Parse("198.51.100.20"), facts.SourceAddress.Value);
        Assert.Equal(50000, facts.SourcePort.Value);
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("10.0.0.1")]
    [InlineData("::1")]
    [InlineData("fd00::1")]
    public void Terminal_route_rule_does_not_turn_protected_udp_destinations_into_exit_routes(string destination)
    {
        JsonObject document = CliTestConfig.TwoNodes();
        document["policy"]!["defaultPool"] = "secondary";
        ClientHostConfigResult config = ClientHostConfigLoader.Parse(document.ToJsonString());
        Assert.True(config.IsValid, string.Join(" | ", config.Diagnostics));
        CliPolicyBuild build = CliPolicyBridge.Build(config.GetPlanOrThrow());
        Assert.True(build.IsValid, string.Join(" | ", build.Errors));

        PolicyDecision decision = PolicyEvaluator.Evaluate(
            build.Snapshot,
            CreateUdpFacts(IPAddress.Parse(destination), 443),
            build.ValidationContext);

        Assert.Equal(PolicyDecisionKind.Direct, decision.Kind);
        Assert.False(decision.UsesPolicyExit);
        Assert.True(decision.Protection is PolicyProtectionKind.LocalAddress
            or PolicyProtectionKind.PrivateDefaultDirect or PolicyProtectionKind.PlatformProtected);
    }

    private static FlowFacts CreateUdpFacts(IPAddress destination, int destinationPort)
    {
        var builder = new FlowFactsBuilder();
        builder.SetDestinationAddress(destination);
        builder.SetDestinationPort(destinationPort);
        builder.SetSourceAddress(IPAddress.Parse("198.51.100.20"));
        builder.SetSourcePort(50000);
        builder.SetTransport(TransportProtocol.Udp);
        return builder.Build();
    }
}
