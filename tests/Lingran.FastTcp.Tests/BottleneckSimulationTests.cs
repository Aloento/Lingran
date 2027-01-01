using System.Text.Json;
using Lingran.FastTcp.Simulation;

namespace Lingran.FastTcp.Tests;

public sealed class BottleneckSimulationTests
{
    private static FastTcpSimulationOptions Scenario(
        FastTcpCongestionControl congestionControl,
        FastTcpCongestionControl[]? algorithms = null,
        int flows = 3) => new()
    {
        FlowCount = algorithms?.Length ?? flows,
        CongestionControl = congestionControl,
        FlowAlgorithms = algorithms,
        CapacityPacketsPerSecond = 500,
        OneWayDelayMs = 20,
        QueueCapacityPackets = 40,
        WarmupMs = 750,
        MeasurementMs = 2500,
    };

    [Fact]
    public void Simulation_IsDeterministic_ForIdenticalOptions()
    {
        FastTcpSimulationResult first = FastTcpBottleneckSimulator.Run(Scenario(FastTcpCongestionControl.Cubic));
        FastTcpSimulationResult second = FastTcpBottleneckSimulator.Run(Scenario(FastTcpCongestionControl.Cubic));
        Assert.Equal(JsonSerializer.Serialize(first), JsonSerializer.Serialize(second));
        Assert.Equal(3, first.Flows.Length);
    }

    [Fact]
    public void CubicFlows_WithSackAndWindowScaling_ShareBottleneckWithHighJainFairness()
    {
        FastTcpSimulationResult result = FastTcpBottleneckSimulator.Run(Scenario(FastTcpCongestionControl.Cubic));
        Assert.True(result.JainFairness >= 0.95, $"Jain fairness {result.JainFairness:F3} was below 0.95.");
        Assert.All(result.Flows, flow =>
        {
            Assert.Equal("Cubic", flow.CongestionControl);
            Assert.True(flow.GoodputMbps >= 0.4, $"Flow {flow.FlowIndex} goodput {flow.GoodputMbps:F3} Mbps was unexpectedly low.");
            Assert.Equal("Established", flow.FinalState);
        });
        double slowest = result.Flows.Min(flow => flow.GoodputMbps);
        double fastest = result.Flows.Max(flow => flow.GoodputMbps);
        Assert.True(fastest / slowest < 1.6, $"Goodput ratio {fastest / slowest:F2} indicates unfair sharing.");
    }

    [Fact]
    public void UnboundedNegativeControl_StarvesOtherFlows_AndCollapsesTheQueue()
    {
        FastTcpSimulationResult result = FastTcpBottleneckSimulator.Run(Scenario(
            FastTcpCongestionControl.Unbounded,
            [FastTcpCongestionControl.Cubic, FastTcpCongestionControl.Cubic, FastTcpCongestionControl.Unbounded, FastTcpCongestionControl.Unbounded]));
        double maxCubic = result.Flows.Where(flow => flow.CongestionControl == "Cubic").Max(flow => flow.GoodputMbps);
        double[] unbounded = [.. result.Flows.Where(flow => flow.CongestionControl == "Unbounded").Select(flow => flow.GoodputMbps)];
        Assert.True(result.JainFairness < 0.8, $"Expected mixed fairness to degrade; got {result.JainFairness:F3}.");
        Assert.True(unbounded.Max() > 2.0 * maxCubic, $"Unbounded flow {unbounded.Max():F3} Mbps did not dominate Cubic {maxCubic:F3} Mbps.");
        Assert.True(unbounded.Min() < 0.05, $"An unbounded flow was expected to be starved; got {unbounded.Min():F3} Mbps.");
        Assert.True(result.QueueDropRate > 0.3, $"Expected high queue drop rate; got {result.QueueDropRate:P1}.");
        Assert.Equal(40, result.MaxQueueDepth);
        Assert.All(result.Flows.Where(flow => flow.CongestionControl == "Unbounded"), flow =>
        {
            Assert.True(flow.Retransmissions >= 2, "Unbounded flows must show retransmission/timeout cost, not free bandwidth.");
        });
    }

    [Fact]
    public void UnboundedAlone_IsNotFair_AndRequiresExplicitNegativeControlOptIn()
    {
        InvalidOperationException exception = Assert.Throws<InvalidOperationException>(() =>
            new FastTcpOptions { CongestionControl = FastTcpCongestionControl.Unbounded }.Validate());
        Assert.Contains("AllowUnboundedNegativeControl", exception.Message, StringComparison.Ordinal);
        new FastTcpOptions { CongestionControl = FastTcpCongestionControl.Unbounded, AllowUnboundedNegativeControl = true }.Validate();

        FastTcpSimulationResult result = FastTcpBottleneckSimulator.Run(Scenario(FastTcpCongestionControl.Unbounded));
        Assert.True(result.JainFairness < 0.5, $"Unbounded fairness {result.JainFairness:F3} was expected to collapse.");
        Assert.True(result.QueueDropRate > 0.4, $"Expected heavy drop-tail loss; got {result.QueueDropRate:P1}.");
        double[] goodputs = [.. result.Flows.Select(flow => flow.GoodputMbps)];
        Assert.True(goodputs.Max() > 3.0 * Math.Max(goodputs.Min(), 0.001), "One unbounded flow should dominate the others.");
        Assert.Contains(result.Flows, flow => flow.TimeoutRetransmissions >= 1);
    }
}
