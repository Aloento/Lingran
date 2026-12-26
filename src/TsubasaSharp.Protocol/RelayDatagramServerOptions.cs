namespace TsubasaSharp.Protocol;

/// <summary>Server-side limits for the retired relay UDP datagram extension.</summary>
/// <remarks>Retained only while the active relay runtime still exposes this unused parameter; no server session consumes it.</remarks>
public sealed class RelayDatagramServerOptions
{
    public int MaxFlows { get; init; } = 256;
    public TimeSpan FlowIdleTimeout { get; init; } = TimeSpan.FromMinutes(2);
    public TimeSpan SweepInterval { get; init; } = TimeSpan.FromSeconds(5);
    public bool AllowLoopbackTargets { get; init; }
}
