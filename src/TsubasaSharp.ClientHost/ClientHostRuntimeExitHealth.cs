using TsubasaSharp.Policy;

namespace TsubasaSharp.ClientHost;

/// <summary>
/// Runtime-derived exit health for policy selection. This observes only the injected direct exits:
/// it sends no network probe and has no latency or success-rate measurement.
/// </summary>
internal static class ClientHostRuntimeExitHealth
{
    /// <summary>
    /// Maps an exit state to policy health. Only Connected is Healthy (and the caller also checks
    /// the selected exit is live before dispatch). Idle, Connecting and Reconnecting are Unknown
    /// because there is no usable connection; Unavailable, Faulted and Closed are Unhealthy.
    /// Degraded is never emitted: Smart treats Degraded as eligible, while a reconnecting exit has
    /// no live connection to select.
    /// </summary>
    internal static ExitHealth Classify(ClientRuntimeState state) => state switch
    {
        ClientRuntimeState.Connected => ExitHealth.Healthy,
        ClientRuntimeState.Unavailable or ClientRuntimeState.Faulted or ClientRuntimeState.Closed => ExitHealth.Unhealthy,
        ClientRuntimeState.Idle or ClientRuntimeState.Connecting or ClientRuntimeState.Reconnecting => ExitHealth.Unknown,
        _ => ExitHealth.Unknown,
    };

    internal static ExitHealth Observe(ClientRuntimeState state) => Classify(state);

    internal static ExitHealthSnapshot Capture(string[] nodeIds, IClientHostDirectTcpExit?[] directExits)
    {
        var observations = new ExitObservation[nodeIds.Length];
        for (int i = 0; i < observations.Length; i++)
        {
            IClientHostDirectTcpExit? direct = directExits[i];
            ExitHealth health = direct is not null ? Observe(direct.State) : ExitHealth.Unknown;
            observations[i] = new ExitObservation(nodeIds[i], health);
        }
        return new ExitHealthSnapshot(observations);
    }
}
