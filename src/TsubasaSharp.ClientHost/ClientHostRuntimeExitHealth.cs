using TsubasaSharp.Policy;
using TsubasaSharp.Session;

namespace TsubasaSharp.ClientHost;

/// <summary>
/// Runtime-derived exit health for policy selection. This observes only the injected TS1
/// runtimes: it sends no network probe and has no latency or success-rate measurement.
/// </summary>
internal static class ClientHostRuntimeExitHealth
{
    /// <summary>
    /// Maps a runtime state to policy health. Only Connected is Healthy (and only after the
    /// caller also checks the current session is live). Idle, Connecting and Reconnecting are
    /// Unknown because there is no usable session; Unavailable, Faulted and Closed are
    /// Unhealthy. Degraded is never emitted: Smart treats Degraded as eligible, while a
    /// reconnecting runtime has no session to select.
    /// </summary>
    internal static ExitHealth Classify(Ts1RuntimeState state) => state switch
    {
        Ts1RuntimeState.Connected => ExitHealth.Healthy,
        Ts1RuntimeState.Unavailable or Ts1RuntimeState.Faulted or Ts1RuntimeState.Closed => ExitHealth.Unhealthy,
        Ts1RuntimeState.Idle or Ts1RuntimeState.Connecting or Ts1RuntimeState.Reconnecting => ExitHealth.Unknown,
        _ => ExitHealth.Unknown,
    };

    internal static ExitHealth Observe(Ts1RuntimeStatus status, Ts1Session? session)
    {
        ExitHealth health = Classify(status.State);
        // A runtime can briefly report Connected after its current session closed. Do not
        // advertise that window as Healthy; ResolveExit keeps its own final connectivity gate.
        if (health == ExitHealth.Healthy && (session is null || session.IsClosed))
            return ExitHealth.Unknown;
        return health;
    }

    internal static ExitHealthSnapshot Capture(string[] nodeIds, Ts1SessionRuntime[] runtimes)
    {
        var observations = new ExitObservation[nodeIds.Length];
        for (int i = 0; i < observations.Length; i++)
        {
            Ts1SessionRuntime runtime = runtimes[i];
            observations[i] = new ExitObservation(nodeIds[i], Observe(runtime.Status, runtime.CurrentSession));
        }
        return new ExitHealthSnapshot(observations);
    }

    internal static ExitHealth Observe(IClientHostDirectTcpExit direct, Ts1SessionRuntime? runtime)
    {
        if (direct.State == Ts1RuntimeState.Unavailable && direct.AllowsLegacyFallback && runtime is not null)
            return Observe(runtime.Status, runtime.CurrentSession);
        return Classify(direct.State);
    }

    internal static ExitHealthSnapshot Capture(string[] nodeIds, Ts1SessionRuntime?[] runtimes, IClientHostDirectTcpExit?[] directExits)
    {
        var observations = new ExitObservation[nodeIds.Length];
        for (int i = 0; i < observations.Length; i++)
        {
            IClientHostDirectTcpExit? direct = directExits[i];
            Ts1SessionRuntime? runtime = runtimes[i];
            ExitHealth health = direct is not null
                ? Observe(direct, runtime)
                : runtime is not null ? Observe(runtime.Status, runtime.CurrentSession) : ExitHealth.Unknown;
            observations[i] = new ExitObservation(nodeIds[i], health);
        }
        return new ExitHealthSnapshot(observations);
    }
}
