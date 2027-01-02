namespace Lingran.Mobile.Core.Tun;

/// <summary>Resolved non-secret mobile data-plane choice, including an explicit fallback to the configured L3 path.</summary>
public sealed record MobileDataPlaneResolution(
    MobileDataPlaneKind Requested,
    MobileDataPlaneKind Effective,
    IClientHostTunDispatcher? Dispatcher,
    string? FallbackNotice)
{
    /// <summary>True only when the requested ClientHost TUN path could not be supplied and the existing L3 path was selected.</summary>
    public bool UsedFallback => FallbackNotice is not null;
}

/// <summary>
/// Pure resolver shared by the Android and iOS composition roots. Explicit clienthost-tun uses the
/// ClientHost TUN path only when a shared dispatcher factory returns a dispatcher; otherwise it
/// falls back to the already configured and validated L3 path and returns an explicit notice.
/// There is no DIRECT/slow fallback and no fabricated three-carrier availability.
/// </summary>
public static class MobileDataPlaneResolver
{
    public const string ClientHostFallbackNotice = "ClientHost TUN data plane is unavailable (no shared three-carrier mobile dispatcher is registered); falling back to the configured L3 path.";

    public static MobileDataPlaneResolution Resolve(
        MobileDataPlaneSettings requested,
        MobileGlobalTunPlan plan,
        Func<MobileGlobalTunPlan, IClientHostTunDispatcher?>? dispatcherFactory)
    {
        ArgumentNullException.ThrowIfNull(requested);
        ArgumentNullException.ThrowIfNull(plan);
        plan.Validate();
        if (requested.Kind != MobileDataPlaneKind.ClientHostTun)
            return new MobileDataPlaneResolution(requested.Kind, MobileDataPlaneKind.L3Quic, null, null);

        IClientHostTunDispatcher? dispatcher = null;
        if (dispatcherFactory is not null)
        {
            try { dispatcher = dispatcherFactory(plan); }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                // A failing composition factory means the new data plane is unavailable; the
                // caller falls back only to the existing validated L3 path with a notice.
                dispatcher = null;
            }
        }
        if (dispatcher is not null)
            return new MobileDataPlaneResolution(requested.Kind, MobileDataPlaneKind.ClientHostTun, dispatcher, null);
        return new MobileDataPlaneResolution(requested.Kind, MobileDataPlaneKind.L3Quic, null, ClientHostFallbackNotice);
    }
}
