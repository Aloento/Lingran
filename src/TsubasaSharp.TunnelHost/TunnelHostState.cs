namespace TsubasaSharp.TunnelHost;

/// <summary>Lifecycle state of a desktop TUN host.</summary>
public enum TunnelHostState
{
    /// <summary>No host-owned device or OS state is active.</summary>
    Stopped = 0,
    Starting,
    Running,
    Stopping,
    /// <summary>The data plane exited unexpectedly; the host attempted teardown (see the error fields).</summary>
    Degraded,
    /// <summary>Startup was refused or teardown failed. Pending OS state must be recovered before reuse.</summary>
    Blocked,
}
