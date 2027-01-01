namespace Lingran.Mobile.iOS.Core;

/// <summary>
/// NetworkExtension protocol-level anti-bypass settings derived from the configured iOS capture
/// mode. Full capture asks NetworkExtension to include all networks (no fallback to the underlying
/// interface while the tunnel is down), keeps local networks inside the tunnel and enforces the
/// advertised default routes. Split capture must not claim all networks: traffic outside the
/// operator routes intentionally stays on the underlying network, so only IncludeAllNetworks=false
/// is applied and the remaining protocol defaults are left untouched.
/// </summary>
public sealed record IosTunnelBypassGuard(bool IncludeAllNetworks, bool? ExcludeLocalNetworks, bool? EnforceRoutes)
{
    /// <summary>Returns the anti-bypass settings for the configured capture intent.</summary>
    public static IosTunnelBypassGuard ForCapture(IosTunnelCapture capture)
    {
        ArgumentNullException.ThrowIfNull(capture);
        return capture.Mode switch
        {
            IosTunnelCaptureMode.Full => new IosTunnelBypassGuard(
                IncludeAllNetworks: true,
                ExcludeLocalNetworks: false,
                EnforceRoutes: true),
            IosTunnelCaptureMode.Split => new IosTunnelBypassGuard(
                IncludeAllNetworks: false,
                ExcludeLocalNetworks: null,
                EnforceRoutes: null),
            _ => throw new ArgumentException("The capture mode is not supported.", nameof(capture)),
        };
    }
}
